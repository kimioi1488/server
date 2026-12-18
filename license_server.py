"""
Сервер лицензий для Roulette Stats.

Хранит ключи доступа в базе данных, привязывает каждый ключ к одному HWID при
первой активации и выдаёт клиенту подписанный токен (JWT) с датой истечения.
Токен клиент хранит локально и использует для офлайн-грейс-периода между
проверками.

Никакого исполняемого кода сервер не раздаёт: только да/нет и дату истечения.
Это ключевое отличие от схемы с загрузкой .pyd — здесь нечего перехватывать
или подделывать так, чтобы получить работающую программу без прохождения
проверки на каждом запуске.

База данных задаётся переменной окружения LICENSE_DATABASE_URL:
  - не задана -> локальный файл SQLite рядом со скриптом (для разработки и
    тестов на своём компьютере; бесплатный хостинг обычно стирает такой файл
    при перезапуске или деплое — см. README, почему это важно).
  - "postgresql+psycopg://user:pass@host:5432/db" -> настоящая база, например
    бесплатный проект Supabase или Neon. Данные не зависят от того, уснул или
    перезапустился сам сервер приложения — это и решает проблему бесплатного
    хостинга без собственного постоянного диска.
Запросы ниже написаны одинаково для обеих баз — менять код при переходе с
SQLite на Postgres не нужно, только саму переменную окружения.

Запуск для разработки:
    uvicorn license_server:app --reload --port 8000

Для продакшена — за обратным прокси (nginx/caddy, или сразу HTTPS от хостинга)
и с настоящими ADMIN_SECRET и JWT_SECRET из переменных окружения, а не
значениями по умолчанию.
"""
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import create_engine, text

DATABASE_URL = os.environ.get("LICENSE_DATABASE_URL") or \
    "sqlite:///" + os.path.join(os.path.dirname(__file__), "licenses.sqlite3")
JWT_SECRET = os.environ.get("LICENSE_JWT_SECRET", "W2XJSUynv0AMo6CAtfHur5smbk4bAIQP__WqiuFgdROq4uU9SKjTY5hAjYSsoGK8")
ADMIN_SECRET = os.environ.get("LICENSE_ADMIN_SECRET", "xev-sw_iBUZllrXjgu1R8y4zTP8Xhsgt5WWR_2R5-c2Zh_4KIaYod0JbNcWBX74-")
JWT_ALGORITHM = "HS256"
TOKEN_LIFETIME = timedelta(minutes=15)   # на сколько клиент может жить без связи с сервером,
                                          # опираясь на последний полученный токен (грейс-период)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)   # pre_ping: Supabase/Neon могут
                                                            # засыпать и разрывать старые соединения
app = FastAPI(title="Roulette Stats License Server")


def init_db():
    with engine.begin() as db:
        db.execute(text("""
            CREATE TABLE IF NOT EXISTS licenses (
                key_code     TEXT PRIMARY KEY,
                duration_days INTEGER NOT NULL,
                status       TEXT NOT NULL DEFAULT 'unused',  -- unused | active | revoked
                hwid         TEXT,
                created_at   TEXT NOT NULL,
                activated_at TEXT,
                expires_at   TEXT,
                note         TEXT
            )
        """))


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.isoformat()


def parse_iso(text_value):
    return datetime.fromisoformat(text_value)


def make_key_code():
    # формат XXXX-XXXX-XXXX-XXXX без похожих друг на друга символов (0/O, 1/I)
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
    return "-".join(groups)


def issue_token(key_code, hwid, expires_at):
    payload = {
        "key": key_code,
        "hwid": hwid,
        "license_exp": iso(expires_at),           # когда истекает сама подписка
        "iat": now().timestamp(),
        "exp": (now() + TOKEN_LIFETIME).timestamp(),  # когда истекает этот конкретный токен (грейс-период)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


class ActivateRequest(BaseModel):
    key: str
    hwid: str


class ValidateRequest(BaseModel):
    key: str
    hwid: str


class CreateKeyRequest(BaseModel):
    duration_days: int
    note: str = ""
    count: int = 1


class RevokeRequest(BaseModel):
    key: str


def require_admin(x_admin_secret: str | None):
    if not x_admin_secret or not secrets.compare_digest(x_admin_secret, ADMIN_SECRET):
        raise HTTPException(status_code=403, detail="неверный административный секрет")


@app.on_event("startup")
def on_startup():
    init_db()


@app.post("/activate")
def activate(req: ActivateRequest):
    """Первая активация ключа: привязывает его к HWID и выдаёт токен на весь срок подписки."""
    with engine.begin() as db:
        row = db.execute(text("SELECT * FROM licenses WHERE key_code=:k"),
                          {"k": req.key}).mappings().fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="ключ не найден")
        if row["status"] == "revoked":
            raise HTTPException(status_code=403, detail="ключ заблокирован")

        if row["status"] == "unused":
            expires_at = now() + timedelta(days=row["duration_days"])
            db.execute(text("""
                UPDATE licenses SET status='active', hwid=:h, activated_at=:a, expires_at=:e
                WHERE key_code=:k
            """), {"h": req.hwid, "a": iso(now()), "e": iso(expires_at), "k": req.key})
        else:  # уже активирован — разрешаем переподключение только с тем же HWID
            if row["hwid"] != req.hwid:
                raise HTTPException(status_code=403, detail="ключ уже привязан к другому устройству")
            expires_at = parse_iso(row["expires_at"])
            if expires_at <= now():
                raise HTTPException(status_code=403, detail="срок действия ключа истёк")

        token = issue_token(req.key, req.hwid, expires_at)
        return {"token": token, "expires_at": iso(expires_at)}


@app.post("/validate")
def validate(req: ValidateRequest):
    """Периодическая проверка (при запуске и по Heartbeat): тот же HWID, не истёк, не забанен."""
    with engine.begin() as db:
        row = db.execute(text("SELECT * FROM licenses WHERE key_code=:k"),
                          {"k": req.key}).mappings().fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="ключ не найден")
        if row["status"] == "revoked":
            raise HTTPException(status_code=403, detail="ключ заблокирован")
        if row["status"] != "active" or row["hwid"] != req.hwid:
            raise HTTPException(status_code=403, detail="ключ не активирован на этом устройстве")
        expires_at = parse_iso(row["expires_at"])
        if expires_at <= now():
            raise HTTPException(status_code=403, detail="срок действия ключа истёк")
        token = issue_token(req.key, req.hwid, expires_at)
        return {"token": token, "expires_at": iso(expires_at)}


@app.post("/admin/create_keys")
def create_keys(req: CreateKeyRequest, x_admin_secret: str | None = Header(default=None)):
    require_admin(x_admin_secret)
    if req.duration_days <= 0 or req.count <= 0 or req.count > 500:
        raise HTTPException(status_code=400, detail="некорректные параметры")
    created = []
    with engine.begin() as db:
        for _ in range(req.count):
            while True:
                code = make_key_code()
                exists = db.execute(text("SELECT 1 FROM licenses WHERE key_code=:k"),
                                     {"k": code}).fetchone()
                if not exists:
                    break
            db.execute(text("""
                INSERT INTO licenses (key_code, duration_days, status, created_at, note)
                VALUES (:k, :d, 'unused', :c, :n)
            """), {"k": code, "d": req.duration_days, "c": iso(now()), "n": req.note})
            created.append(code)
    return {"created": created}


@app.post("/admin/revoke")
def revoke(req: RevokeRequest, x_admin_secret: str | None = Header(default=None)):
    require_admin(x_admin_secret)
    with engine.begin() as db:
        result = db.execute(text("UPDATE licenses SET status='revoked' WHERE key_code=:k"),
                             {"k": req.key})
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="ключ не найден")
    return {"revoked": req.key}


@app.get("/admin/keys")
def list_keys(x_admin_secret: str | None = Header(default=None)):
    require_admin(x_admin_secret)
    with engine.begin() as db:
        rows = db.execute(text("SELECT * FROM licenses ORDER BY created_at DESC")).mappings().fetchall()
        return [dict(r) for r in rows]


@app.get("/health")
def health():
    """Для бесплатных хостингов с засыпанием: короткий путь, которым можно будить
    сервис или проверять, что он вообще поднят, не трогая таблицу лицензий."""
    return {"status": "ok"}
