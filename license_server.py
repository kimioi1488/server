"""Сервер лицензий Roulette Stats. Совместим с существующей таблицей licenses."""
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import secrets
import sqlite3

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

ISSUER = "roulette-stats-license"
AUDIENCE = "roulette-stats"
JWT_ALGORITHM = "EdDSA"
TOKEN_LIFETIME = timedelta(minutes=20)
DEFAULT_DATABASE = "sqlite:///" + str(Path(__file__).resolve().parent / "licenses.sqlite3")


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.isoformat()


def parse_iso(value):
    return datetime.fromisoformat(value)


@dataclass(frozen=True)
class Settings:
    database_url: str
    admin_secret: str
    private_key: Ed25519PrivateKey

    @classmethod
    def from_env(cls):
        admin = os.environ.get("LICENSE_ADMIN_SECRET", "")
        if len(admin) < 32:
            raise RuntimeError("LICENSE_ADMIN_SECRET должен быть задан случайным значением длиной не менее 32 символов.")
        try:
            pem = os.environ.get("LICENSE_SIGNING_PRIVATE_KEY")
            if pem:
                raw = pem.replace("\\n", "\n").encode()
            elif os.environ.get("LICENSE_SIGNING_PRIVATE_KEY_FILE"):
                raw = Path(os.environ["LICENSE_SIGNING_PRIVATE_KEY_FILE"]).read_bytes()
            else:
                raise ValueError("missing key")
            private = load_pem_private_key(raw, password=None)
            if not isinstance(private, Ed25519PrivateKey):
                raise ValueError("wrong key type")
        except (OSError, ValueError, TypeError) as exc:
            raise RuntimeError("Задайте закрытый ключ Ed25519 через LICENSE_SIGNING_PRIVATE_KEY или LICENSE_SIGNING_PRIVATE_KEY_FILE.") from exc
        return cls(os.environ.get("LICENSE_DATABASE_URL") or DEFAULT_DATABASE, admin, private)


class Database:
    """Одна транзакция на операцию. SQLite и PostgreSQL сохраняют прежнюю схему."""

    def __init__(self, url):
        self.url = url
        self.sqlite = url.startswith("sqlite:///")
        if not self.sqlite and not url.startswith(("postgresql://", "postgresql+psycopg://", "postgres://")):
            raise ValueError("Поддерживаются SQLite и PostgreSQL.")
        if not self.sqlite:
            self.url = url.replace("postgresql+psycopg://", "postgresql://", 1)
            if self.url.startswith("postgres://"):
                self.url = "postgresql://" + self.url[len("postgres://"):]

    @contextmanager
    def transaction(self, write=False):
        if self.sqlite:
            conn = sqlite3.connect(self.url[len("sqlite:///"):], timeout=10)
            conn.row_factory = sqlite3.Row
        else:
            import psycopg
            from psycopg.rows import dict_row
            conn = psycopg.connect(self.url, connect_timeout=10, row_factory=dict_row)
        try:
            with conn:
                if self.sqlite and write:
                    conn.execute("BEGIN IMMEDIATE")
                yield conn
        finally:
            conn.close()

    def execute(self, conn, sql, parameters=()):
        return conn.execute(sql if self.sqlite else sql.replace("?", "%s"), parameters)

    def init(self):
        with self.transaction(write=True) as conn:
            self.execute(conn, """
            CREATE TABLE IF NOT EXISTS licenses (
                key_code TEXT PRIMARY KEY, duration_days INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'unused', hwid TEXT,
                created_at TEXT NOT NULL, activated_at TEXT, expires_at TEXT, note TEXT
            )""")


def make_key_code():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


def issue_token(settings, key_code, hwid, expires_at):
    issued = now()
    return jwt.encode({
        "iss": ISSUER, "aud": AUDIENCE, "key": key_code, "hwid": hwid,
        "license_exp": iso(expires_at), "iat": int(issued.timestamp()),
        "exp": min(issued + TOKEN_LIFETIME, expires_at).timestamp()
    }, settings.private_key, algorithm=JWT_ALGORITHM)


class ActivateRequest(BaseModel):
    key: str = Field(min_length=19, max_length=19, pattern=r"^[A-Z2-9]{4}(-[A-Z2-9]{4}){3}$")
    hwid: str = Field(min_length=32, max_length=32, pattern=r"^[a-f0-9]{32}$")


class ValidateRequest(ActivateRequest):
    pass


class CreateKeyRequest(BaseModel):
    duration_days: int = Field(ge=1, le=36500)
    note: str = Field(default="", max_length=2000)
    count: int = Field(default=1, ge=1, le=500)


class RevokeRequest(BaseModel):
    key: str = Field(min_length=19, max_length=19)


class DeleteRequest(BaseModel):
    key: str = Field(min_length=19, max_length=19)


class ResetHwidRequest(BaseModel):
    key: str = Field(min_length=19, max_length=19)


class ExtendRequest(BaseModel):
    key: str = Field(min_length=19, max_length=19)
    days: int = Field(ge=-36500, le=36500)   # отрицательное значение укорачивает срок


def require_admin(settings, supplied):
    if not supplied or not secrets.compare_digest(supplied.encode("utf-8"), settings.admin_secret.encode("utf-8")):
        raise HTTPException(status_code=403, detail="неверный административный секрет")


def create_app(settings=None):
    @asynccontextmanager
    async def lifespan(app):
        app.state.settings = settings if settings is not None else Settings.from_env()
        app.state.db = Database(app.state.settings.database_url)
        app.state.db.init()
        yield

    app = FastAPI(title="Roulette Stats License Server", lifespan=lifespan)

    def state(request):
        return request.app.state.settings, request.app.state.db

    def check(req, request, activate=False):
        config, db = state(request)
        with db.transaction(write=activate) as conn:
            # PostgreSQL: блокировка записи. SQLite: BEGIN IMMEDIATE до чтения.
            lock = " FOR UPDATE" if activate and not db.sqlite else ""
            row = db.execute(conn, "SELECT * FROM licenses WHERE key_code=?" + lock, (req.key,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="ключ не найден")
            if row["status"] == "revoked":
                raise HTTPException(status_code=403, detail="ключ заблокирован")
            # После admin/reset_hwid ключ остаётся 'active', но hwid=NULL: ждёт привязки
            # к новому устройству, и это тоже проход через /activate, не через /validate.
            awaiting_bind = row["status"] == "active" and row["hwid"] is None
            if activate and row["status"] == "unused":
                activated = now()
                expires = activated + timedelta(days=row["duration_days"])
                db.execute(conn, """UPDATE licenses SET status='active', hwid=?, activated_at=?, expires_at=?
                                    WHERE key_code=? AND status='unused'""",
                           (req.hwid, iso(activated), iso(expires), req.key))
            elif activate and awaiting_bind:
                # Повторная активация после сброса HWID: срок действия не пересчитываем,
                # только привязываем ключ к новому устройству.
                expires = parse_iso(row["expires_at"])
                if expires <= now():
                    raise HTTPException(status_code=403, detail="срок действия ключа истёк")
                db.execute(conn, "UPDATE licenses SET hwid=? WHERE key_code=?", (req.hwid, req.key))
            else:
                if row["status"] != "active" or row["hwid"] != req.hwid:
                    raise HTTPException(status_code=403, detail="ключ не активирован на этом устройстве")
                expires = parse_iso(row["expires_at"])
                if expires <= now():
                    raise HTTPException(status_code=403, detail="срок действия ключа истёк")
            return {"token": issue_token(config, req.key, req.hwid, expires), "expires_at": iso(expires)}

    @app.post("/activate")
    def activate(req: ActivateRequest, request: Request):
        return check(req, request, activate=True)

    @app.post("/validate")
    def validate(req: ValidateRequest, request: Request):
        return check(req, request)

    @app.post("/admin/create_keys")
    def create_keys(req: CreateKeyRequest, request: Request, x_admin_secret: str | None = Header(default=None)):
        config, db = state(request)
        require_admin(config, x_admin_secret)
        created = []
        with db.transaction(write=True) as conn:
            for _ in range(req.count):
                for attempt in range(20):
                    code = make_key_code()
                    result = db.execute(conn, """INSERT INTO licenses (key_code, duration_days, status, created_at, note)
                        VALUES (?, ?, 'unused', ?, ?) ON CONFLICT(key_code) DO NOTHING""",
                        (code, req.duration_days, iso(now()), req.note))
                    if result.rowcount == 1:
                        created.append(code)
                        break
                else:
                    raise HTTPException(status_code=503, detail="не удалось выпустить ключ, повторите позже")
        return {"created": created}

    @app.post("/admin/revoke")
    def revoke(req: RevokeRequest, request: Request, x_admin_secret: str | None = Header(default=None)):
        config, db = state(request)
        require_admin(config, x_admin_secret)
        with db.transaction(write=True) as conn:
            result = db.execute(conn, "UPDATE licenses SET status='revoked' WHERE key_code=?", (req.key,))
            if result.rowcount == 0:
                raise HTTPException(status_code=404, detail="ключ не найден")
        return {"revoked": req.key}

    @app.post("/admin/delete")
    def delete_key(req: DeleteRequest, request: Request, x_admin_secret: str | None = Header(default=None)):
        config, db = state(request)
        require_admin(config, x_admin_secret)
        with db.transaction(write=True) as conn:
            result = db.execute(conn, "DELETE FROM licenses WHERE key_code=?", (req.key,))
            if result.rowcount == 0:
                raise HTTPException(status_code=404, detail="ключ не найден")
        return {"deleted": req.key}

    @app.post("/admin/reset_hwid")
    def reset_hwid(req: ResetHwidRequest, request: Request, x_admin_secret: str | None = Header(default=None)):
        config, db = state(request)
        require_admin(config, x_admin_secret)
        with db.transaction(write=True) as conn:
            row = db.execute(conn, "SELECT status FROM licenses WHERE key_code=?", (req.key,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="ключ не найден")
            if row["status"] == "revoked":
                raise HTTPException(status_code=403, detail="ключ заблокирован")
            if row["status"] == "unused":
                raise HTTPException(status_code=400, detail="ключ ещё не был активирован, сбрасывать нечего")
            db.execute(conn, "UPDATE licenses SET hwid=NULL WHERE key_code=?", (req.key,))
        return {"reset": req.key}

    @app.post("/admin/extend")
    def extend_key(req: ExtendRequest, request: Request, x_admin_secret: str | None = Header(default=None)):
        config, db = state(request)
        require_admin(config, x_admin_secret)
        with db.transaction(write=True) as conn:
            row = db.execute(conn, "SELECT * FROM licenses WHERE key_code=?", (req.key,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="ключ не найден")
            if row["status"] == "revoked":
                raise HTTPException(status_code=403, detail="ключ заблокирован")
            if row["status"] == "unused":
                # Ключ ещё не активирован: меняем сам отведённый срок, а не дату, которой пока нет.
                new_duration = row["duration_days"] + req.days
                if new_duration < 1:
                    raise HTTPException(status_code=400, detail="срок не может стать короче 1 дня")
                db.execute(conn, "UPDATE licenses SET duration_days=? WHERE key_code=?", (new_duration, req.key))
                return {"key": req.key, "duration_days": new_duration, "expires_at": None}
            expires = parse_iso(row["expires_at"]) + timedelta(days=req.days)
            db.execute(conn, "UPDATE licenses SET expires_at=? WHERE key_code=?", (iso(expires), req.key))
            return {"key": req.key, "duration_days": row["duration_days"], "expires_at": iso(expires)}

    @app.get("/admin/keys")
    def list_keys(request: Request, x_admin_secret: str | None = Header(default=None)):
        config, db = state(request)
        require_admin(config, x_admin_secret)
        with db.transaction() as conn:
            rows = db.execute(conn, "SELECT * FROM licenses ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    @app.get("/health")
    def health(request: Request):
        _, db = state(request)
        try:
            with db.transaction() as conn:
                db.execute(conn, "SELECT 1 FROM licenses LIMIT 1").fetchone()
        except Exception:
            raise HTTPException(status_code=503, detail="база лицензий недоступна")
        return {"status": "ok"}

    return app


app = create_app()
