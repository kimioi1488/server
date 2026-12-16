"""
Консольный инструмент администратора: выпуск и отзыв ключей без веб-интерфейса.

Примеры:
    python3 admin_cli.py create --days 7 --count 10 --note "продажа 15.12"
    python3 admin_cli.py revoke --key AAAA-BBBB-CCCC-DDDD
    python3 admin_cli.py list

Нужны переменные окружения LICENSE_SERVER_URL и LICENSE_ADMIN_SECRET.
"""
import argparse
import os
import sys

import requests

SERVER = os.environ.get("LICENSE_SERVER_URL", "http://127.0.0.1:8000")
ADMIN_SECRET = os.environ.get("LICENSE_ADMIN_SECRET")


def call(method, path, **kwargs):
    if not ADMIN_SECRET:
        sys.exit("Задайте переменную окружения LICENSE_ADMIN_SECRET.")
    headers = {"x-admin-secret": ADMIN_SECRET}
    r = requests.request(method, SERVER + path, headers=headers, timeout=10, **kwargs)
    if r.status_code >= 400:
        sys.exit(f"Ошибка {r.status_code}: {r.json().get('detail', r.text)}")
    return r.json()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="выпустить новые ключи")
    p_create.add_argument("--days", type=int, required=True, help="срок действия в днях (1/3/7/14/30...)")
    p_create.add_argument("--count", type=int, default=1, help="сколько ключей выпустить")
    p_create.add_argument("--note", default="", help="заметка (например, имя покупателя)")

    p_revoke = sub.add_parser("revoke", help="заблокировать ключ")
    p_revoke.add_argument("--key", required=True)

    sub.add_parser("list", help="показать все ключи")

    args = parser.parse_args()

    if args.cmd == "create":
        result = call("POST", "/admin/create_keys",
                       json={"duration_days": args.days, "count": args.count, "note": args.note})
        print(f"Выпущено ключей: {len(result['created'])}")
        for key in result["created"]:
            print(" ", key)

    elif args.cmd == "revoke":
        call("POST", "/admin/revoke", json={"key": args.key})
        print(f"Ключ {args.key} заблокирован.")

    elif args.cmd == "list":
        rows = call("GET", "/admin/keys")
        if not rows:
            print("Ключей пока нет.")
        for row in rows:
            status = row["status"]
            extra = f" · HWID {row['hwid']}" if row["hwid"] else ""
            expires = f" · истекает {row['expires_at']}" if row["expires_at"] else ""
            note = f" · {row['note']}" if row["note"] else ""
            print(f"{row['key_code']}  [{status}]  {row['duration_days']}д{extra}{expires}{note}")


if __name__ == "__main__":
    main()
