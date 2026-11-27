#!/bin/sh
# Web container entrypoint: wait for the database, provision the lab, then start Flask.
set -e

export DB_HOST="${DB_HOST:-db}"
export DB_PORT="${DB_PORT:-5432}"

# Build the runtime/bootstrap env files from container environment so labctl and
# Flask share one source of truth. Roles use random passwords generated at init.
python - <<'PY'
import os, secrets
from pathlib import Path
from urllib.parse import quote

root = Path('/app')
host, port = os.environ['DB_HOST'], os.environ['DB_PORT']

runtime = root / '.env.runtime'
lines = [f"SECRET_KEY={os.environ.get('SECRET_KEY') or secrets.token_hex(32)}",
         f"DB_HOST={host}", f"DB_PORT={port}"]
for role in ('app_login', 'app_profile', 'app_report'):
    pw = os.environ.get(role.upper() + '_PASSWORD') or secrets.token_urlsafe(32)
    lines.append(f"{role.upper()}_DSN=postgresql://{role}:{pw}@{host}:{port}/atcsdl")
runtime.write_text("\n".join(lines) + "\n")

pw = quote(os.environ['POSTGRES_PASSWORD'], safe='')
(root / '.env.bootstrap').write_text(
    f"BOOTSTRAP_DSN=postgresql://{os.environ['POSTGRES_USER']}:{pw}@{host}:{port}/atcsdl\n")

seed = root / '.env.seed'
if not seed.exists():
    seed.write_text(f"TEST_PASSWORD={os.environ.get('TEST_PASSWORD') or secrets.token_urlsafe(20)}\n")
PY

echo "[entrypoint] provisioning lab database at ${DB_HOST}:${DB_PORT} ..."
python -m labctl init
python -m labctl seed

echo "[entrypoint] starting web: $*"
exec "$@"
