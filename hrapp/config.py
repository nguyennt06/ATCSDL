"""Runtime configuration: never read .env or .env.bootstrap here."""
import os
from pathlib import Path

from dotenv import dotenv_values
from psycopg.conninfo import conninfo_to_dict

ROOT = Path(__file__).resolve().parents[1]
ROLES = ('app_login', 'app_profile', 'app_report')


def runtime_config():
    env = {k: v for k, v in os.environ.items() if v}
    values = {**dotenv_values(ROOT / '.env.runtime'), **env}
    if not values.get('SECRET_KEY') or len(values['SECRET_KEY']) < 32:
        raise RuntimeError('Run python -m labctl prepare; SECRET_KEY must have at least 32 characters.')
    db_host = values.get('DB_HOST', '127.0.0.1')
    db_port = values.get('DB_PORT', '55432')
    config = {'SECRET_KEY': values['SECRET_KEY']}
    for role in ROLES:
        key = role.upper() + '_DSN'
        dsn = values.get(key, '')
        parts = conninfo_to_dict(dsn)
        if (parts.get('user') != role or parts.get('dbname') != 'atcsdl'
                or parts.get('host') != db_host or parts.get('port') != db_port):
            raise RuntimeError(f'{key} must use {role} on {db_host}:{db_port}/atcsdl.')
        config[key] = dsn
    return config
