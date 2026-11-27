import argparse
import base64
import os
import secrets
import subprocess
from pathlib import Path

import psycopg
from dotenv import dotenv_values
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[1]
ROLES = ('app_login', 'app_profile', 'app_report')
OWNERS = ('lab_owner', 'app_owner')
SCHEMA_VERSION = 2

EMPLOYEES = [
    ('Nguyễn An', 'Kỹ thuật', 'an.lab@gmail.com', '+1-202-555-0101'),
    ('Trần Bình', 'Nhân sự', 'binh.lab@gmail.com', '+1-202-555-0102'),
    ('Lê Chi', 'Tài chính', 'chi.lab@gmail.com', '+1-202-555-0103'),
    ('Phạm Dương', 'Kỹ thuật', 'duong.lab@gmail.com', '+1-202-555-0104'),
    ('Võ Hà', 'Nhân sự', 'ha.lab@gmail.com', '+1-202-555-0105'),
    ('Đỗ Minh', 'Tài chính', 'minh.lab@gmail.com', '+1-202-555-0106'),
]


def docker(*args):
    # CLI only: no subprocess module is imported anywhere in Flask.
    result = subprocess.run(['docker', *args], cwd=ROOT, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError('Docker operation failed. Check Docker Desktop and compose service db.')
    return result.stdout


def private_file(path, text):
    path.write_text(text, encoding='utf-8')
    path.chmod(0o600)


def db_endpoint():
    values = {**dotenv_values(ROOT / '.env.runtime'), **os.environ}
    return values.get('DB_HOST', '127.0.0.1'), values.get('DB_PORT', '55432')


def prepare():
    """Build local .env.runtime / .env.bootstrap / .env.seed from the pinned .env values,
    so local (PyCharm/psql) and the web container always use the same role passwords."""
    from urllib.parse import quote
    host, port = db_endpoint()
    env = dotenv_values(ROOT / '.env')
    bootstrap_pw = env.get('POSTGRES_PASSWORD')
    if not bootstrap_pw or bootstrap_pw.startswith('<'):
        raise RuntimeError('Set POSTGRES_PASSWORD in .env first.')
    lines = [f"SECRET_KEY={env.get('SECRET_KEY') or secrets.token_hex(32)}",
             f'DB_HOST={host}', f'DB_PORT={port}']
    for role in ROLES:
        pw = env.get(role.upper() + '_PASSWORD') or secrets.token_urlsafe(32)
        lines.append(f'{role.upper()}_DSN=postgresql://{role}:{pw}@{host}:{port}/atcsdl')
    private_file(ROOT / '.env.runtime', "\n".join(lines) + "\n")
    private_file(ROOT / '.env.bootstrap',
                 f'BOOTSTRAP_DSN=postgresql://tuannguyen:{quote(bootstrap_pw, safe="")}@{host}:{port}/atcsdl\n')
    private_file(ROOT / '.env.seed', f"TEST_PASSWORD={env.get('TEST_PASSWORD') or secrets.token_urlsafe(20)}\n")
    print('Local secret files prepared from .env. No credentials printed.')


def bootstrap_dsn():
    values = {**dotenv_values(ROOT / '.env.bootstrap'), **os.environ}
    host, port = db_endpoint()
    dsn = values.get('BOOTSTRAP_DSN', '')
    p = conninfo_to_dict(dsn)
    if (p.get('dbname'), p.get('host'), p.get('port'), p.get('user')) != (
            'atcsdl', host, port, 'tuannguyen'):
        raise RuntimeError(f'CLI requires .env.bootstrap for tuannguyen@{host}:{port}/atcsdl.')
    return dsn


def connect_bootstrap():
    conn = psycopg.connect(bootstrap_dsn(), row_factory=dict_row, connect_timeout=5)
    identity = conn.execute('SELECT current_database() AS db, '
                            "current_setting('server_version_num')::int AS version").fetchone()
    if identity['db'] != 'atcsdl' or not 180000 <= identity['version'] < 190000:
        conn.close()
        raise RuntimeError('Wrong database or server version; refusing DDL.')
    return conn


def sync_role_passwords(conn, runtime):
    """Keep login roles aligned with the current .env.runtime DSNs (idempotent)."""
    with conn.transaction():
        for role in ROLES:
            password = conninfo_to_dict(runtime[role.upper() + '_DSN'])['password']
            conn.execute(sql.SQL('ALTER ROLE {} PASSWORD {}').format(
                sql.Identifier(role), sql.Literal(password)))
    conn.commit()


def initialize(conn):
    runtime = dotenv_values(ROOT / '.env.runtime')
    existing = conn.execute("SELECT to_regclass('app.lab_state') IS NOT NULL AS ok").fetchone()['ok']
    if existing:
        state = conn.execute('SELECT version, mode FROM app.lab_state WHERE singleton').fetchone()
        if state:
            if state['version'] > SCHEMA_VERSION:
                raise RuntimeError('Database schema is newer than this labctl version.')
            sync_role_passwords(conn, runtime)
            if state['version'] == 1:
                with conn.transaction():
                    conn.execute((ROOT / 'migrations/002_remove_registration.sql').read_text(encoding='utf-8'))
                    conn.execute('UPDATE app.lab_state SET version=%s WHERE singleton', (SCHEMA_VERSION,))
                conn.commit()
                print('Database migrated to schema version 2; registration privileges removed.')
                return
            if state['version'] == SCHEMA_VERSION:
                print(f"Database already initialized at schema version {state['version']}; role passwords synced.")
                return
            raise RuntimeError(f"No migration path from schema version {state['version']}.")
    print('Plan: rerunnable schema migration and fixed lab ACLs; no data deletion.')
    with conn.transaction():
        for role in (*OWNERS, *ROLES):
            if not conn.execute('SELECT 1 FROM pg_roles WHERE rolname=%s', (role,)).fetchone():
                conn.execute(sql.SQL('CREATE ROLE {}').format(sql.Identifier(role)))
            attrs = 'NOLOGIN' if role in OWNERS else 'LOGIN'
            conn.execute(sql.SQL('ALTER ROLE {} ' + attrs +
                                ' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION')
                         .format(sql.Identifier(role)))
            for membership in conn.execute(
                'SELECT parent.rolname FROM pg_auth_members m JOIN pg_roles parent ON parent.oid=m.roleid '
                'JOIN pg_roles child ON child.oid=m.member WHERE child.rolname=%s', (role,)).fetchall():
                conn.execute(sql.SQL('REVOKE {} FROM {}').format(
                    sql.Identifier(membership['rolname']), sql.Identifier(role)))
            if role in ROLES:
                password = conninfo_to_dict(runtime[role.upper() + '_DSN'])['password']
                conn.execute(sql.SQL('ALTER ROLE {} PASSWORD {}').format(
                    sql.Identifier(role), sql.Literal(password)))
                conn.execute(sql.SQL('GRANT CONNECT ON DATABASE atcsdl TO {}').format(sql.Identifier(role)))
        conn.execute((ROOT / 'migrations/001_schema.sql').read_text(encoding='utf-8'))
        # app_report runs the HR export, which pipes the report through an external program.
        conn.execute('GRANT pg_execute_server_program TO app_report '
                     'WITH ADMIN FALSE, INHERIT TRUE, SET FALSE')
        conn.execute((ROOT / 'migrations/002_remove_registration.sql').read_text(encoding='utf-8'))
        conn.execute("INSERT INTO app.lab_state(singleton,version,mode) VALUES(true,%s,'vulnerable') "
                     "ON CONFLICT(singleton) DO UPDATE SET version=%s, mode='vulnerable'",
                     (SCHEMA_VERSION, SCHEMA_VERSION))
    conn.commit()
    print('Migration committed. This project has one fixed lab version.')


def seed(conn):
    state = conn.execute("SELECT version, mode FROM app.lab_state WHERE singleton").fetchone()
    if not state or state['version'] != SCHEMA_VERSION or state['mode'] != 'vulnerable':
        raise RuntimeError('Run labctl init on the atcsdl database before seeding.')
    print('Plan: add only missing synthetic directory rows, the admin identity, and the test employee.')
    values = dotenv_values(ROOT / '.env.seed')
    if not values.get('TEST_PASSWORD'):
        values['TEST_PASSWORD'] = secrets.token_urlsafe(20)
        private_file(ROOT / '.env.seed', f"TEST_PASSWORD={values['TEST_PASSWORD']}\n")
    with conn.transaction():
        for index, employee in enumerate(EMPLOYEES, start=1):
            conn.execute(
                "INSERT INTO app.employees(id,name,department,email,phone,status,role) "
                "VALUES(%s,%s,%s,%s,%s,'active','employee') ON CONFLICT(id) DO NOTHING",
                (index, *employee))
        # Advance the identity sequence past the explicit ids before any default-id insert.
        conn.execute("SELECT setval(pg_get_serial_sequence('app.employees','id'),"
                     "GREATEST(COALESCE((SELECT max(id) FROM app.employees),1),1),"
                     "COALESCE((SELECT max(id) FROM app.employees),0)>0)")
        # Reserved administrative identity (username 'admin', no password).
        conn.execute("INSERT INTO app.admin(username) VALUES('admin') ON CONFLICT(username) DO NOTHING")
        # Test employee: active, base64-encoded synthetic password.
        encoded = base64.b64encode(values['TEST_PASSWORD'].encode('utf-8')).decode('ascii')
        conn.execute(
            "INSERT INTO app.employees(username,name,department,email,phone,password,status,role) "
            "VALUES('test','Test Employee','Kiểm thử','test.lab@gmail.com','+1-202-555-0199',%s,'active','employee') "
            "ON CONFLICT(username) DO UPDATE SET password=EXCLUDED.password, status='active'",
            (encoded,))
    conn.commit()
    private_file(ROOT / 'demo_accounts.local.md',
                 '# Local synthetic test account\n\n'
                 f"Test employee: `test` / `{values['TEST_PASSWORD']}`\n\n"
                 'No admin account is seeded with a password.\n')
    print('Synthetic seed complete; local credentials written to demo_accounts.local.md (gitignored).')


def check(conn):
    initialized = conn.execute("SELECT to_regclass('app.lab_state') IS NOT NULL AS ok").fetchone()['ok']
    if not initialized:
        print('NOT INITIALIZED. Run: python -m labctl init  then  python -m labctl seed')
        return 2
    state = conn.execute('SELECT version,mode FROM app.lab_state WHERE singleton').fetchone()
    if state['mode'] != 'vulnerable' or state['version'] != SCHEMA_VERSION:
        raise RuntimeError('Database state does not match the fixed single-vulnerable lab identity.')
    print({'schema_version': state['version'], 'lab_version': 'single-vulnerable'})
    runtime = dotenv_values(ROOT / '.env.runtime')
    for role in ROLES:
        with psycopg.connect(runtime[role.upper() + '_DSN'], row_factory=dict_row, connect_timeout=5) as c:
            row = c.execute('SELECT current_database() AS db,current_user,pg_backend_pid() AS pid, '
                            'rolsuper,rolcreaterole,rolcreatedb,rolbypassrls FROM pg_roles '
                            'WHERE rolname=current_user').fetchone()
            if any(row[k] for k in ('rolsuper', 'rolcreaterole', 'rolcreatedb', 'rolbypassrls')):
                raise RuntimeError('Unexpected runtime privilege.')
            print(dict(row))
    return 0


def main():
    parser = argparse.ArgumentParser(description='Local atcsdl HR lab operator CLI')
    parser.add_argument('command', choices=['prepare', 'init', 'seed', 'check'])
    args = parser.parse_args()
    if args.command == 'prepare':
        prepare()
        return 0
    with connect_bootstrap() as conn:
        if args.command == 'init':
            initialize(conn)
        elif args.command == 'seed':
            seed(conn)
        elif args.command == 'check':
            return check(conn)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (psycopg.Error, RuntimeError, KeyError) as error:
        # Do not print database messages: DDL or connection errors can include secrets.
        print(f'Lab CLI stopped ({type(error).__name__}). Check local configuration and database health.')
        raise SystemExit(1) from None
