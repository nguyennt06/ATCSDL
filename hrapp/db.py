import psycopg
from flask import current_app
from psycopg.rows import dict_row


def connect(role):
    # The login feedback query allows time-based recon (pg_sleep), so give it headroom.
    statement_timeout = 12000 if role == 'app_login' else 5000
    return psycopg.connect(current_app.config[role.upper() + '_DSN'], row_factory=dict_row,
                           connect_timeout=5, options=f'-c statement_timeout={statement_timeout}')


def query(role, statement, params=None, one=False):
    with connect(role) as conn:
        cursor = conn.execute(statement, params)
        return cursor.fetchone() if one else cursor.fetchall()
