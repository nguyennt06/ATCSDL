import base64
import logging
import os
import secrets

import psycopg
import pytest
from psycopg.rows import dict_row

from hrapp import create_app
from labctl.__main__ import ROOT, connect_bootstrap


class LabFixture(dict):
    def __repr__(self):
        return '<LabFixture: synthetic credentials redacted>'


@pytest.fixture(scope='session')
def provisioned():
    if os.environ.get('LAB_TESTS') != '1':
        pytest.skip('Set LAB_TESTS=1 to allow integration tests to modify only their synthetic records.')
    try:
        conn = connect_bootstrap()
    except (RuntimeError, psycopg.Error):
        pytest.fail('Cannot reach the intended atcsdl database; no database was initialized.', pytrace=False)
    state = conn.execute(
        "SELECT version,mode,to_regclass('app.employees') IS NOT NULL AS ready "
        "FROM app.lab_state WHERE singleton"
    ).fetchone()
    if not state or state['version'] != 2 or state['mode'] != 'vulnerable' or not state['ready']:
        conn.close()
        pytest.fail('Expected the initialized atcsdl lab at schema version 2.', pytrace=False)
    conn.commit()
    yield conn
    conn.close()


@pytest.fixture(scope='session')
def lab(provisioned):
    conn = provisioned
    suffix = secrets.token_hex(5)
    password = secrets.token_urlsafe(24)
    username = f'test.{suffix}'
    employee_ids = []
    for name, active in (('Synthetic Test Employee', True), ('Synthetic Other Employee', False)):
        row = conn.execute(
            'INSERT INTO app.employees(username,name,department,email,phone,password,status,role) '
            'VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id',
            (username if active else None, name, 'Test Team', f'{suffix}.{len(employee_ids)}@gmail.com',
             '+1-202-555-0188', base64.b64encode(password.encode()).decode() if active else None,
             'active' if active else 'disabled', 'employee'),
        ).fetchone()
        employee_ids.append(row['id'])
    employee_id, other_id = employee_ids
    conn.commit()
    app = create_app({'TESTING': True})
    output = ROOT / 'test-results'
    output.mkdir(exist_ok=True)
    handler = logging.FileHandler(output / 'application.log', mode='w', encoding='utf-8')
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)
    context = LabFixture({
        'app': app, 'version': 'single-vulnerable', 'username': username,
        'password': password, 'employee_id': employee_id, 'other_id': other_id,
        'created_employee_ids': list(employee_ids), 'conn': conn,
    })
    yield context
    app.logger.removeHandler(handler)
    handler.close()
    conn.execute('DELETE FROM app.employees WHERE id=ANY(%s)', (context['created_employee_ids'],))
    conn.commit()


@pytest.fixture
def client(lab):
    lab['conn'].execute("UPDATE app.employees SET role='employee' WHERE id=%s", (lab['employee_id'],))
    lab['conn'].commit()
    return lab['app'].test_client()


@pytest.fixture
def runtime(lab):
    def connection(role):
        return psycopg.connect(lab['app'].config[role.upper() + '_DSN'], row_factory=dict_row)
    return connection


def token(client, path='/login'):
    client.get(path)
    with client.session_transaction() as session:
        return session['csrf']


def login(client, lab):
    return client.post('/login', data={
        'csrf_token': token(client, '/login'),
        'username': lab['username'], 'password': lab['password'],
    })
