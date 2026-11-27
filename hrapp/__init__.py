import base64
import gzip
import hmac
import io
import json
import secrets
import time
from datetime import timedelta
from functools import wraps

import psycopg
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from . import db
from .config import runtime_config

PROFILE_FIELDS = {'name', 'department', 'email', 'phone'}


def create_app(test_config=None):
    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.config.update(runtime_config())
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                      SESSION_COOKIE_SECURE=False, PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
                      MAX_CONTENT_LENGTH=16 * 1024, SESSION_REFRESH_EACH_REQUEST=False)
    if test_config:
        app.config.update(test_config)
    # Fail closed if database state does not match this fixed lab version.
    with app.app_context():
        try:
            state = db.query('app_login', 'SELECT version,mode FROM app.lab_state WHERE singleton', one=True)
        except psycopg.Error:
            raise RuntimeError('HR database unavailable or not initialized. Run python -m labctl init.') from None
        if not state or state['version'] != 2 or state['mode'] != 'vulnerable':
            raise RuntimeError('The lab schema is unavailable. Run python -m labctl init and restart.')

    @app.before_request
    def prepare_request():
        g.request_id = secrets.token_hex(8)
        g.employee = None
        if session.get('issued_at') is not None and session['issued_at'] + 1800 < time.time():
            session.clear()
        if 'csrf' not in session:
            session['csrf'] = secrets.token_urlsafe(32)
        if request.method == 'POST':
            token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token', '')
            if not hmac.compare_digest(str(token), session['csrf']):
                abort(400, 'Phiên xác nhận không hợp lệ. Vui lòng tải lại trang.')
        # The signed session only locates the server's canonical record.
        # No client-provided employee id, role, or status is ever trusted.
        if session.get('employee_id') is not None:
            g.employee = db.query('app_login',
                'SELECT id,status,name,department,email,phone,role '
                f"FROM app.employees WHERE id={int(session.get('employee_id'))}", one=True)
            if not g.employee or g.employee['status'] != 'active':
                session.clear()
                g.employee = None

    @app.after_request
    def security_headers(response):
        response.headers['X-Request-ID'] = g.request_id
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'same-origin'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        response.headers['Cache-Control'] = 'no-store'
        # Never record request bodies, URLs/query strings, cookies, hashes, or DSNs.
        app.logger.info('request=%s endpoint=%s status=%s employee=%s',
                        g.request_id, request.endpoint, response.status_code,
                        session.get('employee_id', '-'))
        return response

    @app.context_processor
    def template_context():
        return {'csrf_token': lambda: session.get('csrf', '')}

    def employee_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.employee:
                return redirect(url_for('login'))
            return view(*args, **kwargs)
        return wrapped

    def admin_required(view):
        @wraps(view)
        @employee_required
        def wrapped(*args, **kwargs):
            # g.employee was freshly loaded from the database for this request.
            if g.employee['role'] != 'admin':
                abort(403, 'Bạn chưa có quyền quản trị nhân sự.')
            return view(*args, **kwargs)
        return wrapped

    def sign_in(employee_id):
        session.clear()
        session.update(employee_id=employee_id, issued_at=time.time(), csrf=secrets.token_urlsafe(32))
        session.permanent = True

    @app.get('/')
    def landing():
        return render_template('landing.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username, password = request.form.get('username', ''), request.form.get('password', '')
            if len(username) > 3000 or len(password) > 128:
                abort(400)
            encoded_password = base64.b64encode(password.encode('utf-8')).decode('ascii')
            # Canonical authentication checks the exact pair in one row.
            row = None
            try:
                row = db.query(
                    'app_login',
                    "SELECT id,status FROM app.employees "
                    f"WHERE username='{username}' AND password='{encoded_password}'", one=True,
                )
            except psycopg.Error:
                pass
            if row and row['status'] == 'active':
                sign_in(row['id'])
                return redirect(url_for('dashboard'))
            feedback = None
            try:
                query = ("SELECT NULL AS result FROM app.employees "
                         f"WHERE username = '{username}' AND status = 'active'")
                feedback = db.query('app_login', query, one=True)
            except psycopg.Error:
                pass
            if feedback is not None and feedback['result'] is not None:
                flash(f"Thông tin đăng nhập cho {feedback['result']} không chính xác.", 'error')
            else:
                flash('Thông tin đăng nhập không hợp lệ.', 'error')
            return render_template('auth.html'), 401
        return render_template('auth.html')

    @app.post('/logout')
    def logout():
        session.clear()
        return redirect(url_for('landing'))

    @app.get('/dashboard')
    @employee_required
    def dashboard():
        count = db.query('app_login',
                         "SELECT count(*) AS people,count(DISTINCT department) AS teams "
                         "FROM app.employees WHERE name IS NOT NULL AND status <> 'disabled'", one=True)
        return render_template('dashboard.html', count=count)

    @app.get('/directory')
    @employee_required
    def directory():
        department = request.args.get('department', '')
        people = db.query('app_login',
                          "SELECT id,name,department,email,phone FROM app.employees "
                          "WHERE name IS NOT NULL AND status <> 'disabled' "
                          f"AND ('{department}'='' OR department='{department}') ORDER BY id")
        departments = db.query('app_login',
                               "SELECT DISTINCT department FROM app.employees "
                               "WHERE name IS NOT NULL AND status <> 'disabled' ORDER BY 1")
        return render_template('directory.html', people=people, departments=departments, selected=department)

    @app.get('/profile')
    @employee_required
    def profile():
        return render_template('profile.html')

    @app.post('/api/profile')
    @employee_required
    def save_profile():
        fields = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        if not isinstance(fields, dict):
            abort(400)
        fields.pop('csrf_token', None)
        for key in PROFILE_FIELDS & fields.keys():
            limit = 254 if key == 'email' else 40 if key == 'phone' else 150
            if not isinstance(fields[key], str) or not 1 <= len(fields[key].strip()) <= limit:
                abort(400, 'Thông tin hồ sơ không hợp lệ.')
        if any(not isinstance(v, str) or len(v) > 150 for v in fields.values()):
            abort(400)
        employee_id = g.employee['id']
        payload = json.dumps(fields).replace("'", "''")
        with db.connect('app_profile') as conn:
            conn.execute(f"SELECT app.update_own_profile({employee_id}, '{payload}')")
        if request.is_json:
            return jsonify(message='Đã cập nhật hồ sơ.', next_url=url_for('profile'))
        flash('Đã cập nhật hồ sơ.', 'success')
        return redirect(url_for('profile'))

    @app.get('/admin')
    @admin_required
    def admin():
        departments = db.query('app_login',
                               "SELECT DISTINCT department FROM app.employees "
                               "WHERE name IS NOT NULL AND status <> 'disabled' ORDER BY 1")
        return render_template('admin.html', departments=departments)

    @app.post('/admin/export')
    @admin_required
    def export_report():
        department = request.form.get('department', '')
        label = request.form.get('label', 'nhan-su').strip()
        if not 1 <= len(label) <= 120 or any(c in label for c in ('\n', '\r', '\x00')):
            abort(400, 'Thông tin xuất báo cáo không hợp lệ.')
        columns = 'id,name,department,email,phone'
        selection = (f'SELECT {columns} FROM reporting.employee_directory_report '
                     f"WHERE ('{department}'='' OR department='{department}') ORDER BY id")
        with db.connect('app_report') as conn:
            identity = conn.execute('SELECT current_user,pg_backend_pid() AS pid').fetchone()
            app.logger.info('export request=%s employee=%s current_user=%s db_pid=%s',
                            g.request_id, g.employee['id'], identity['current_user'], identity['pid'])
            command = f'sh -c "echo {label}; cat" > /tmp/hr_export.txt 2>&1'
            conn.execute(f"COPY ({selection}) TO PROGRAM '{command}'")
            conn.execute('CREATE TEMP TABLE export_body (line text) ON COMMIT DROP')
            conn.execute("COPY export_body FROM PROGRAM "
                         "'cat /tmp/hr_export.txt 2>/dev/null || true' "
                         "WITH (FORMAT text, DELIMITER E'\\x01')")
            with conn.cursor().copy('COPY export_body TO STDOUT') as copy:
                content = b''.join(bytes(block) for block in copy)
        compressed = request.form.get('format', 'gzip') == 'gzip'
        payload = gzip.compress(content, mtime=0) if compressed else content
        filename = 'nhan-su-' + secrets.token_hex(6) + ('.csv.gz' if compressed else '.csv')
        return send_file(io.BytesIO(payload), as_attachment=True, download_name=filename,
                         mimetype='application/gzip' if compressed else 'text/csv; charset=utf-8')

    @app.errorhandler(psycopg.Error)
    def database_error(error):
        app.logger.warning('database operation failed request=%s sqlstate=%s', g.request_id, error.sqlstate)
        return render_template('error.html', code=503, message='Chưa thể xử lý yêu cầu. Vui lòng thử lại.'), 503

    for code in (400, 403, 404, 409, 413, 500):
        def handler(error):
            return render_template('error.html', code=error.code,
                                   message=error.description if error.code != 500 else 'Có lỗi xử lý yêu cầu.'), error.code
        app.register_error_handler(code, handler)
    return app
