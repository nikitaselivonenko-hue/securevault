import os
import base64
import secrets
import sqlite3
import re
from datetime import datetime, timedelta
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, jsonify, session, abort
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_wtf.csrf import CSRFProtect, generate_csrf
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_mail import Mail, Message
import bcrypt
import pyotp

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['DATABASE'] = 'securevault.db'

# Flask-Mail конфигурация
app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'])
mail = Mail(app)

csrf = CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

def get_db():
    db = sqlite3.connect(app.config['DATABASE'])
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    return db

def init_db():
    with app.app_context():
        db = get_db()
        db.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                vault_salt TEXT NOT NULL,
                is_email_confirmed INTEGER DEFAULT 0,
                email_confirmation_token TEXT,
                totp_secret TEXT,
                totp_enabled INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                service_name TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_data TEXT NOT NULL,
                note TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                event TEXT NOT NULL,
                ip_address TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        ''')
        db.commit()

class User(UserMixin):
    def __init__(self, user_id, email, vault_salt):
        self.id = user_id
        self.email = email
        self.vault_salt = vault_salt

@login_manager.user_loader
def load_user(user_id):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row:
        return User(row['id'], row['email'], row['vault_salt'])
    return None

def log_event(user_id, event, ip=None):
    if ip is None:
        ip = request.remote_addr
    db = get_db()
    db.execute("INSERT INTO audit_log (user_id, event, ip_address) VALUES (?, ?, ?)",
               (user_id, event, ip))
    db.commit()

def send_email(subject, recipient, html_body):
    if not app.config['MAIL_USERNAME']:
        print(f"Email would be sent to {recipient}: {subject}\n{html_body}")
        return
    msg = Message(subject, recipients=[recipient], html=html_body)
    mail.send(msg)

# ------------------ Маршруты ------------------

@app.route('/')
def index():
    return redirect(url_for('vault'))

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for('vault'))

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if not email or not password:
            flash('Email и пароль обязательны', 'danger')
            return render_template('register.html')
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            flash('Некорректный email', 'danger')
            return render_template('register.html')
        if len(password) < 8:
            flash('Пароль должен быть не менее 8 символов', 'danger')
            return render_template('register.html')

        db = get_db()
        if db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
            flash('Пользователь с таким email уже существует', 'danger')
            return render_template('register.html')

        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))
        vault_salt = base64.b64encode(os.urandom(16)).decode('utf-8')
        confirmation_token = secrets.token_urlsafe(32)

        db.execute(
            "INSERT INTO users (email, password_hash, vault_salt, email_confirmation_token) VALUES (?, ?, ?, ?)",
            (email, password_hash.decode('utf-8'), vault_salt, confirmation_token)
        )
        db.commit()

        confirm_url = url_for('confirm_email', token=confirmation_token, _external=True)
        html_body = f'''
            <h2>Подтверждение регистрации SecureVault</h2>
            <p>Для активации аккаунта перейдите по ссылке:</p>
            <a href="{confirm_url}">{confirm_url}</a>
            <p>Ссылка действительна в течение 24 часов.</p>
        '''
        send_email("Подтвердите регистрацию SecureVault", email, html_body)

        flash('Регистрация почти завершена! Проверьте почту для подтверждения email.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/confirm/<token>')
def confirm_email(token):
    db = get_db()
    user_row = db.execute("SELECT * FROM users WHERE email_confirmation_token = ?", (token,)).fetchone()
    if not user_row:
        flash('Неверная или устаревшая ссылка подтверждения.', 'danger')
        return redirect(url_for('login'))

    db.execute("UPDATE users SET is_email_confirmed = 1, email_confirmation_token = NULL WHERE id = ?",
               (user_row['id'],))
    db.commit()
    flash('Email подтверждён! Теперь вы можете войти.', 'success')
    log_event(user_row['id'], "Email confirmed")
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('vault'))

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        db = get_db()
        user_row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if not user_row or not bcrypt.checkpw(password.encode('utf-8'), user_row['password_hash'].encode('utf-8')):
            flash('Неверный email или пароль', 'danger')
            return render_template('login.html')

        if not user_row['is_email_confirmed']:
            flash('Email не подтверждён. Проверьте почту.', 'danger')
            return render_template('login.html')

        if user_row['totp_enabled']:
            session['pending_login_user_id'] = user_row['id']
            return redirect(url_for('verify_totp_login'))

        user = User(user_row['id'], user_row['email'], user_row['vault_salt'])
        login_user(user, remember=True)
        log_event(user.id, "Login")
        flash('Вход выполнен', 'success')
        return redirect(url_for('vault'))

    return render_template('login.html')

@app.route('/verify-totp-login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def verify_totp_login():
    pending_user_id = session.get('pending_login_user_id')
    if not pending_user_id:
        return redirect(url_for('login'))

    if request.method == 'POST':
        code = request.form.get('totp_code', '')
        db = get_db()
        user_row = db.execute("SELECT * FROM users WHERE id = ?", (pending_user_id,)).fetchone()
        if not user_row:
            session.pop('pending_login_user_id', None)
            return redirect(url_for('login'))

        totp = pyotp.TOTP(user_row['totp_secret'])
        if totp.verify(code):
            user = User(user_row['id'], user_row['email'], user_row['vault_salt'])
            login_user(user, remember=True)
            session.pop('pending_login_user_id', None)
            log_event(user.id, "Login with TOTP")
            flash('Вход выполнен', 'success')
            return redirect(url_for('vault'))
        else:
            flash('Неверный код TOTP', 'danger')

    return render_template('verify_totp_login.html')

@app.route('/logout')
@login_required
def logout():
    log_event(current_user.id, "Logout")
    logout_user()
    session.pop('pending_login_user_id', None)
    return redirect(url_for('login'))

@app.route('/vault')
@login_required
def vault():
    db = get_db()
    entries = db.execute(
        "SELECT id, service_name, username, note, created_at FROM passwords WHERE user_id = ? ORDER BY created_at DESC",
        (current_user.id,)
    ).fetchall()
    totp_enabled = db.execute("SELECT totp_enabled FROM users WHERE id = ?", (current_user.id,)).fetchone()['totp_enabled']
    return render_template('vault.html', entries=entries, vault_salt=current_user.vault_salt, totp_enabled=totp_enabled)

@app.route('/api/add_entry', methods=['POST'])
@login_required
def add_entry():
    data = request.get_json()
    if not data:
        return jsonify(success=False, error="No data"), 400

    service_name = data.get('service_name', '').strip()
    username = data.get('username', '').strip()
    encrypted_data = data.get('encrypted_data', '')
    note = data.get('note', '').strip()

    if not service_name or not username or not encrypted_data:
        return jsonify(success=False, error="Missing fields"), 400

    db = get_db()
    db.execute(
        "INSERT INTO passwords (user_id, service_name, username, encrypted_data, note) VALUES (?, ?, ?, ?, ?)",
        (current_user.id, service_name, username, encrypted_data, note)
    )
    db.commit()
    log_event(current_user.id, "Added password entry")
    new_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    return jsonify(success=True, id=new_id)

@app.route('/api/get_entry/<int:entry_id>')
@login_required
def get_entry(entry_id):
    db = get_db()
    entry = db.execute(
        "SELECT * FROM passwords WHERE id = ? AND user_id = ?",
        (entry_id, current_user.id)
    ).fetchone()
    if not entry:
        return jsonify(success=False, error="Entry not found"), 404
    log_event(current_user.id, "Viewed password entry")
    return jsonify({
        'success': True,
        'service_name': entry['service_name'],
        'username': entry['username'],
        'encrypted_data': entry['encrypted_data'],
        'note': entry['note']
    })

@app.route('/api/delete_entry/<int:entry_id>', methods=['POST'])
@login_required
def delete_entry(entry_id):
    db = get_db()
    if not db.execute("SELECT id FROM passwords WHERE id = ? AND user_id = ?", (entry_id, current_user.id)).fetchone():
        return jsonify(success=False, error="Not found"), 404
    db.execute("DELETE FROM passwords WHERE id = ?", (entry_id,))
    db.commit()
    log_event(current_user.id, "Deleted password entry")
    return jsonify(success=True)

@app.route('/api/csrf_token')
@login_required
def csrf_token():
    return jsonify(csrf_token=generate_csrf())

@app.route('/setup-totp', methods=['GET', 'POST'])
@login_required
def setup_totp():
    db = get_db()
    user_row = db.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()
    if request.method == 'POST':
        code = request.form.get('totp_code', '')
        if user_row['totp_secret']:
            totp = pyotp.TOTP(user_row['totp_secret'])
            if totp.verify(code):
                db.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (current_user.id,))
                db.commit()
                log_event(current_user.id, "TOTP enabled")
                flash('Двухфакторная аутентификация включена!', 'success')
                return redirect(url_for('vault'))
            else:
                flash('Неверный код. Попробуйте ещё раз.', 'danger')
        else:
            flash('Секретный ключ не найден.', 'danger')
            return redirect(url_for('setup_totp'))

    if user_row['totp_enabled']:
        flash('Двухфакторная аутентификация уже включена.', 'info')
        return redirect(url_for('vault'))

    if not user_row['totp_secret']:
        secret = pyotp.random_base32()
        db.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, current_user.id))
        db.commit()
        user_row = db.execute("SELECT * FROM users WHERE id = ?", (current_user.id,)).fetchone()
    else:
        secret = user_row['totp_secret']

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=current_user.email, issuer_name="SecureVault")

    return render_template('setup_totp.html', 
                           secret=secret, 
                           provisioning_uri=provisioning_uri,
                           totp_enabled=user_row['totp_enabled'])

@app.route('/disable-totp', methods=['POST'])
@login_required
def disable_totp():
    db = get_db()
    db.execute("UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?", (current_user.id,))
    db.commit()
    log_event(current_user.id, "TOTP disabled")
    flash('Двухфакторная аутентификация отключена.', 'success')
    return redirect(url_for('vault'))

@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404

if __name__ == '__main__':
    init_db()
    app.run(debug=True)
