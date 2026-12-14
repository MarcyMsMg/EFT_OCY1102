import os
import re
import secrets
import sqlite3

from flask import (Flask, abort, redirect, render_template_string, request,
                   session, url_for)
from werkzeug.security import check_password_hash

app = Flask(__name__)

# --- Configuracion de seguridad de la sesion ---------------------------------
# La clave se toma de una variable de entorno para que sea ESTABLE entre
# reinicios (asi no se invalidan las sesiones). Si no existe, se genera una
# temporal solo para desarrollo.
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # la cookie no es accesible por JavaScript
    SESSION_COOKIE_SAMESITE="Lax",  # no se envia en peticiones cross-site
    # SESSION_COOKIE_SECURE=True,    # activar cuando se sirva por HTTPS
)

MAX_LEN = 500  # limite de longitud para entradas de texto


def get_db_connection():
    conn = sqlite3.connect('example.db')
    conn.row_factory = sqlite3.Row
    return conn


def get_csrf_token():
    """Genera (si no existe) y devuelve el token CSRF de la sesion actual."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


def csrf_ok():
    """Compara el token del formulario con el de la sesion en tiempo constante."""
    enviado = request.form.get('csrf_token', '')
    real = session.get('csrf_token', '')
    return bool(real) and secrets.compare_digest(enviado, real)


@app.after_request
def set_security_headers(response):
    """Cabeceras de seguridad aplicadas a TODAS las respuestas."""
    response.headers['X-Frame-Options'] = 'DENY'                     # anti-clickjacking
    response.headers['X-Content-Type-Options'] = 'nosniff'          # anti MIME-sniffing
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' https://maxcdn.bootstrapcdn.com; "
        "script-src 'self'"
    )
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Server'] = 'WebServer'  # oculta version de Werkzeug
    return response


@app.route('/')
def index():
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Welcome</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome to the Example Application!</h1>
                <p class="lead">This is the home page. Please <a href="/login">login</a>.</p>
            </div>
        </body>
        </html>
    ''')


LOGIN_TEMPLATE = '''
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
        <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
        <title>Login</title>
    </head>
    <body>
        <div class="container">
            <h1 class="mt-5">Login</h1>
            {% if error %}
            <div class="alert alert-danger" role="alert">{{ error }}</div>
            {% endif %}
            <form method="post">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <div class="form-group">
                    <label for="username">Username</label>
                    <input type="text" class="form-control" id="username" name="username" maxlength="50">
                </div>
                <div class="form-group">
                    <label for="password">Password</label>
                    <input type="password" class="form-control" id="password" name="password">
                </div>
                <button type="submit" class="btn btn-primary">Login</button>
            </form>
        </div>
    </body>
    </html>
'''


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        # 1) Proteccion CSRF
        if not csrf_ok():
            abort(400)

        # 2) Validacion de entrada (programacion defensiva)
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password or len(username) > 50:
            return render_template_string(
                LOGIN_TEMPLATE, error="Datos invalidos.",
                csrf_token=get_csrf_token())

        # 3) Consulta PARAMETRIZADA: los datos nunca se mezclan con el SQL
        conn = get_db_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        # 4) Verificacion del hash (PBKDF2 + sal)
        if user and check_password_hash(user['password'], password):
            session.clear()                       # evita session fixation
            session['user_id'] = user['id']
            session['role'] = user['role']
            session['csrf_token'] = secrets.token_hex(32)  # token nuevo
            return redirect(url_for('dashboard'))

        return render_template_string(
            LOGIN_TEMPLATE, error="Invalid credentials!",
            csrf_token=get_csrf_token())

    return render_template_string(LOGIN_TEMPLATE, error=None,
                                  csrf_token=get_csrf_token())


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db_connection()
    comments = conn.execute(
        "SELECT comment FROM comments WHERE user_id = ?", (user_id,)).fetchall()
    conn.close()

    # Las variables se pasan como argumentos de Jinja2: autoescape activo -> sin XSS
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Dashboard</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome, user {{ user_id }}!</h1>
                <form action="/submit_comment" method="post">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                    <div class="form-group">
                        <label for="comment">Comment</label>
                        <textarea class="form-control" id="comment" name="comment" rows="3" maxlength="500"></textarea>
                    </div>
                    <button type="submit" class="btn btn-primary">Submit Comment</button>
                </form>
                <h2 class="mt-5">Your Comments</h2>
                <ul class="list-group">
                    {% for comment in comments %}
                        <li class="list-group-item">{{ comment['comment'] }}</li>
                    {% endfor %}
                </ul>
            </div>
        </body>
        </html>
    ''', user_id=user_id, comments=comments, csrf_token=get_csrf_token())


@app.route('/submit_comment', methods=['POST'])
def submit_comment():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # Proteccion CSRF
    if not csrf_ok():
        abort(400)

    # Validacion de entrada
    comment = request.form.get('comment', '').strip()
    if not comment or len(comment) > MAX_LEN:
        return redirect(url_for('dashboard'))

    user_id = session['user_id']
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO comments (user_id, comment) VALUES (?, ?)",
        (user_id, comment))   # parametrizado
    conn.commit()
    conn.close()

    return redirect(url_for('dashboard'))


@app.route('/admin')
def admin():
    # Control de acceso basado en rol (autorizacion)
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
            <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet">
            <title>Admin Panel</title>
        </head>
        <body>
            <div class="container">
                <h1 class="mt-5">Welcome to the admin panel!</h1>
            </div>
        </body>
        </html>
    ''')


if __name__ == '__main__':
    # debug=False: no se expone la consola de Werkzeug ni trazas
    app.run(debug=False)
