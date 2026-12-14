import re
import sqlite3
import pytest
import app_seguro as app_mod


@pytest.fixture
def client():
    app_mod.app.config['TESTING'] = True
    with app_mod.app.test_client() as c:
        yield c


def _token(client):
    """Obtiene un csrf_token valido haciendo GET al login."""
    html = client.get('/login').get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([a-f0-9]+)"', html).group(1)


def test_sqli_ya_no_funciona(client):
    tok = _token(client)
    r = client.post('/login', data={
        'username': 'cualquiera',
        'password': "' OR '1'='1' -- ",
        'csrf_token': tok,
    })
    # No debe redirigir al dashboard (302) -> queda en el login con error
    assert r.status_code == 200
    assert b'Invalid credentials' in r.data


def test_login_valido_funciona(client):
    tok = _token(client)
    r = client.post('/login', data={
        'username': 'admin', 'password': 'password', 'csrf_token': tok,
    })
    assert r.status_code == 302
    assert '/dashboard' in r.headers['Location']


def test_csrf_sin_token_es_rechazado(client):
    client.get('/login')  # crea sesion con token
    r = client.post('/login', data={'username': 'admin', 'password': 'password'})
    assert r.status_code == 400


def test_cabeceras_de_seguridad(client):
    h = client.get('/login').headers
    assert h.get('X-Frame-Options') == 'DENY'
    assert h.get('X-Content-Type-Options') == 'nosniff'
    assert 'Content-Security-Policy' in h
    assert 'Werkzeug' not in h.get('Server', '')


def test_passwords_hasheadas(client):
    conn = sqlite3.connect('example.db')
    pw = conn.execute("SELECT password FROM users WHERE username='admin'").fetchone()[0]
    conn.close()
    # No es texto plano ni el SHA-256 conocido de 'password'
    assert pw != 'password'
    assert pw != '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8'
    assert pw.startswith('pbkdf2:') or pw.startswith('scrypt:')


def test_debug_apagado():
    assert app_mod.app.debug is False


def test_xss_en_comentario_se_escapa(client):
    tok = _token(client)
    client.post('/login', data={'username': 'admin', 'password': 'password', 'csrf_token': tok})
    with client.session_transaction() as s:
        tok2 = s['csrf_token']
    payload = "<script>alert('XSS')</script>"
    client.post('/submit_comment', data={'comment': payload, 'csrf_token': tok2})
    html = client.get('/dashboard').get_data(as_text=True)
    assert "<script>alert('XSS')</script>" not in html
    assert "&lt;script&gt;" in html
