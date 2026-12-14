import sqlite3
from werkzeug.security import generate_password_hash

# Conexion a la base de datos (se crea si no existe)
conn = sqlite3.connect('example.db')
c = conn.cursor()

# Partimos limpio para poder recrear la BD de forma reproducible
c.execute('DROP TABLE IF EXISTS comments')
c.execute('DROP TABLE IF EXISTS users')

# Tabla de usuarios. username UNIQUE evita duplicados.
c.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
''')

# Contrasenas con hash fuerte (PBKDF2 + sal por usuario, via Werkzeug)
c.execute(
    'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
    ('admin', generate_password_hash('password'), 'admin'))
c.execute(
    'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
    ('user', generate_password_hash('password'), 'user'))

# Tabla de comentarios
c.execute('''
    CREATE TABLE comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        comment TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )
''')

conn.commit()
conn.close()
print("Base de datos y tablas (seguras) creadas con exito.")
