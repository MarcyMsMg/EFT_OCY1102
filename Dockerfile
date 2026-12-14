FROM python:3.12-slim

WORKDIR /app

# Dependencias (ya en versiones seguras)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Codigo de la aplicacion
COPY . .

# Inicializa la base de datos con contrasenas hasheadas
RUN python create_db_seguro.py

EXPOSE 5000

# Clave estable para la sesion (en produccion: inyectar por entorno/secreto)
ENV SECRET_KEY=eft-secret-cambiar-en-produccion

# Sirve la app en todas las interfaces del contenedor, con debug apagado
CMD ["flask", "--app", "app_seguro", "run", "--host=0.0.0.0", "--port=5000"]
