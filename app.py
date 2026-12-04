"""Aplicacion Flask de ejemplo para la EV3 de OCY1102 (VERSION CORREGIDA).

Correcciones aplicadas tras el analisis del pipeline DevSecOps:
- XSS reflejado (ZAP): se escapa la entrada con markupsafe.escape.
- Inyeccion SQL (ZAP): consulta parametrizada y validacion de tipo.
- Exposicion de errores: mensaje generico sin detalle de la BD.
- Secreto en el codigo (SonarQube): SECRET_KEY desde variable de entorno.
- Modo debug y escucha en todas las interfaces (SonarQube): configurables
  por entorno y desactivados por defecto.
- Proteccion CSRF con Flask-WTF (SonarQube S4502).
- Cabeceras de seguridad (ZAP): CSP, X-Frame-Options, X-Content-Type-Options
  y cabecera Server sin version.
"""
import os
import re
import secrets
import sqlite3

from flask import Flask, abort, request
from flask_wtf.csrf import CSRFProtect
from markupsafe import escape
from prometheus_client import Counter, make_wsgi_app
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.serving import WSGIRequestHandler

# No revelar version de Werkzeug/Python en la cabecera Server (alerta ZAP)
WSGIRequestHandler.server_version = "SecureDev"
WSGIRequestHandler.sys_version = ""

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
csrf = CSRFProtect(app)  # Proteccion CSRF para cualquier formulario/metodo POST (SonarQube S4502)

# Metricas para Prometheus / Grafana
REQUESTS = Counter("app_requests_total", "Solicitudes HTTP", ["endpoint", "status"])
SUSPICIOUS = Counter("app_suspicious_requests_total",
                     "Solicitudes con patrones de ataque", ["tipo"])

ATTACK_PATTERNS = {
    "xss": re.compile(r"<\s*script|javascript:|onerror\s*=", re.I),
    "sqli": re.compile(r"('|%27)\s*(or|and|union)|union\s+select|--", re.I),
}
KNOWN_ENDPOINTS = {"/", "/hello", "/user"}


def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT, email TEXT)")
    conn.executemany("INSERT INTO users VALUES (?, ?, ?)", [
        (1, "ana", "ana@securedev.local"),
        (2, "bruno", "bruno@securedev.local"),
        (3, "carla", "carla@securedev.local"),
    ])
    return conn


@app.before_request
def detect_attacks():
    """Cuenta solicitudes con patrones de XSS o SQLi (monitoreo de seguridad)."""
    raw = request.query_string.decode(errors="ignore")
    for tipo, pattern in ATTACK_PATTERNS.items():
        if pattern.search(raw) or pattern.search(request.full_path):
            SUSPICIOUS.labels(tipo=tipo).inc()


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    endpoint = request.path if request.path in KNOWN_ENDPOINTS else "otro"
    REQUESTS.labels(endpoint=endpoint, status=response.status_code).inc()
    return response


@app.route("/")
def index():
    return ('<h1>SecureDev demo</h1>'
            '<a href="/hello?name=invitado">Saludo</a> | '
            '<a href="/user?id=1">Usuario</a>')


@app.route("/hello")
def hello():
    name = request.args.get("name", "invitado")
    return f"Hello, {escape(name)}!"


@app.route("/user")
def user():
    user_id = request.args.get("id", "1")
    if not user_id.isdigit():
        abort(400, "El parametro id debe ser numerico")
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, name, email FROM users WHERE id = ?", (int(user_id),)
        ).fetchall()
    except sqlite3.Error:
        app.logger.exception("Error de base de datos")
        abort(500, "Error interno")
    if not rows:
        abort(404, "Usuario no encontrado")
    return {"resultado": [{"id": r[0], "name": r[1], "email": r[2]} for r in rows]}


app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {"/metrics": make_wsgi_app()})

if __name__ == "__main__":
    app.run(
        host=os.environ.get("APP_HOST", "127.0.0.1"),
        port=int(os.environ.get("APP_PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1",
    )
