"""Aplicacion Flask de ejemplo para la EV3 de OCY1102 (VERSION VULNERABLE).

Contiene vulnerabilidades intencionales para que el pipeline DevSecOps
las detecte: XSS reflejado, inyeccion SQL, clave secreta en el codigo y
modo debug activo.
"""
import re
import sqlite3

from flask import Flask, request
from prometheus_client import Counter, make_wsgi_app
from werkzeug.middleware.dispatcher import DispatcherMiddleware

app = Flask(__name__)
app.config["SECRET_KEY"] = "super-secreto-123"  # VULNERABLE: secreto en el codigo

# Metricas para Prometheus / Grafana
REQUESTS = Counter("app_requests_total", "Solicitudes HTTP", ["endpoint", "status"])
SUSPICIOUS = Counter("app_suspicious_requests_total",
                     "Solicitudes con patrones de ataque", ["tipo"])

ATTACK_PATTERNS = {
    "xss": re.compile(r"<\s*script|javascript:|onerror\s*=", re.I),
    "sqli": re.compile(r"('|%27)\s*(or|and|union)|union\s+select|--", re.I),
}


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
def count_request(response):
    REQUESTS.labels(endpoint=request.path, status=response.status_code).inc()
    return response


@app.route("/")
def index():
    return ('<h1>SecureDev demo</h1>'
            '<a href="/hello?name=invitado">Saludo</a> | '
            '<a href="/user?id=1">Usuario</a>')


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return f"Hello, {name}!"  # VULNERABLE: XSS reflejado


@app.route("/user")
def user():
    user_id = request.args.get("id", "1")
    conn = get_db()
    query = f"SELECT id, name, email FROM users WHERE id = {user_id}"  # VULNERABLE: SQLi
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.Error as exc:
        return f"Error de base de datos: {exc}", 500  # VULNERABLE: expone el error
    return {"resultado": [{"id": r[0], "name": r[1], "email": r[2]} for r in rows]}


app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {"/metrics": make_wsgi_app()})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)  # VULNERABLE: debug activo
