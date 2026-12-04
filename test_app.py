from app import app


def client():
    return app.test_client()


def test_index_responde_200():
    assert client().get("/").status_code == 200


def test_hello_responde_200():
    resp = client().get("/hello?name=TEST")
    assert resp.status_code == 200
    assert b"Hello, TEST!" in resp.data


def test_user_existente():
    resp = client().get("/user?id=1")
    assert resp.status_code == 200
    assert resp.get_json()["resultado"][0]["name"] == "ana"


def test_metricas_expuestas():
    resp = client().get("/metrics")
    assert resp.status_code == 200
    assert b"app_requests_total" in resp.data


# --- Pruebas de regresion de seguridad (correcciones EV3) ---

def test_xss_reflejado_se_escapa():
    resp = client().get("/hello?name=<script>alert(1)</script>")
    assert b"<script>" not in resp.data
    assert b"&lt;script&gt;" in resp.data


def test_sqli_union_rechazada():
    resp = client().get("/user?id=1 UNION SELECT 1,name,sql FROM sqlite_master--")
    assert resp.status_code == 400
    assert b"CREATE TABLE" not in resp.data


def test_sqli_or_rechazada():
    resp = client().get("/user?id=1' OR '1'='1")
    assert resp.status_code == 400


def test_error_no_expone_detalles():
    resp = client().get("/user?id=999")
    assert resp.status_code == 404
    assert b"sqlite" not in resp.data.lower()


def test_cabeceras_de_seguridad():
    resp = client().get("/")
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


def test_secret_key_no_es_la_original():
    assert app.config["SECRET_KEY"] != "super-secreto-123"


def test_csp_define_form_action_y_base_uri():
    csp = client().get("/").headers["Content-Security-Policy"]
    assert "form-action 'self'" in csp and "base-uri 'self'" in csp


def test_csrf_activo():
    assert "csrf" in app.extensions
