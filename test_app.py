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
