from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_search_books():
    r = client.get("/books", params={"q": "Python"})
    assert r.status_code == 200
    assert any("Python" in b["title"] for b in r.json())


def test_get_book():
    r = client.get("/books/1")
    assert r.status_code == 200
    assert "title" in r.json()


def test_add_and_list_reviews():
    client.post("/reviews", json={"book_id": 1, "text": "Great read"})
    r = client.get("/reviews/1")
    assert r.status_code == 200
    assert "Great read" in r.json()


def test_search_books_sql_injection_returns_nothing():
    # Before the fix this UNION leaked the database schema (see evidence/).
    payload = "x' UNION SELECT 1, name, sql FROM sqlite_master --"
    r = client.get("/books", params={"q": payload})
    assert r.status_code == 200
    assert r.json() == []


def test_search_books_quote_is_literal_text():
    r = client.get("/books", params={"q": "' OR '1'='1"})
    assert r.status_code == 200
    assert r.json() == []


def test_secrets_come_from_environment():
    import importlib
    import os

    import main

    os.environ["BOOKSTORE_API_KEY"] = "test-key"
    try:
        assert importlib.reload(main).API_KEY == "test-key"
    finally:
        del os.environ["BOOKSTORE_API_KEY"]
        importlib.reload(main)


def test_cors_rejects_unknown_origin():
    r = client.options(
        "/books",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"
    assert r.headers.get("access-control-allow-origin") != "*"


def test_cors_allows_configured_origin():
    r = client.get("/books", headers={"Origin": "http://localhost:8000"})
    assert r.headers.get("access-control-allow-origin") == "http://localhost:8000"
