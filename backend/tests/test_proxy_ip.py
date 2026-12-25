from fastapi.testclient import TestClient

from app import security
from app.config import settings
from tests.conftest import admin_headers


def test_forwarded_ip_audit_and_limits(client, monkeypatch):
    monkeypatch.setattr(settings, "trusted_proxies", ("192.0.2.1",), raising=False)
    monkeypatch.setattr(settings, "rate_limit_per_min", 1)
    security.reset_rate_limit()
    try:
        def attempt(peer, claimed):
            http = TestClient(client.app, client=(peer, 1234))
            return http.post("/api/devices", json={"name": "test"},
                             headers={"X-Forwarded-For": claimed}).status_code

        assert attempt("203.0.113.2", "198.51.100.1") == 401
        assert attempt("203.0.113.2", "198.51.100.2") == 429
        assert attempt("192.0.2.1", "198.51.100.1") == 401
        assert attempt("192.0.2.1", "198.51.100.2") == 401
        assert attempt("192.0.2.1", "198.51.100.1") == 429
        ips = [e["ip"] for e in client.get("/api/audit?action=auth_failed", headers=admin_headers()).json()]
        assert ips == ["198.51.100.2", "198.51.100.1", "203.0.113.2"]
    finally:
        security.reset_rate_limit()
