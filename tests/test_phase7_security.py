import pytest


def test_aes_gcm_round_trip(monkeypatch):
    from xeye.vault import _open, _seal
    key = bytes.fromhex("ab" * 32)
    payload = b"untrusted evidence bytes"
    assert _open(_seal(payload, key), key) == payload


def test_encryption_required_without_key(monkeypatch):
    monkeypatch.delenv("XEYE_VAULT_KEY", raising=False)
    monkeypatch.delenv("XEYE_VAULT_KEY_FILE", raising=False)
    monkeypatch.setenv("XEYE_REQUIRE_ENCRYPTION", "1")
    from xeye.vault import _vault_key
    with pytest.raises(Exception, match="encryption_key_required"):
        _vault_key()


def test_graph_non_loopback_requires_allowlist(monkeypatch, tmp_path):
    from xeye_graph.db import GraphDB
    monkeypatch.delenv("XEYE_GRAPH_ALLOWED_HOSTS", raising=False)
    with pytest.raises(ValueError):
        GraphDB(tmp_path / "g.sqlite", "host=database dbname=xeye")
    monkeypatch.setenv("XEYE_GRAPH_ALLOWED_HOSTS", "database")
    db = GraphDB(tmp_path / "g.sqlite", "host=database dbname=xeye")
    assert db.options["host"] == "database"


def test_browser_rejects_foreign_origins(system):
    client, *_ = system
    assert client.post("/api/session", json={}, headers={"Origin": "https://foreign.example"}).status_code == 403
    assert client.post("/api/session", json={}, headers={"Origin": "http://127.0.0.1:8000"}).status_code == 422


def test_encrypted_upload_download_and_corruption(system, monkeypatch):
    from xeye.api import create_app
    from xeye.vault import Vault, VAULT_MAGIC

    _, store, case, _, headers = system
    monkeypatch.setenv("XEYE_VAULT_KEY", "ab" * 32)
    monkeypatch.setenv("XEYE_REQUIRE_ENCRYPTION", "1")
    from fastapi.testclient import TestClient

    app = create_app(store.settings)
    payload = b"synthetic original for encryption regression"
    with TestClient(app, base_url="http://127.0.0.1") as client:
        result = client.post(f"/api/cases/{case}/evidence",
                             files={"file": ("record.txt", payload)}, headers=headers["admin"])
        assert result.status_code == 202, result.text
        receipt = result.json()
        path = Vault(store).blob_path(receipt["sha256"])
        ciphertext = path.read_bytes()
        assert ciphertext.startswith(VAULT_MAGIC) and payload not in ciphertext
        route = f"/api/evidence/{receipt['evidence_id']}/download"
        assert client.get(route, headers=headers["admin"]).content == payload
        path.chmod(0o600)
        path.write_bytes(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))
        path.chmod(0o400)
        assert client.get(route, headers=headers["admin"]).status_code == 409
