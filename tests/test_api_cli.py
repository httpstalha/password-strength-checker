import importlib.util
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from passcheck.api import app
from passcheck.cli import main

ROOT = Path(__file__).resolve().parent.parent
client = TestClient(app)


def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert "offline" in resp.json()["privacy_note"]


def test_analyze_weak():
    resp = client.post("/analyze", json={"password": "pakistan123"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["score"] <= 1
    assert "pakistan123" not in resp.text


def test_analyze_strong_with_personal_inputs():
    resp = client.post("/analyze", json={
        "password": "TalhaBahawalpur99",
        "user_inputs": ["Talha", "Bahawalpur"],
    })
    body = resp.json()
    assert body["score"] <= 1
    assert any(p["kind"] == "personal_info" for p in body["patterns"])


def test_analyze_validation():
    assert client.post("/analyze", json={"password": ""}).status_code == 422
    assert client.post("/analyze", json={}).status_code == 422


def test_batch_endpoint_masks_passwords():
    resp = client.post("/analyze/batch", json={
        "passwords": ["pakistan123", "pakistan123", "velvet-harbor-lantern-meadow-42"]})
    body = resp.json()
    assert body["count"] == 3
    assert body["reused_percent"] == pytest.approx(66.7, abs=0.1)
    assert "pakistan123" not in resp.text


def test_generate_passphrase_endpoint():
    resp = client.post("/generate/passphrase", json={"words": 5})
    body = resp.json()
    assert len(body["passphrase"].split("-")) == 6  # 5 words + digit
    assert body["analysis"]["score"] >= 3


def test_generate_password_endpoint():
    resp = client.post("/generate/password", json={"length": 20})
    body = resp.json()
    assert len(body["password"]) == 20
    assert body["analysis"]["score"] >= 3


def test_policy_endpoints():
    desc = client.get("/policy-check")
    assert desc.status_code == 200 and "min_length" in desc.json()
    weak = client.post("/policy-check", json={"password": "pakistan123"}).json()
    assert weak["accepted"] is False
    strong = client.post("/policy-check", json={
        "password": "velvet-harbor-lantern-meadow-42"}).json()
    assert strong["accepted"] is True


def test_cli_analyze_masks_password(capsys):
    assert main(["analyze", "--password", "pakistan123"]) == 0
    out = capsys.readouterr().out
    assert "pakistan123" not in out
    assert "Score:" in out


def test_cli_analyze_json(capsys):
    assert main(["analyze", "--password", "velvet-harbor-lantern-meadow-42", "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["score"] >= 3
    assert "velvet-harbor" not in json.dumps(body)


def test_cli_analyze_user_input(capsys):
    assert main(["analyze", "--password", "Talha1998x", "--user-input", "Talha"]) == 0
    assert "personal_info" in capsys.readouterr().out


def test_cli_batch(capsys):
    assert main(["batch", "--input", str(ROOT / "data" / "sample_passwords.csv")]) == 0
    out = capsys.readouterr().out
    assert "Passwords analysed:" in out
    assert "pakistan123" not in out


def test_cli_batch_json(capsys):
    assert main(["batch", "--input", str(ROOT / "data" / "sample_passwords.csv"),
                 "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["count"] >= 20


@pytest.mark.parametrize("args", [
    ["generate"], ["generate", "--type", "password", "--length", "18"],
    ["generate", "--words", "6", "--json"],
])
def test_cli_generate(args, capsys):
    assert main(args) == 0
    assert capsys.readouterr().out.strip()


def test_cli_sample(tmp_path, capsys):
    out_file = tmp_path / "sample.csv"
    assert main(["sample", "--output", str(out_file)]) == 0
    assert out_file.exists()
    assert "password,category" in out_file.read_text(encoding="utf-8")


def test_app_imports_without_streamlit_server():
    spec = importlib.util.spec_from_file_location("dashboard_app", ROOT / "app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # must not start a server or raise
    assert callable(module.main)
