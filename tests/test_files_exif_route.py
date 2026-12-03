"""/api/files/exif when the exiftool binary itself is missing (polish round 7,
2026-12-03). subprocess.run raised FileNotFoundError, which friendly_error()
words as "The file or folder no longer exists" - pointing the examiner at the
evidence file instead of the missing tool."""
import os
import subprocess

import pytest

pytest.importorskip("core.jobs", reason="routes.file_explorer needs core.jobs, which imports POSIX-only pwd/fcntl")

from flask import Flask
from werkzeug.security import generate_password_hash

import core.config as config
from routes.file_explorer import file_explorer_bp
from tests.conftest import RemoteTestClient, login_user_session


@pytest.fixture
def client(runtime_config_file):
    flask_app = Flask(__name__)
    flask_app.secret_key = "test-only-secret-key"
    flask_app.register_blueprint(file_explorer_bp)
    cfg = config.load_runtime_config()
    cfg.setdefault("users", []).append({
        "username": "admin_user", "password_hash": generate_password_hash("x"), "group_id": "admin",
    })
    config.save_runtime_config(cfg)
    c = RemoteTestClient(flask_app.test_client())
    login_user_session(c._raw, "admin_user")
    return c


def test_missing_exiftool_is_named_not_reported_as_a_missing_file(client, evidence_root, monkeypatch):
    target = os.path.join(evidence_root, "photo.jpg")
    with open(target, "wb") as f:
        f.write(b"\xff\xd8\xff\xe0not really a jpeg")

    def no_binary(*args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "exiftool")
    monkeypatch.setattr(subprocess, "run", no_binary)

    res = client.post("/api/files/exif", json={"path": target})
    data = res.get_json()
    assert res.status_code == 503
    assert data["success"] is False
    assert "exiftool is not installed" in data["error"]
    assert "no longer exists" not in data["error"]
