"""The map pages draw the report's own outline map under the online tiles, so
a station with no internet still shows where a point is."""
import gzip
import json
import os

from flask import Flask

from core.report_events import TOOL_LABELS
from routes.auth_routes import auth_routes_bp

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _js():
    with open(os.path.join(ROOT, "static", "js", "main.js"), encoding="utf-8") as f:
        return f.read()


def test_the_outline_is_served_compressed(runtime_config_file):
    app = Flask(__name__)
    app.secret_key = "test-only-secret-key"
    app.register_blueprint(auth_routes_bp)
    res = app.test_client().get("/api/map_outline", environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert res.status_code == 200
    assert res.headers["Content-Encoding"] == "gzip"
    data = json.loads(gzip.decompress(res.data))
    assert data["land"] and data["admin1"] and data["places"] and data["scale"]


def test_every_map_gets_the_outline_and_no_tiles_are_asked_for_at_world_view():
    js = _js()
    body = js[js.index("function _addGeoBaseLayers(map) {"):]
    assert "_addGeoOutline(map);" in body[:300]
    assert js.count("minZoom: GEO_TILE_MIN_ZOOM") == 3  # live tiles, tiles with a local copy, USGS


def test_a_job_name_on_screen_is_the_one_the_report_prints():
    assert "window.JOB_TOOL_LABELS" in _js()
    with open(os.path.join(ROOT, "templates", "index.html"), encoding="utf-8") as f:
        assert "job_tool_labels | tojson" in f.read()
    assert TOOL_LABELS["dd"] == "Disk image, raw (dc3dd)"
