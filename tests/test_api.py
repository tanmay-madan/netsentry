import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from fastapi.testclient import TestClient  # noqa: E402

from netsentry import api  # noqa: E402

if not api.MODEL_PATH.exists():
    pytest.skip("model not trained - run: python -m netsentry.train", allow_module_level=True)

client = TestClient(api.app)


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_index():
    r = client.get("/")
    assert r.status_code == 200 and "NetSentry" in r.text


def test_stream_loops_and_has_truth():
    r = client.get("/api/stream?offset=2995&n=10").json()
    assert len(r["items"]) == 10 and r["offset"] == 5
    assert {"verdict", "family", "truth", "src_ip"} <= set(r["items"][0])


def test_connection_detail():
    r = client.get("/api/connection/1").json()
    assert "explanation" in r and "fields" in r and r["connection"]["id"] == 1
    assert client.get("/api/connection/999999").status_code == 404


def test_presets_and_analyze():
    presets = client.get("/api/presets").json()
    assert len(presets) >= 5
    syn = next(p for p in presets if "SYN" in p["label"])
    r = client.post("/api/analyze", json=syn).json()
    assert r["family"] == "dos"


def test_analyze_rejects_unknown_field():
    assert client.post("/api/analyze", json={"values": {"bogus": 1}}).status_code == 422


def test_scan_sample():
    csv = client.get("/api/sample.csv").content
    r = client.post("/api/scan", files={"file": ("s.csv", csv, "text/csv")}).json()
    assert r["total"] == 500 and 0 < r["alerts"] < 500


def test_scan_rejects_garbage():
    r = client.post("/api/scan", files={"file": ("s.csv", b"a,b\n1,2\n", "text/csv")})
    assert r.status_code == 400


def test_insights():
    m = client.get("/api/insights").json()
    assert m["production_model"] == "lightgbm" and "per_new_attack" in m
