import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from netsentry.data import COLUMNS, FAMILIES, FAMILY, load, novel_attacks  # noqa: E402
from netsentry.model import NetSentry  # noqa: E402

MODEL = Path(__file__).resolve().parents[1] / "models" / "netsentry.joblib"


# ---------------------------------------------------------------- data
def test_dataset_shapes():
    tr, te = load("train"), load("test")
    assert len(tr) == 125973 and len(te) == 22544
    assert list(tr.columns[:41]) == COLUMNS


def test_every_attack_has_a_family():
    for split in ("train", "test"):
        assert (load(split)["family"] != "unknown").all()


def test_test_set_has_new_attack_types():
    new = novel_attacks(load("train"), load("test"))
    assert len(new) == 17 and "apache2" in new and "neptune" not in new


def test_families_cover_mapping():
    assert set(FAMILY.values()) == set(FAMILIES)


# ---------------------------------------------------------------- model
@pytest.fixture(scope="module")
def model():
    if not MODEL.exists():
        pytest.skip("model not trained - run: python -m netsentry.train")
    return NetSentry.load(MODEL)


def _conn(**kw):
    row = {c: 0.0 for c in COLUMNS}
    row.update({"protocol_type": "tcp", "service": "http", "flag": "SF"})
    row.update(kw)
    return pd.DataFrame([row])


def test_syn_flood_is_dos(model):
    r = model.analyze(_conn(service="private", flag="S0", count=250, srv_count=10, serror_rate=1, srv_serror_rate=1,
                            dst_host_count=255, dst_host_srv_count=10, dst_host_serror_rate=1, dst_host_srv_serror_rate=1,
                            same_srv_rate=0.04, diff_srv_rate=0.06))
    assert r["verdict"] == "attack" and r["family"] == "dos"
    assert r["mitre"]["id"].startswith("T1498")


def test_normal_web_request(model):
    r = model.analyze(_conn(src_bytes=230, dst_bytes=8000, logged_in=1, count=5, srv_count=5, same_srv_rate=1,
                            dst_host_count=40, dst_host_srv_count=255, dst_host_same_srv_rate=1))
    assert r["verdict"] == "normal"


def test_explanation_shape(model):
    ex = model.analyze(_conn(service="private", flag="REJ", count=200, rerror_rate=1))["explanation"]
    assert 0 < len(ex) <= 6
    assert {"feature", "label", "value", "impact", "toward"} <= set(ex[0])


def test_hybrid_catches_more_new_attacks(model):
    tr, te = load("train"), load("test")
    new = te[te["attack"].isin(novel_attacks(tr, te))].sample(800, random_state=1)
    model.hybrid = False
    alone = model.predict(new)["alert"].mean()
    model.hybrid = True
    hybrid = model.predict(new)["alert"].mean()
    assert hybrid > alone + 0.1


def test_false_alarm_rate_is_low(model):
    normal = load("test").query("family == 'normal'").sample(2000, random_state=1)
    assert model.predict(normal)["alert"].mean() < 0.06
