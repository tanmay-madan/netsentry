import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from netsentry.data import COLUMNS, FAMILIES, FAMILY, load, novel_attacks  # noqa: E402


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
