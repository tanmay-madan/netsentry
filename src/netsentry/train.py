"""Train NetSentry, compare models, and write an honest evaluation report.

Evaluation is on the official NSL-KDD test set (KDDTest+), which the model never sees.
It contains 17 attack types that don't exist in training, so "new attack detection" is measured
directly. All thresholds are tuned on a validation split of the training set, never on the test set.

Outputs
  models/netsentry.joblib    production model (LightGBM + Isolation Forest hybrid)
  reports/metrics.json       all numbers
  reports/insights.json      what the dashboard's "Model" page shows
  data/processed/replay.csv  a sample of test traffic for the live dashboard

Usage:  python -m netsentry.train
"""
from __future__ import annotations

import json
import time

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from .data import FAMILIES, FAMILY_INFO, FEATURE_TEXT, ROOT, load, novel_attacks
from .model import MODEL_KINDS, NetSentry

MODEL_PATH = ROOT / "models" / "netsentry.joblib"
REPORTS = ROOT / "reports"
REPLAY = ROOT / "data" / "processed" / "replay.csv"
PRODUCTION = "lightgbm"


def binary_scores(y, alert, p=None) -> dict:
    out = {
        "accuracy": round(accuracy_score(y, alert), 4),
        "precision": round(precision_score(y, alert, zero_division=0), 4),
        "recall": round(recall_score(y, alert, zero_division=0), 4),
        "f1": round(f1_score(y, alert, zero_division=0), 4),
        "false_alarm_rate": round(float(alert[y == 0].mean()), 4),
    }
    if p is not None:
        out["roc_auc"] = round(roc_auc_score(y, p), 4)
    return out


def evaluate(m: NetSentry, test: pd.DataFrame, novel: set[str]) -> dict:
    t0 = time.perf_counter()
    pred = m.predict(test)
    ms = (time.perf_counter() - t0) / len(test) * 1000
    y = test["is_attack"].values
    alert = pred["alert"].astype(int).values
    is_novel = test["attack"].isin(novel).values
    return {
        **binary_scores(y, alert, pred["p_attack"].values),
        "new_attack_detection": round(float(alert[is_novel].mean()), 4),
        "known_attack_detection": round(float(alert[(y == 1) & ~is_novel].mean()), 4),
        "family_accuracy": round(accuracy_score(test["family"], pred["family"]), 4),
        "latency_ms_per_connection": round(ms, 4),
    }


def make_replay(test: pd.DataFrame, n: int = 3000, seed: int = 7) -> pd.DataFrame:
    """A realistic-looking mix for the live dashboard: mostly normal, bursts of each attack family."""
    rng = np.random.default_rng(seed)
    parts = [test[test["family"] == "normal"].sample(int(n * 0.6), random_state=seed)]
    for fam, share in [("dos", .18), ("probe", .1), ("r2l", .1), ("u2r", .02)]:
        g = test[test["family"] == fam]
        parts.append(g.sample(min(len(g), int(n * share)), random_state=seed))
    df = pd.concat(parts).sample(frac=1, random_state=seed).reset_index(drop=True)
    # fake but plausible addresses so the dashboard reads like real traffic (NSL-KDD has no IPs)
    df["src_ip"] = [f"{rng.integers(11, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}" for _ in range(len(df))]
    df["dst_ip"] = [f"10.0.{rng.integers(0, 4)}.{rng.integers(2, 60)}" for _ in range(len(df))]
    return df


def train_and_save() -> NetSentry:
    train, test = load("train"), load("test")
    trn, val = train_test_split(train, test_size=0.2, stratify=train["family"], random_state=7)
    model = NetSentry(PRODUCTION).fit(trn, trn["family"], val, val["family"])
    model.save(MODEL_PATH)
    REPLAY.parent.mkdir(parents=True, exist_ok=True)
    make_replay(test).to_csv(REPLAY, index=False)
    return model


def main():
    train, test = load("train"), load("test")
    novel = set(novel_attacks(train, test))
    trn, val = train_test_split(train, test_size=0.2, stratify=train["family"], random_state=7)

    comparison = {}
    for kind in MODEL_KINDS:
        print(f"training {kind} ...")
        m = NetSentry(kind).fit(trn, trn["family"], val, val["family"])
        m.hybrid = False
        alone = evaluate(m, test, novel)
        m.hybrid = True
        hybrid = evaluate(m, test, novel)
        comparison[kind] = {"classifier_only": alone, "hybrid": hybrid}

    # detailed numbers for the production model
    prod = train_and_save()
    pred = prod.predict(test)
    cm = confusion_matrix(test["family"], pred["family"], labels=FAMILIES).tolist()
    alert = pred["alert"].values
    per_family = {}
    for f in FAMILIES[1:]:
        mask = (test["family"] == f).values
        per_family[f] = {"n": int(mask.sum()), "detected": round(float(alert[mask].mean()), 4),
                         "right_family": round(float((pred["family"].values[mask] == f).mean()), 4)}
    per_new_attack = {}
    for a in sorted(novel):
        mask = (test["attack"] == a).values
        per_new_attack[a] = {"n": int(mask.sum()), "family": test.loc[mask, "family"].iloc[0],
                             "detected": round(float(alert[mask].mean()), 4)}

    # global importance (gain), folded back to original features
    gain = prod.clf.booster_.feature_importance("gain")
    agg: dict[str, float] = {}
    for name, g in zip(prod.feature_names_, gain):
        base = next((c for c in ["protocol_type", "service", "flag"] if name.startswith(c + "_")), name)
        agg[base] = agg.get(base, 0) + float(g)
    total = sum(agg.values())
    importance = [{"feature": f, "label": FEATURE_TEXT.get(f, f), "share": round(v / total, 4)}
                  for f, v in sorted(agg.items(), key=lambda kv: -kv[1])[:12]]

    metrics = {
        "production_model": PRODUCTION,
        "datasets": {"train": int(len(train)), "test": int(len(test)), "validation_from_train": int(len(val)),
                     "train_families": train["family"].value_counts().to_dict(),
                     "test_families": test["family"].value_counts().to_dict(),
                     "new_attack_types": sorted(novel),
                     "new_attack_connections": int(test["attack"].isin(novel).sum())},
        "anomaly_threshold": prod.anomaly_threshold,
        "comparison": comparison,
        "confusion_matrix": {"labels": FAMILIES, "matrix": cm},
        "per_family": per_family,
        "per_new_attack": per_new_attack,
        "feature_importance": importance,
    }
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "metrics.json").write_text(json.dumps(metrics, indent=2))
    insights = {**metrics, "family_info": FAMILY_INFO, "version": prod.version}
    (REPORTS / "insights.json").write_text(json.dumps(insights, indent=2))

    print("\nmodel          mode        acc    f1     new-attacks  false-alarms  ms/conn")
    for k, r in comparison.items():
        for mode, s in r.items():
            print(f"{k:14s} {mode:11s} {s['accuracy']:.3f}  {s['f1']:.3f}  {s['new_attack_detection']:.3f}        "
                  f"{s['false_alarm_rate']:.3f}         {s['latency_ms_per_connection']}")


if __name__ == "__main__":
    main()
