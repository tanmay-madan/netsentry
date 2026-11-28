"""Compare 4 models, with and without the anomaly detector, on the official NSL-KDD test set."""
from __future__ import annotations

import json
import time

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from .data import load, novel_attacks
from .model import MODEL_KINDS, NetSentry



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
        comparison[kind] = {"classifier_only": alone, "hybrid": evaluate(m, test, novel)}

    print("\nmodel          mode        acc    f1     new-attacks  false-alarms")
    for k, r in comparison.items():
        for mode, s in r.items():
            print(f"{k:14s} {mode:11s} {s['accuracy']:.3f}  {s['f1']:.3f}  {s['new_attack_detection']:.3f}        "
                  f"{s['false_alarm_rate']:.3f}")


if __name__ == "__main__":
    main()
