"""First evaluation: LightGBM classifier on the official NSL-KDD test set (KDDTest+)."""
from __future__ import annotations

import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, f1_score

from .data import load, novel_attacks
from .model import NetSentry


def main():
    train, test = load("train"), load("test")
    novel = set(novel_attacks(train, test))
    m = NetSentry("lightgbm").fit(train, train["family"])
    pred = m.predict(test)
    y, alert = test["is_attack"].values, pred["alert"].astype(int).values
    is_new = test["attack"].isin(novel).values
    print(f"accuracy {accuracy_score(y, alert):.3f}  f1 {f1_score(y, alert):.3f}")
    print(f"new attack types caught: {alert[is_new].mean():.3f}")
    print(classification_report(test["family"], pred["family"]))


if __name__ == "__main__":
    main()
