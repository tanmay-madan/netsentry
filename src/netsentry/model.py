"""NetSentry detector: a supervised attack classifier + an anomaly detector for attacks it has never seen.

classifier   multi-class (normal / dos / probe / r2l / u2r), LightGBM in production
anomaly      Isolation Forest trained on NORMAL traffic only; flags traffic that doesn't look normal,
             which catches new attack types the classifier was never trained on
hybrid       alert if the classifier says attack OR the anomaly score is above a threshold that was
             tuned on validation data to keep false alarms on normal traffic around 2%
explain      LightGBM TreeSHAP contributions, folded back from one-hot columns to the 41 original features
"""
from __future__ import annotations

from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from .data import CATEGORICAL, COLUMNS, FAMILIES, FAMILY_INFO, FEATURE_TEXT, NUMERIC

# heavy-tailed counts get log-scaled so linear models and the MLP aren't dominated by them
LOG_COLS = ["duration", "src_bytes", "dst_bytes", "hot", "num_failed_logins", "num_compromised", "num_root",
            "num_file_creations", "num_shells", "num_access_files", "count", "srv_count",
            "dst_host_count", "dst_host_srv_count", "wrong_fragment", "urgent"]


def _log1p(df):
    df = df.copy()
    for c in LOG_COLS:
        if c in df:
            df[c] = np.log1p(df[c].clip(lower=0))
    return df


def make_preprocessor(scale: bool) -> Pipeline:
    num = Pipeline([("scale", StandardScaler())]) if scale else "passthrough"
    ct = ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="ignore", min_frequency=5, sparse_output=False), CATEGORICAL),
        ("num", num, NUMERIC),
    ], verbose_feature_names_out=False)
    return Pipeline([("log", FunctionTransformer(_log1p)), ("ct", ct)])


def make_classifier(kind: str):
    if kind == "lightgbm":
        return lgb.LGBMClassifier(n_estimators=400, learning_rate=0.05, num_leaves=63, subsample=0.8, subsample_freq=1,
                                  colsample_bytree=0.8, class_weight="balanced", verbose=-1, n_jobs=2, random_state=7)
    if kind == "random_forest":
        return RandomForestClassifier(n_estimators=300, min_samples_leaf=1, class_weight="balanced_subsample",
                                      n_jobs=2, random_state=7)
    if kind == "logreg":
        return LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced")
    if kind == "mlp":
        return MLPClassifier(hidden_layer_sizes=(128, 64), early_stopping=True, max_iter=60, random_state=7)
    raise ValueError(kind)


MODEL_KINDS = ["logreg", "random_forest", "mlp", "lightgbm"]


class NetSentry:
    version = "1.0.0"

    def __init__(self, kind: str = "lightgbm", hybrid: bool = True):
        self.kind = kind
        self.hybrid = hybrid
        self.prep = make_preprocessor(scale=kind in {"logreg", "mlp"})
        self.clf = make_classifier(kind)
        self.iso_prep = make_preprocessor(scale=True)
        self.iso = IsolationForest(n_estimators=200, contamination="auto", random_state=7, n_jobs=2)
        self.anomaly_threshold = None
        self.feature_names_: list[str] = []

    # ------------------------------------------------------------------ fit
    def fit(self, X: pd.DataFrame, family: pd.Series, X_val=None, fam_val=None, target_fpr: float = 0.02):
        X = X[COLUMNS]
        Xt = self.prep.fit_transform(X)
        self.feature_names_ = list(self.prep.named_steps["ct"].get_feature_names_out())
        self.clf.fit(Xt, family.map(FAMILIES.index).values)
        normal = X[family.values == "normal"]
        self.iso.fit(self.iso_prep.fit_transform(normal))
        # tune the anomaly threshold on held-out normal traffic (never on the test set)
        if X_val is not None:
            nv = X_val[COLUMNS][fam_val.values == "normal"]
            scores = self.anomaly_score(nv)
            self.anomaly_threshold = float(np.quantile(scores, 1 - target_fpr))
        return self

    # ------------------------------------------------------------------ predict
    def family_proba(self, X: pd.DataFrame) -> np.ndarray:
        return self.clf.predict_proba(self.prep.transform(X[COLUMNS]))

    def anomaly_score(self, X: pd.DataFrame) -> np.ndarray:
        """Higher = less like normal traffic."""
        return -self.iso.score_samples(self.iso_prep.transform(X[COLUMNS]))

    def predict(self, X: pd.DataFrame, threshold: float = 0.5) -> pd.DataFrame:
        P = self.family_proba(X)
        p_attack = 1 - P[:, 0]
        fam_idx = np.where(p_attack >= threshold, 1 + P[:, 1:].argmax(1), 0)
        out = pd.DataFrame({"p_attack": p_attack, "family": [FAMILIES[i] for i in fam_idx]})
        out["anomaly"] = self.anomaly_score(X)
        out["novel"] = False
        if self.hybrid and self.anomaly_threshold is not None:
            novel = (out["family"] == "normal") & (out["anomaly"] > self.anomaly_threshold)
            out.loc[novel, "novel"] = True
        out["alert"] = (out["family"] != "normal") | out["novel"]
        return out

    # ------------------------------------------------------------------ explain
    def explain(self, row: pd.DataFrame, k: int = 6) -> list[dict]:
        """Top features pushing this connection toward the predicted class (TreeSHAP, LightGBM only)."""
        if self.kind != "lightgbm":
            return []
        Xt = self.prep.transform(row[COLUMNS])
        contrib = self.clf.predict_proba(Xt, pred_contrib=True)  # (1, n_classes*(n_features+1))
        n = len(self.feature_names_) + 1
        P = self.clf.predict_proba(Xt)[0]
        cls = int(P.argmax())
        c = contrib[0, cls * n:(cls + 1) * n - 1]
        # fold one-hot columns back to their original feature
        agg: dict[str, float] = {}
        for name, v in zip(self.feature_names_, c):
            base = next((cat for cat in CATEGORICAL if name.startswith(cat + "_")), name)
            agg[base] = agg.get(base, 0.0) + float(v)
        r = row.iloc[0]
        items = sorted(agg.items(), key=lambda kv: -abs(kv[1]))[:k]
        return [{"feature": f, "label": FEATURE_TEXT.get(f, f), "value": _fmt(r[f]), "impact": round(v, 3),
                 "toward": FAMILIES[cls]} for f, v in items]

    def analyze(self, row: pd.DataFrame) -> dict:
        pred = self.predict(row).iloc[0]
        P = self.family_proba(row)[0]
        fam = pred["family"]
        verdict = "attack" if fam != "normal" else ("anomaly" if pred["novel"] else "normal")
        info = FAMILY_INFO[fam] if fam != "normal" else (
            {"name": "Unusual traffic (possible new attack)", "mitre": None,
             "response": "Doesn't match any known attack, but doesn't look like normal traffic either. Review this host's activity."}
            if pred["novel"] else FAMILY_INFO["normal"])
        return {
            "verdict": verdict,
            "family": fam,
            "family_name": info["name"],
            "attack_probability": round(float(pred["p_attack"]), 4),
            "family_probabilities": {f: round(float(p), 4) for f, p in zip(FAMILIES, P)},
            "anomaly_score": round(float(pred["anomaly"]), 4),
            "anomaly_threshold": round(self.anomaly_threshold, 4) if self.anomaly_threshold else None,
            "mitre": info["mitre"],
            "response": info["response"],
            "explanation": self.explain(row),
            "model": {"kind": self.kind, "version": self.version, "hybrid": self.hybrid},
        }

    # ------------------------------------------------------------------ io
    def save(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: str | Path) -> "NetSentry":
        return joblib.load(path)


def _fmt(v):
    if isinstance(v, (np.floating, float)):
        return round(float(v), 3)
    if isinstance(v, (np.integer,)):
        return int(v)
    return v
