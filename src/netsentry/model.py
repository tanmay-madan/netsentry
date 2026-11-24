"""NetSentry models: preprocessing and the candidate classifiers."""
from __future__ import annotations

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from .data import CATEGORICAL, NUMERIC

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
