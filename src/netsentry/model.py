"""NetSentry preprocessing: one-hot encoding for categorical fields, log-scaling for heavy-tailed counts."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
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
