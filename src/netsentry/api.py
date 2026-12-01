"""NetSentry REST API + live monitoring dashboard.

Run:  uvicorn netsentry.api:app --reload --app-dir src
Docs: http://localhost:8000/docs  (dashboard coming next)
"""
from __future__ import annotations

import logging
import time
from functools import lru_cache

import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .data import COLUMNS
from .model import NetSentry
from .train import MODEL_PATH


log = logging.getLogger("netsentry")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = FastAPI(title="NetSentry API", version=NetSentry.version,
              description="Machine-learning network intrusion detection with explanations and new-attack detection.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@lru_cache(maxsize=1)
def get_model() -> NetSentry:
    if not MODEL_PATH.exists():
        log.info("No model found - training one (first run, ~20 s)")
        from .train import train_and_save
        return train_and_save()
    return NetSentry.load(MODEL_PATH)


# ------------------------------------------------------------------ schemas
class Connection(BaseModel):
    """One connection in NSL-KDD format. Omitted numeric fields default to 0."""
    protocol_type: str = Field("tcp", examples=["tcp"])
    service: str = Field("http", examples=["http"])
    flag: str = Field("SF", examples=["SF"])
    values: dict[str, float] = Field(default_factory=dict, examples=[{"src_bytes": 232, "dst_bytes": 8153, "count": 5}])


def _to_frame(c: Connection) -> pd.DataFrame:
    row = {col: 0.0 for col in COLUMNS}
    row.update({"protocol_type": c.protocol_type, "service": c.service, "flag": c.flag})
    for k, v in c.values.items():
        if k not in COLUMNS:
            raise HTTPException(422, f"Unknown field '{k}'")
        row[k] = float(v)
    return pd.DataFrame([row])


# ------------------------------------------------------------------ routes
@app.get("/health")
def health():
    m = get_model()
    return {"status": "ok", "model": m.kind, "version": m.version, "hybrid": m.hybrid}


@app.post("/api/analyze")
def analyze(c: Connection):
    t0 = time.perf_counter()
    out = get_model().analyze(_to_frame(c))
    out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    return out
