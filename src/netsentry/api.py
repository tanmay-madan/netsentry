"""NetSentry REST API + live monitoring dashboard.

Run:  uvicorn netsentry.api:app --reload --app-dir src
Docs: http://localhost:8000/docs  (dashboard coming next)
"""
from __future__ import annotations

import logging
import time
from functools import lru_cache

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .data import COLUMNS, FAMILY_INFO
from .model import NetSentry
from .train import MODEL_PATH, REPLAY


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


@lru_cache(maxsize=1)
def get_replay() -> pd.DataFrame:
    if not REPLAY.exists():
        get_model.cache_clear()
        from .train import train_and_save
        train_and_save()
    df = pd.read_csv(REPLAY)
    pred = get_model().predict(df)
    df["pred_family"] = pred["family"].values
    df["p_attack"] = pred["p_attack"].round(4).values
    df["novel"] = pred["novel"].values
    df["alert"] = pred["alert"].values
    return df


def _row_summary(i: int, r: pd.Series) -> dict:
    fam = r["pred_family"]
    verdict = "attack" if fam != "normal" else ("anomaly" if r["novel"] else "normal")
    return {
        "id": int(i), "src_ip": r["src_ip"], "dst_ip": r["dst_ip"], "protocol": r["protocol_type"],
        "service": r["service"], "flag": r["flag"], "bytes_out": int(r["src_bytes"]), "bytes_in": int(r["dst_bytes"]),
        "duration": int(r["duration"]), "verdict": verdict, "family": fam,
        "family_name": FAMILY_INFO[fam]["name"] if verdict != "anomaly" else "Unusual traffic",
        "confidence": float(r["p_attack"]) if fam != "normal" else round(1 - float(r["p_attack"]), 4),
        "truth": {"attack": r["attack"], "family": r["family"]},
    }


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


@app.get("/api/stream")
def stream(offset: int = Query(0, ge=0), n: int = Query(10, ge=1, le=200)):
    """Next n connections of the replayed test traffic, already analyzed. Loops forever."""
    df = get_replay()
    idx = [(offset + k) % len(df) for k in range(n)]
    return {"offset": (offset + n) % len(df), "total": len(df),
            "items": [_row_summary(i, df.iloc[i]) for i in idx]}


@app.get("/api/connection/{cid}")
def connection(cid: int):
    """Full analysis of one replayed connection, with explanation."""
    df = get_replay()
    if not 0 <= cid < len(df):
        raise HTTPException(404, "No such connection")
    r = df.iloc[[cid]]
    out = get_model().analyze(r)
    out["connection"] = _row_summary(cid, df.iloc[cid])
    out["fields"] = {c: (v.item() if hasattr(v, "item") else v) for c, v in r[COLUMNS].iloc[0].items()}
    return out


@app.post("/api/analyze")
def analyze(c: Connection):
    t0 = time.perf_counter()
    out = get_model().analyze(_to_frame(c))
    out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    return out
