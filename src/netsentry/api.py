"""NetSentry REST API + live monitoring dashboard.

Run:  uvicorn netsentry.api:app --reload --app-dir src
Docs: http://localhost:8000/docs
"""
from __future__ import annotations

import io
import json
import logging
import time
from functools import lru_cache

import pandas as pd
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .data import COLUMNS, FAMILIES, FAMILY_INFO, ROOT
from .model import NetSentry
from .train import MODEL_PATH, REPLAY

WEB = ROOT / "web"
INSIGHTS = ROOT / "reports" / "insights.json"
MAX_ROWS = 20000

log = logging.getLogger("netsentry")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = FastAPI(title="NetSentry API", version=NetSentry.version,
              description="Machine-learning network intrusion detection with explanations and new-attack detection.")
app.mount("/static", StaticFiles(directory=WEB), name="static")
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
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(WEB / "index.html")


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


@app.get("/api/presets")
def presets():
    """One real example of each traffic type, for the 'Inspect a connection' page."""
    df = get_replay()
    picks = {"Normal web browsing": ("normal", "normal"), "SYN flood (neptune)": ("dos", "neptune"),
             "Port scan (portsweep)": ("probe", "portsweep"), "Password guessing (guess_passwd)": ("r2l", "guess_passwd"),
             "Buffer overflow": ("u2r", "buffer_overflow"), "New attack: apache2": ("dos", "apache2")}
    out = []
    for label, (fam, atk) in picks.items():
        g = df[(df["family"] == fam) & (df["attack"] == atk)]
        if fam == "normal":
            g = g[(g["service"] == "http") & (g["flag"] == "SF")]
        if len(g):
            r = g.iloc[0]
            out.append({"label": label, "protocol_type": r["protocol_type"], "service": r["service"], "flag": r["flag"],
                        "values": {c: float(r[c]) for c in COLUMNS if c not in ("protocol_type", "service", "flag")}})
    return out


@app.post("/api/analyze")
def analyze(c: Connection):
    t0 = time.perf_counter()
    out = get_model().analyze(_to_frame(c))
    out["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    return out


@app.post("/api/scan")
async def scan(file: UploadFile = File(...)):
    """Upload connections in NSL-KDD CSV format (41 feature columns, optional label columns)."""
    raw = (await file.read()).decode("utf-8", errors="ignore")
    try:
        df = pd.read_csv(io.StringIO(raw), header=None)
        if isinstance(df.iloc[0, 0], str) and not df.iloc[0, 0].replace(".", "").isdigit():
            df = pd.read_csv(io.StringIO(raw))  # has a header row
        else:
            names = COLUMNS + (["attack"] if df.shape[1] >= 42 else []) + (["difficulty"] if df.shape[1] >= 43 else [])
            df = df.iloc[:, :len(names)]
            df.columns = names
    except Exception:
        raise HTTPException(400, "Couldn't read the CSV. Use NSL-KDD format: 41 feature columns per row.")
    missing = [c for c in COLUMNS if c not in df.columns]
    if missing:
        raise HTTPException(400, f"Missing columns: {', '.join(missing[:5])}")
    df = df.head(MAX_ROWS)
    pred = get_model().predict(df)
    summary = {f: int((pred["family"] == f).sum()) for f in FAMILIES}
    summary["anomaly"] = int(pred["novel"].sum())
    rows = [{"row": int(i), "service": df["service"].iloc[i], "flag": df["flag"].iloc[i],
             "family": pred["family"].iloc[i], "novel": bool(pred["novel"].iloc[i]),
             "p_attack": round(float(pred["p_attack"].iloc[i]), 4),
             "label": df["attack"].iloc[i] if "attack" in df else None} for i in range(min(len(df), 300))]
    return {"total": int(len(df)), "alerts": int(pred["alert"].sum()), "summary": summary, "rows": rows}


@app.get("/api/sample.csv", include_in_schema=False)
def sample_csv():
    path = ROOT / "data" / "processed" / "sample_500.csv"
    if not path.exists():
        get_replay().head(500)[COLUMNS + ["attack"]].to_csv(path, index=False, header=False)
    return FileResponse(path, filename="netsentry-sample.csv")


@app.get("/api/insights")
def insights():
    if not INSIGHTS.exists():
        raise HTTPException(404, "Run training first: python -m netsentry.train")
    return json.loads(INSIGHTS.read_text())
