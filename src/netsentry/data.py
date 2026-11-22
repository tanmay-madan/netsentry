"""NSL-KDD loading, attack families, MITRE ATT&CK mapping and plain-English feature names.

NSL-KDD is the cleaned version of the KDD Cup 1999 intrusion dataset (Tavallaee et al., 2009).
Each row describes one network connection with 41 features. The official test set contains
17 attack types that never appear in training, which lets us measure detection of *new* attacks.
"""
from __future__ import annotations

import hashlib
import urllib.request
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw"
SOURCE = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
FILES = {"train": "KDDTrain+.txt", "test": "KDDTest+.txt"}

COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
NUMERIC = [c for c in COLUMNS if c not in CATEGORICAL]

def download(force: bool = False) -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    for name in FILES.values():
        path = RAW / name
        if path.exists() and not force:
            continue
        print(f"downloading {name} ...")
        urllib.request.urlretrieve(SOURCE + name, path)
        print(f"  sha256 {hashlib.sha256(path.read_bytes()).hexdigest()[:16]}…  {path.stat().st_size:,} bytes")


def load(split: str) -> pd.DataFrame:
    path = RAW / FILES[split]
    if not path.exists():
        download()
    df = pd.read_csv(path, header=None, names=COLUMNS + ["attack", "difficulty"])
    df["is_attack"] = (df["attack"] != "normal").astype(int)
    return df


if __name__ == "__main__":
    download()
    tr, te = load("train"), load("test")
    print(tr.shape, te.shape)
    print(tr["attack"].value_counts().head(10).to_dict())
