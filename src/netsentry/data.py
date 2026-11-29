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

# attack type -> family (DoS, Probe, R2L = remote-to-local, U2R = user-to-root)
FAMILY = {
    "normal": "normal",
    # DoS
    "back": "dos", "land": "dos", "neptune": "dos", "pod": "dos", "smurf": "dos", "teardrop": "dos",
    "apache2": "dos", "mailbomb": "dos", "processtable": "dos", "udpstorm": "dos",
    # Probe
    "ipsweep": "probe", "nmap": "probe", "portsweep": "probe", "satan": "probe", "mscan": "probe", "saint": "probe",
    # R2L
    "ftp_write": "r2l", "guess_passwd": "r2l", "imap": "r2l", "multihop": "r2l", "phf": "r2l", "spy": "r2l",
    "warezclient": "r2l", "warezmaster": "r2l", "named": "r2l", "sendmail": "r2l", "snmpgetattack": "r2l",
    "snmpguess": "r2l", "worm": "r2l", "xlock": "r2l", "xsnoop": "r2l", "httptunnel": "r2l",
    # U2R
    "buffer_overflow": "u2r", "loadmodule": "u2r", "perl": "u2r", "rootkit": "u2r", "ps": "u2r",
    "sqlattack": "u2r", "xterm": "u2r",
}
FAMILIES = ["normal", "dos", "probe", "r2l", "u2r"]

FAMILY_INFO = {
    "normal": {"name": "Normal traffic", "mitre": None, "response": "No action needed."},
    "dos": {
        "name": "Denial of service",
        "mitre": {"id": "T1498 / T1499", "name": "Network / Endpoint Denial of Service"},
        "response": "Rate-limit or block the source, enable SYN cookies, and alert the network team if the service is degrading.",
    },
    "probe": {
        "name": "Scanning / probing",
        "mitre": {"id": "T1046", "name": "Network Service Discovery"},
        "response": "Usually reconnaissance before an attack. Block the scanning host and check what else it touched.",
    },
    "r2l": {
        "name": "Remote access attempt",
        "mitre": {"id": "T1110 / T1190", "name": "Brute Force / Exploit Public-Facing Application"},
        "response": "Lock affected accounts, check login logs for success after failures, and patch the exposed service.",
    },
    "u2r": {
        "name": "Privilege escalation",
        "mitre": {"id": "T1068", "name": "Exploitation for Privilege Escalation"},
        "response": "Treat as a compromised host: isolate it, preserve evidence, and reset credentials.",
    },
}

# plain-English names for the features the model leans on most (used in explanations)
FEATURE_TEXT = {
    "duration": "connection length (s)",
    "protocol_type": "protocol",
    "service": "destination service",
    "flag": "connection status flag",
    "src_bytes": "bytes sent by source",
    "dst_bytes": "bytes sent back",
    "land": "source and destination are identical",
    "wrong_fragment": "malformed packet fragments",
    "urgent": "urgent packets",
    "hot": "suspicious 'hot' actions",
    "num_failed_logins": "failed login attempts",
    "logged_in": "successfully logged in",
    "num_compromised": "compromise indicators",
    "root_shell": "root shell obtained",
    "su_attempted": "'su root' attempted",
    "num_root": "root accesses",
    "num_file_creations": "files created",
    "num_shells": "shells opened",
    "num_access_files": "access-control files touched",
    "is_guest_login": "guest login",
    "count": "connections to same host (last 2 s)",
    "srv_count": "connections to same service (last 2 s)",
    "serror_rate": "SYN error rate (same host)",
    "srv_serror_rate": "SYN error rate (same service)",
    "rerror_rate": "rejected connection rate (same host)",
    "srv_rerror_rate": "rejected connection rate (same service)",
    "same_srv_rate": "share of connections to same service",
    "diff_srv_rate": "share of connections to different services",
    "srv_diff_host_rate": "share of connections to different hosts",
    "dst_host_count": "connections to this host (last 100)",
    "dst_host_srv_count": "connections to this service (last 100)",
    "dst_host_same_srv_rate": "host: share to same service",
    "dst_host_diff_srv_rate": "host: share to different services",
    "dst_host_same_src_port_rate": "host: share from same source port",
    "dst_host_srv_diff_host_rate": "host: service spread across hosts",
    "dst_host_serror_rate": "host: SYN error rate",
    "dst_host_srv_serror_rate": "host: service SYN error rate",
    "dst_host_rerror_rate": "host: rejected rate",
    "dst_host_srv_rerror_rate": "host: service rejected rate",
}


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
    df["family"] = df["attack"].map(FAMILY).fillna("unknown")
    df["is_attack"] = (df["family"] != "normal").astype(int)
    return df


def novel_attacks(train: pd.DataFrame, test: pd.DataFrame) -> list[str]:
    """Attack types in the test set that the model never saw in training."""
    return sorted(set(test["attack"]) - set(train["attack"]))


if __name__ == "__main__":
    download()
    tr, te = load("train"), load("test")
    print(tr.shape, te.shape)
    print(tr["family"].value_counts().to_dict())
    print(te["family"].value_counts().to_dict())
    print("novel in test:", novel_attacks(tr, te))
