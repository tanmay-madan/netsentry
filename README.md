<div align="center">

# NetSentry

**Machine-learning network intrusion detection that explains every alert, and catches attacks it has never seen.**

![CI](https://github.com/tanmay-madan/netsentry/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12-blue)
![LightGBM](https://img.shields.io/badge/ML-LightGBM%20%2B%20Isolation%20Forest-2f6f4f)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)
![Docker](https://img.shields.io/badge/deploy-Docker-2496ed)

<img src="docs/live.png" width="880" alt="NetSentry live monitor">

</div>

## The idea in one paragraph

A normal ML intrusion detector only recognises attacks it was trained on, which is exactly what real attackers avoid. NetSentry pairs a **supervised classifier** (LightGBM, which knows the attack types it was trained on) with an **anomaly detector** (an Isolation Forest trained only on normal traffic, which flags anything that doesn't look normal). On the official NSL-KDD test set, which contains **17 attack types missing from training**, the hybrid nearly **doubles detection of brand-new attacks (35.9% → 63.5%)** while false alarms stay at about 3%.

## Features

| | |
|---|---|
| **Live monitor** | Replays real test traffic as an air-traffic-control-style strip board. Each connection is a strip coloured by attack type, with running counters and an alert-rate chart. |
| **Explained alerts** | Click any strip: verdict, attack family, **MITRE ATT&CK** technique, the features that drove the decision (TreeSHAP), a recommended response, and the dataset's true label, including when the model got it wrong. |
| **Inspect a connection** | Start from a real example (SYN flood, port scan, password guessing, buffer overflow…), edit any value, and watch the verdict and explanation change. |
| **Scan a file** | Upload up to 20,000 connections in NSL-KDD CSV format and get a breakdown and per-row results. |
| **How it works page** | Model comparison, detection per attack type, every unseen attack type, confusion matrix, feature importance, and stated limits. |
| **REST API** | FastAPI with Swagger docs at `/docs`. |

<table><tr>
<td width="50%"><img src="docs/inspect.png" alt="Inspect a connection"></td>
<td width="50%"><img src="docs/scan.png" alt="Scan a file"></td>
</tr></table>

## How it works

```
 connection (41 features: protocol, service, flag, bytes, error rates, host statistics …)
     │
     ├──► preprocessing ── one-hot (protocol, service, flag) + log-scaling of heavy-tailed counts
     │
     ├──► LightGBM classifier ─────────► normal / DoS / probe / R2L / U2R  (+ probability)
     │         └─ TreeSHAP ────────────► which features drove this verdict
     │
     └──► Isolation Forest (trained on normal traffic only) ──► anomaly score
                                                                   │
  ALERT = classifier says attack  OR  anomaly score > threshold ◄──┘
          (threshold tuned on validation data for ~2% false alarms, never on the test set)
```

| Family | Example attacks | MITRE ATT&CK |
|---|---|---|
| DoS | neptune (SYN flood), smurf, teardrop, apache2 | T1498 / T1499 |
| Probe | portsweep, nmap, satan, mscan | T1046 |
| R2L (remote access) | guess_passwd, warezmaster, httptunnel | T1110 / T1190 |
| U2R (privilege escalation) | buffer_overflow, rootkit, xterm | T1068 |

## Results

Test set: the official **NSL-KDD KDDTest+**, 22,544 connections the model never trained on, including **3,750 connections from 17 attack types that don't exist in training**.

| Model | Mode | Accuracy | F1 | New attacks caught | False alarms |
|---|---|---|---|---|---|
| Logistic regression | classifier only | 79.4% | 0.796 | 40.5% | 8.8% |
| | + anomaly detector | 82.7% | 0.835 | 61.1% | 9.3% |
| Random forest | classifier only | 75.4% | 0.731 | 18.3% | 2.6% |
| | + anomaly detector | 82.0% | 0.817 | 58.1% | 3.1% |
| Neural network (MLP) | classifier only | 77.1% | 0.755 | 19.8% | 3.0% |
| | + anomaly detector | 83.7% | 0.837 | 59.2% | 3.4% |
| LightGBM | classifier only | 79.1% | 0.781 | 35.9% | 2.8% |
| **LightGBM** (in use) | **+ anomaly detector** | **83.7%** | **0.838** | **63.5%** | **3.2%** |

- The anomaly detector improves new-attack detection for **every** model, by 21–40 percentage points.
- LightGBM + anomaly detector has the best F1 and new-attack detection with a low false-alarm rate. ROC-AUC of the classifier: 0.967.
- Detection by family: DoS 90.1%, probe 97.7%, privilege escalation 41.8%, remote access 12.4%.

<img src="docs/model.png" width="700" alt="How it works page">

### Limitations
- **Remote-access (R2L) attacks are the weak spot (12.4%).** Most test R2L traffic is `snmpgetattack`/`snmpguess`, which is effectively indistinguishable from normal SNMP traffic in this dataset, and training has only 995 R2L examples against 2,887 in the test set. This is a known property of NSL-KDD.
- **Old benchmark.** NSL-KDD comes from simulated 1998 traffic. It's good for comparing methods, but a real deployment needs retraining on current flows (e.g. CIC-IDS2017 or your own NetFlow data).
- **No live packet capture.** The model works on connection-level features; turning raw packets into those features (e.g. with Zeek) is outside this project.
- The IP addresses on the live board are randomly generated; NSL-KDD has none.

## API

| Method | Endpoint | Does |
|---|---|---|
| `GET` | `/api/stream?offset=&n=` | next *n* replayed connections, already analyzed |
| `GET` | `/api/connection/{id}` | full analysis of one replayed connection, with explanation |
| `POST` | `/api/analyze` | analyze one connection you describe |
| `GET` | `/api/presets` | real examples of each traffic type |
| `POST` | `/api/scan` | upload a CSV of connections (NSL-KDD format) |
| `GET` | `/api/insights` | evaluation report used by the UI |
| `GET` | `/health` | status and model version |

```bash
curl -X POST localhost:8000/api/analyze -H "content-type: application/json" -d '{
  "protocol_type": "tcp", "service": "private", "flag": "S0",
  "values": {"count": 250, "serror_rate": 1, "srv_serror_rate": 1, "dst_host_count": 255, "dst_host_serror_rate": 1}}'
# → {"verdict": "attack", "family_name": "Denial of service", "mitre": {"id": "T1498 / T1499", ...}, "explanation": [...]}
```

## Run it

```bash
make install    # pip install -r requirements-dev.txt
make train      # download NSL-KDD (~22 MB), compare 4 models, write reports/  (~90 s)
make run        # http://localhost:8000
make test       # 18 tests
```
Or with Docker: `make docker` → http://localhost:7860. It's ready for a Hugging Face Docker Space.

## Project structure
```
src/netsentry/
  data.py     NSL-KDD download/loading, attack families, MITRE mapping, plain-English feature names
  model.py    NetSentry: preprocessing, classifier, anomaly detector, hybrid rule, TreeSHAP explanations
  train.py    4-model comparison, evaluation on unseen attacks, reports, replay sample
  api.py      FastAPI service + serves the dashboard
web/          single-page dashboard (no framework) + self-hosted IBM Plex fonts
tests/        data, model and API tests
```

## Roadmap
- [ ] Train and evaluate on CIC-IDS2017 / UNSW-NB15 for modern traffic
- [ ] Zeek integration to score live traffic from a network interface
- [ ] Autoencoder anomaly detector to compare with Isolation Forest
- [ ] LLM-written incident summaries for grouped alerts

## Data
NSL-KDD: M. Tavallaee, E. Bagheri, W. Lu, A. Ghorbani, *"A Detailed Analysis of the KDD CUP 99 Data Set"*, IEEE CISDA 2009. Downloaded at training time; not stored in this repo.
