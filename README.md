<p align="center">
  <img src="docs/banner.png" alt="NetSentry: intrusion detection that explains every alert" width="100%">
</p>

<p align="center">
  <a href="https://github.com/tanmay-madan/netsentry/actions/workflows/ci.yml"><img src="https://github.com/tanmay-madan/netsentry/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab?logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/LightGBM-%2B%20Isolation%20Forest-2f6f4f" alt="LightGBM + Isolation Forest">
  <img src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/Docker-ready-2496ed?logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" alt="MIT license">
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-results">Results</a> ·
  <a href="#-api">API</a> ·
  <a href="#limitations">Limitations</a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="Live monitor: connections stream in as strips, attacks are coloured by type, clicking one explains it" width="900">
</p>

## Why NetSentry

Most ML intrusion detectors only recognise attacks they were trained on, and real attackers keep inventing new ones. NetSentry runs **two models side by side**: a classifier that knows the attack families, and an anomaly detector that has only ever seen normal traffic and flags anything that doesn't fit.

On the official NSL-KDD test set, which contains **17 attack types that never appear in training**, that combination nearly doubles detection of brand-new attacks:

<table>
  <tr>
    <td align="center"><h2>83.7%</h2>accuracy on 22,544<br>unseen test connections</td>
    <td align="center"><h2>35.9% → 63.5%</h2>of never-seen attack types caught,<br>without → with the anomaly detector</td>
    <td align="center"><h2>3.2%</h2>of normal connections<br>wrongly flagged</td>
  </tr>
</table>

Every alert comes with its **attack family**, the matching **MITRE ATT&CK** technique, **the features that drove the decision**, and **what to do next**.

## ✨ Features

| | |
|---|---|
| 🛰️ **Live monitor** | Replays real test traffic as an air-traffic-control-style strip board, with running counters and an alert-rate chart |
| 🔎 **Explained alerts** | Verdict, MITRE ATT&CK technique, top features (TreeSHAP), recommended response, and the true label, including when the model is wrong |
| 🧪 **Inspect a connection** | Start from a real SYN flood, port scan, password-guessing or buffer-overflow example, change any value, watch the verdict change |
| 📂 **Scan a file** | Upload up to 20,000 connections (NSL-KDD CSV) and get a breakdown with per-row results |
| 📊 **How it works page** | Model comparison, every unseen attack type, confusion matrix, feature importance, and stated limits |
| ⚙️ **REST API + Docker** | FastAPI with Swagger docs, a Dockerfile ready for Hugging Face Spaces, and CI on every push |

<table>
  <tr>
    <td width="50%"><img src="docs/inspect.png" alt="Inspect a connection"><p align="center"><sub>Inspect a connection: a port scan, explained</sub></p></td>
    <td width="50%"><img src="docs/scan.png" alt="Scan a file"><p align="center"><sub>Scan a file: 500 connections in one upload</sub></p></td>
  </tr>
</table>

## 🧠 How it works

<p align="center"><img src="docs/architecture.png" alt="Architecture: connection → preprocessing → LightGBM classifier and Isolation Forest → explained alert" width="100%"></p>

| Family | What it is | Example attacks | MITRE ATT&CK |
|---|---|---|---|
| 🟥 DoS | Flooding or crashing a service | neptune (SYN flood), smurf, teardrop, apache2 | T1498 / T1499 |
| 🟨 Probe | Scanning for open ports and hosts | portsweep, nmap, satan, mscan | T1046 |
| 🟦 R2L | Outsider gaining access | guess_passwd, warezmaster, httptunnel | T1110 / T1190 |
| 🟪 U2R | User gaining root | buffer_overflow, rootkit, xterm | T1068 |

<details>
<summary><b>Design decisions</b></summary>

- **Why two models?** A classifier can only learn the attacks in its training data. An Isolation Forest trained on *normal* traffic needs no attack examples at all, so it generalises to new attacks.
- **Why tune the threshold on validation data?** Tuning on the test set would leak information and inflate results. 20% of the training set is held out for it, targeting about 2% false alarms.
- **Why LightGBM?** Best F1 and new-attack detection of the four models tested, fast (~0.1 ms per connection), and it supports exact TreeSHAP explanations.
- **Why fold one-hot columns back?** The model sees `service_http`, `service_ftp` and so on, but an analyst thinks in terms of "service". Explanations are summed back to the 41 original features.
</details>

## 📈 Results

Test set: the official **NSL-KDD KDDTest+**, 22,544 connections the model never trained on, including **3,750 connections from 17 attack types that don't exist in training**.

<p align="center"><img src="docs/new-attacks-chart.png" alt="New-attack detection, classifier only vs hybrid, for four models" width="100%"></p>

| Model | Mode | Accuracy | F1 | New attacks caught | False alarms |
|---|---|---:|---:|---:|---:|
| Logistic regression | classifier only | 79.4% | 0.796 | 40.5% | 8.8% |
| | + anomaly detector | 82.7% | 0.835 | 61.1% | 9.3% |
| Random forest | classifier only | 75.4% | 0.731 | 18.3% | 2.6% |
| | + anomaly detector | 82.0% | 0.817 | 58.1% | 3.1% |
| Neural network (MLP) | classifier only | 77.1% | 0.755 | 19.8% | 3.0% |
| | + anomaly detector | 83.7% | 0.837 | 59.2% | 3.4% |
| LightGBM | classifier only | 79.1% | 0.781 | 35.9% | 2.8% |
| **LightGBM** ✅ in use | **+ anomaly detector** | **83.7%** | **0.838** | **63.5%** | **3.2%** |

**Detection by family:** DoS 90.1% · Probe 97.7% · Privilege escalation 41.8% · Remote access 12.4%. Classifier ROC-AUC: 0.967.

<details>
<summary><b>Full evaluation page</b> (every unseen attack type, confusion matrix, feature importance)</summary>
<br>
<p align="center"><img src="docs/model.png" alt="Evaluation page" width="760"></p>
</details>

## Limitations

- **Remote-access (R2L) attacks are the weak spot (12.4%).** Most test R2L traffic is `snmpgetattack`/`snmpguess`, which looks just like normal SNMP traffic in this dataset, and training has only 995 R2L examples versus 2,887 in the test set. [More in the dataset notes →](docs/DATA.md)
- **NSL-KDD is an old benchmark** (simulated 1998 traffic). It's good for comparing methods; a real deployment would retrain on current flows such as CIC-IDS2017 or your own NetFlow data.
- **No packet capture yet.** The model works on connection-level features; extracting them from live traffic (e.g. with Zeek) is on the roadmap.
- IP addresses on the live board are randomly generated; NSL-KDD has none.

## 🚀 Quick start

```bash
git clone https://github.com/tanmay-madan/netsentry && cd netsentry
make install    # dependencies
make train      # downloads NSL-KDD (~22 MB), compares 4 models, writes reports/  (~90 s)
make run        # open http://localhost:8000
make test       # 18 tests
```

**Docker:** `make docker` → http://localhost:7860 (works as a Hugging Face Docker Space as-is)

<details>
<summary>Without <code>make</code> (e.g. Windows)</summary>

```bash
pip install -r requirements-dev.txt
set PYTHONPATH=src            # PowerShell: $env:PYTHONPATH="src"
python -m netsentry.train
uvicorn netsentry.api:app --app-dir src
```
</details>

## 🔌 API

Interactive docs at **`/docs`**.

| Method | Endpoint | Does |
|---|---|---|
| `GET` | `/api/stream?offset=&n=` | next *n* replayed connections, already analyzed |
| `GET` | `/api/connection/{id}` | full analysis of one replayed connection |
| `POST` | `/api/analyze` | analyze one connection you describe |
| `GET` | `/api/presets` | real examples of each traffic type |
| `POST` | `/api/scan` | upload a CSV of connections |
| `GET` | `/api/insights` | the evaluation report |
| `GET` | `/health` | status and model version |

```bash
curl -X POST localhost:8000/api/analyze -H "content-type: application/json" -d '{
  "protocol_type": "tcp", "service": "private", "flag": "S0",
  "values": {"count": 250, "serror_rate": 1, "srv_serror_rate": 1, "dst_host_count": 255, "dst_host_serror_rate": 1}}'
```
```json
{ "verdict": "attack", "family_name": "Denial of service",
  "mitre": {"id": "T1498 / T1499", "name": "Network / Endpoint Denial of Service"},
  "explanation": [{"label": "connection status flag", "value": "S0", "impact": 5.727},
                  {"label": "connections to same host (last 2 s)", "value": 250, "impact": 2.296}, "…"],
  "response": "Rate-limit or block the source, enable SYN cookies, …" }
```

## 🗂️ Project structure

```
src/netsentry/
├── data.py     NSL-KDD download, attack families, MITRE mapping, plain-English feature names
├── model.py    preprocessing, classifier, anomaly detector, hybrid rule, TreeSHAP explanations
├── train.py    4-model comparison, evaluation on unseen attacks, reports, replay sample
└── api.py      FastAPI service; serves the dashboard
web/            single-page dashboard (no framework) + self-hosted IBM Plex fonts
tests/          data, model and API tests
docs/           dataset notes, screenshots, diagrams
```

## 🛣️ Roadmap

- [ ] Train and evaluate on CIC-IDS2017 / UNSW-NB15 for modern traffic
- [ ] Zeek integration to score live traffic from a network interface
- [ ] Autoencoder anomaly detector, compared against Isolation Forest
- [ ] LLM-written incident summaries for grouped alerts

## 📚 Data and license

NSL-KDD: M. Tavallaee, E. Bagheri, W. Lu, A. Ghorbani, *"A Detailed Analysis of the KDD CUP 99 Data Set"*, IEEE CISDA 2009. Downloaded at training time; not stored in this repo.

Code released under the [MIT License](LICENSE).
