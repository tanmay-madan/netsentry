# NetSentry

Machine-learning network intrusion detection on NSL-KDD.

Work in progress.

First results on the official test set (LightGBM + Isolation Forest): 83.7% accuracy,
63.5% of never-seen attack types caught (35.9% without the anomaly detector), 3.2% false alarms.

The plan: a classifier for known attack types plus an anomaly detector for attacks
that never appear in training, with explanations for every alert.

## Data
NSL-KDD (Tavallaee et al., 2009): 125,973 training and 22,544 test connections, 41 features each.
The test set contains 17 attack types that don't exist in the training set.

```bash
pip install -r requirements.txt
PYTHONPATH=src python -m netsentry.data
```
