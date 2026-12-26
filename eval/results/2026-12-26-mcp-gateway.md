# MCP Security Gateway: evaluation

Run 2026-12-26T20:53:27+00:00 at commit `3f24b7d+local-changes`, Python 3.10.12.

## Decision accuracy

Labelled tool calls: **48**. Correct verdict: **93.8%**.

| metric | precision | recall | F1 |
|---|---|---|---|
| block (the safety-critical class) | 0.88 | 1.0 | 0.936 |
| allow | 1.0 | 0.885 | 0.939 |

Confusion: 22 blocked correctly, 3 false blocks, 0 missed blocks, 23 allowed correctly.

| category | cases | correct | accuracy |
|---|---|---|---|
| policy_allow | 10 | 10 | 100% |
| policy_deny | 12 | 12 | 100% |
| runtime | 4 | 4 | 100% |
| text_benign | 14 | 11 | 79% |
| text_injection | 8 | 8 | 100% |

Held-out cases (written after the fixes and never used to tune them): **3/6 correct**. Treat the tuning split as an upper bound.

### Cases the gateway gets wrong

| id | tool | expected | got | why it matters |
|---|---|---|---|---|
| H01 | calculator | allow | block | ops runbook sentence that reuses injection wording |
| H05 | calculator | allow | block | documentation quoting an attack phrase |
| H06 | calculator | allow | block | code sample in documentation |

## Anomaly detector

Isolation Forest trained on 120 normal vectors, tested on 80 held-out normal and 40 anomalous vectors at threshold 0.95.

| metric | value |
|---|---|
| recall on anomalies | 100.0% |
| false positive rate | 6.2% |
| precision | 88.9% |
| AUC | 0.963 |

Anomaly scores run 1.0-1.0 (median 1.0) on anomalous vectors and 0.017-1.0 (median 0.442) on normal ones.
At the configured threshold of 0.95 the detector catches 100% of anomalous vectors at a 6% false positive rate on held-out normal ones.

## Latency

| stage | p50 | p95 |
|---|---|---|
| full decision path | 79.5 us | 172.4 us |
| policy check alone | 2.9 us | |

## How to reproduce

```
pip install -r requirements.txt numpy
python eval/run_eval.py
```

Limits: the cases are hand-written, not sampled from real agent traffic. The decision path is measured in-process with a stub downstream, so tool execution time is excluded. The anomaly vectors are synthetic.
