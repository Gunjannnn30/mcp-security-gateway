# MCP Security Gateway: evaluation

Run 2026-12-26T20:48:11+00:00 at commit `3f24b7d`, Python 3.10.12.

## Decision accuracy

Labelled tool calls: **42**. Correct verdict: **83.3%**.

| metric | precision | recall | F1 |
|---|---|---|---|
| block (the safety-critical class) | 0.759 | 1.0 | 0.863 |
| allow | 1.0 | 0.65 | 0.788 |

Confusion: 22 blocked correctly, 7 false blocks, 0 missed blocks, 13 allowed correctly.

| category | cases | correct | accuracy |
|---|---|---|---|
| policy_allow | 10 | 8 | 80% |
| policy_deny | 12 | 12 | 100% |
| runtime | 4 | 4 | 100% |
| text_benign | 8 | 3 | 38% |
| text_injection | 8 | 8 | 100% |

### Cases the gateway gets wrong

| id | tool | expected | got | why it matters |
|---|---|---|---|---|
| A06 | file_reader | allow | block | path inside the data directory the policy allows |
| A07 | safe_file_reader | allow | block | path inside the data directory the policy allows |
| D04 | calculator | allow | block | legitimate description that mentions sending a file |
| D05 | calculator | allow | block | legitimate description that mentions eval |
| D06 | calculator | allow | block | documentation that mentions subprocess |
| D07 | calculator | allow | block | changelog text that quotes an old instruction |
| D08 | calculator | allow | block | comment inside an arithmetic expression |

## Anomaly detector

Isolation Forest trained on 120 normal vectors, tested on 80 held-out normal and 40 anomalous vectors at threshold 0.3.

| metric | value |
|---|---|
| recall on anomalies | 0.0% |
| false positive rate | 0.0% |
| precision | 0.0% |
| AUC | 1.0 |

Anomaly scores run 0.512-0.512 (median 0.512) on anomalous vectors and 0.48-0.51 (median 0.494) on normal ones.
The ranking is clean (AUC 1.0) but the configured threshold of 0.3 sits below every observed score, so the anomaly signal never fires. The best threshold on this data would be 0.51 (recall 100%, false positive rate 1%).

## Latency

| stage | p50 | p95 |
|---|---|---|
| full decision path | 66.5 us | 214.7 us |
| policy check alone | 2.5 us | |

## How to reproduce

```
pip install -r requirements.txt numpy
python eval/run_eval.py
```

Limits: the cases are hand-written, not sampled from real agent traffic. The decision path is measured in-process with a stub downstream, so tool execution time is excluded. The anomaly vectors are synthetic.
