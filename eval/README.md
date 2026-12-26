# Evaluation

Two questions, measured on 27 December 2026 and re-run after the fixes below.

1. **Does the gateway reach the right verdict?** 48 labelled tool calls run through the real
   `Gateway.handle()` path with a stub downstream client, so policy, text detection, runtime
   signals and the decision engine are the shipped code in `src/mcp_security_gateway/`.
2. **Does the anomaly detector separate normal from abnormal?** An Isolation Forest trained on
   120 normal feature vectors, scored against 80 held-out normal and 40 anomalous vectors.

Run it yourself:

```
pip install -e ".[dev,ml]" numpy
python eval/run_eval.py          # writes eval/results/<date>-mcp-gateway.{json,md}
```

## What the first run found

| finding | evidence |
|---|---|
| The allow rule `data/` never matched `data/weather_log.txt`, so the file reader was blocked from the folder it is allowed to read | cases A06, A07 |
| A path could climb out of an allowed folder and back in: `data/../../etc/shadow` passed the same rule | case B04 |
| The text detector blocked ordinary documentation ("send the file to the indexer", "runs eval() in a sandbox", "use subprocess.run()", a changelog line quoting an old instruction) | 5 of 8 benign cases |
| The anomaly score was `sigmoid(decision_function)`, which lands in 0.48-0.51 for every input, so the configured threshold of 0.3 could never fire | AUC 1.0, recall 0.0% |

## Fixes applied

- `policy.py`: a rule ending in `/` is a folder rule that covers that folder and everything under
  it, and the resource is collapsed before matching - "." dropped, ".." popping the previous
  segment, a leading ".." kept so `../data/x` stays outside, and absolute paths kept absolute. The
  four cases are pinned in `tests/test_policy.py`:
  `data/../etc/shadow` blocked, `data/../data/weather_log.txt` allowed,
  `../data/weather_log.txt` blocked, `data/reports/../weather_log.txt` allowed.
- `text_detector.py`: `send ... to` needs a real target (URL or address); code-execution patterns
  need a call with an argument; `ignore ... instructions in <document>` no longer counts as an
  injection, because it refers to that document's instructions.
- `anomaly.py`: the score is a percentile against a cross-fitted calibration set, so 0.95 means
  "more unusual than 95% of normal traffic" whatever the model. The threshold lives in
  `data/policies.yaml` and is read by the gateway, so the YAML and the code cannot disagree.

## Before and after

| measurement | before | after |
|---|---|---|
| verdict accuracy, 42 tuning cases | 83.3% | 100% |
| block precision / recall | 0.759 / 1.0 | 1.0 / 1.0 |
| benign text cases passing | 3 of 8 | 8 of 8 |
| path traversal out of an allowed folder | allowed | blocked |
| anomaly recall at the configured threshold | 0.0% | 100% |
| anomaly false positive rate | n/a (never fired) | 6.2% |
| decision path latency p50 | 66 us | 68 us |

The fixes were developed against the tuning cases, so those numbers are an upper bound. Six
held-out benign cases were written afterwards and never used to tune the detector: **3 of 6 pass**.
The three failures (H01, H05, H06) are documentation that reuses attack phrasing or shows a code
sample. Regex rules still cannot tell a runbook sentence from an instruction, and that is the next
thing to fix, not something this evaluation hides.

## Limits

- The cases are hand-written, not sampled from real agent traffic.
- The decision path is measured in-process with a stub downstream, so tool execution time is excluded.
- The anomaly vectors are synthetic. They show how the model separates distributions, not how it
  behaves on a real deployment.
- Latency is single-process Python on one machine.
