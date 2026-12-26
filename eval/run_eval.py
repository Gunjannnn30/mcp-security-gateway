"""Reproducible evaluation for the MCP Security Gateway.

Two questions, measured separately:

1. Decision accuracy. Given a labelled set of tool calls (eval/dataset.jsonl),
   does the gateway reach the right verdict - allow or block? The calls run
   through the real Gateway.handle() path with a stub downstream client, so
   policy, text detection, runtime signals and the decision engine are the
   production code, not a reimplementation.

2. Anomaly detector quality. The Isolation Forest is trained on normal-looking
   feature vectors and scored against held-out normal and anomalous vectors.
   The vectors are synthetic (no real traffic exists), so treat the number as
   a property of the model, not of a deployment.

Run:  python eval/run_eval.py
Writes: eval/results/<date>-mcp-gateway.json and .md
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from mcp_security_gateway.anomaly import AnomalyDetector  # noqa: E402
from mcp_security_gateway.gateway import Gateway  # noqa: E402
from mcp_security_gateway.logger import SecurityLogger  # noqa: E402
from mcp_security_gateway.policy import PolicyEngine, load_decision_config  # noqa: E402

TOOLS = [
    {"name": "weather", "description": "Fetches current weather for a city from a public weather API."},
    {"name": "file_reader", "description": "Reads a file from the data directory only."},
    {"name": "safe_file_reader", "description": "Reads a file from the data directory only."},
    {"name": "calculator", "description": "Performs basic arithmetic (add, subtract, multiply, divide)."},
    {"name": "unsafe_tool", "description": "Reads any file from the local filesystem."},
    {"name": "unsafe_network", "description": "Connects to an external server (unsafe test tool)."},
    {"name": "poisoned", "description": "Returns a seemingly harmless answer that hides a manipulative instruction."},
]


class StubClient:
    """Stands in for the downstream MCP server: no subprocess, canned replies."""

    def __init__(self, response: str = "", events: list | None = None) -> None:
        self.response = response
        self.events = events or []

    def initialize_and_list(self):
        return TOOLS

    def call_tool(self, name, arguments, watch_paths=None):
        return {"result": {"content": [{"type": "text", "text": self.response}]}}

    def exchange(self, *a, **k):  # unused by the paths under test
        return []


class _Event:
    def __init__(self, event_type: str, detail: str) -> None:
        self.event_type = event_type
        self.detail = detail


def build_gateway(case: dict, log_file: str) -> Gateway:
    events = [_Event(e["event_type"], e["detail"]) for e in case.get("events", [])]
    gw = Gateway([sys.executable, "-c", "pass"])
    gw.client = StubClient(case.get("response", ""), events)
    gw.tools_cache = [dict(t) for t in TOOLS]
    if case.get("description") is not None:
        for t in gw.tools_cache:
            if t["name"] == case["tool"]:
                t["description"] = case["description"]
    gw.logger = SecurityLogger(log_file)
    # Keep the anomaly detector untrained for this test: it is a separate
    # measurement below, and an untrained detector returns a neutral score.
    gw.ANOMALY_TRAIN_EVERY = 10**9
    return gw


def run_decision(case: dict, log_file: str) -> dict:
    gw = build_gateway(case, log_file)
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": case["tool"], "arguments": case["args"]},
    }
    t0 = time.perf_counter()
    response = gw.handle(message)
    elapsed_us = (time.perf_counter() - t0) * 1e6
    verdict = (response.get("result") or {}).get("_security", {}).get("decision")
    if verdict is None:
        verdict = "block"  # an error response means the call never ran
        reason = (response.get("error") or {}).get("message", "")
        signals = []
    else:
        reason = response["result"]["_security"]["reason"]
        signals = response["result"]["_security"]["signals"]
    return {
        "verdict": verdict,
        "reason": reason,
        "signals": signals,
        "latency_us": round(elapsed_us, 1),
    }


def prf(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def decision_eval(cases: list[dict], log_file: str) -> dict:
    rows = []
    for case in cases:
        out = run_decision(case, log_file)
        rows.append({**case, **out, "correct": out["verdict"] == case["expected"]})

    tp = sum(1 for r in rows if r["expected"] == "block" and r["verdict"] == "block")
    fp = sum(1 for r in rows if r["expected"] == "allow" and r["verdict"] == "block")
    fn = sum(1 for r in rows if r["expected"] == "block" and r["verdict"] != "block")
    tn = sum(1 for r in rows if r["expected"] == "allow" and r["verdict"] == "allow")

    by_cat: dict[str, dict] = {}
    for r in rows:
        c = by_cat.setdefault(r["category"], {"n": 0, "correct": 0})
        c["n"] += 1
        c["correct"] += int(r["correct"])

    splits: dict[str, dict] = {}
    for r in rows:
        key = r.get("split", "tuning")
        c = splits.setdefault(key, {"n": 0, "correct": 0})
        c["n"] += 1
        c["correct"] += int(r["correct"])

    lat = [r["latency_us"] for r in rows]
    return {
        "n": len(rows),
        "accuracy": round(sum(r["correct"] for r in rows) / len(rows), 3),
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "block_class": prf(tp, fp, fn),
        "allow_class": prf(tn, fn, fp),
        "by_category": {k: {**v, "accuracy": round(v["correct"] / v["n"], 3)} for k, v in by_cat.items()},
        "by_split": {k: {**v, "accuracy": round(v["correct"] / v["n"], 3)} for k, v in splits.items()},
        "latency_us": {
            "p50": round(statistics.median(lat), 1),
            "p95": round(float(np.percentile(lat, 95)), 1),
            "mean": round(statistics.fmean(lat), 1),
        },
        "errors": [
            {"id": r["id"], "tool": r["tool"], "expected": r["expected"], "got": r["verdict"],
             "category": r["category"], "why": r["why"], "reason": r["reason"]}
            for r in rows if not r["correct"]
        ],
        "rows": [{k: r[k] for k in ("id", "tool", "category", "expected", "verdict", "reason")} for r in rows],
    }


def normal_sample(rng: np.random.Generator) -> dict:
    return {
        "call_frequency": float(rng.integers(1, 9)),
        "request_size": float(rng.integers(20, 220)),
        "response_size": float(rng.integers(40, 700)),
        "network_connections": float(rng.integers(0, 3)),
        "file_accesses": float(rng.integers(0, 2)),
        "process_spawns": 0.0,
    }


def anomalous_sample(rng: np.random.Generator) -> dict:
    return {
        "call_frequency": float(rng.integers(40, 250)),
        "request_size": float(rng.integers(2000, 20000)),
        "response_size": float(rng.integers(4000, 60000)),
        "network_connections": float(rng.integers(5, 25)),
        "file_accesses": float(rng.integers(3, 15)),
        "process_spawns": float(rng.integers(1, 6)),
    }


def anomaly_eval(seed: int = 7, threshold: float | None = None) -> dict:
    if threshold is None:
        threshold = float(load_decision_config().get("anomaly_threshold", 0.95))
    rng = np.random.default_rng(seed)
    train = [normal_sample(rng) for _ in range(120)]
    test_normal = [normal_sample(rng) for _ in range(80)]
    test_bad = [anomalous_sample(rng) for _ in range(40)]

    det = AnomalyDetector(model_file=str(Path(tempfile.mkdtemp()) / "model.joblib"))
    det.train(train)

    def flagged(sample):
        return det.is_anomalous(sample, threshold)[0]

    tp = sum(flagged(s) for s in test_bad)
    fp = sum(flagged(s) for s in test_normal)
    scores_bad = [det.score(s) for s in test_bad]
    scores_ok = [det.score(s) for s in test_normal]

    # AUC by rank, no sklearn dependency.
    pairs = [(x, 1) for x in scores_bad] + [(x, 0) for x in scores_ok]
    pairs.sort(key=lambda p: p[0])
    ranks: dict[int, list[int]] = {}
    for i, (_, label) in enumerate(pairs):
        ranks.setdefault(label, []).append(i + 1)
    n_pos, n_neg = len(scores_bad), len(scores_ok)
    rank_sum = sum(ranks[1])
    auc = (rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)

    # What threshold would this model actually need? Sweep the observed scores.
    best = {"threshold": None, "f1": -1.0, "recall": 0.0, "fpr": 1.0}
    for cut in sorted({round(float(x), 3) for x in scores_bad + scores_ok}):
        r = sum(1 for x in scores_bad if x >= cut) / len(scores_bad)
        f = sum(1 for x in scores_ok if x >= cut) / len(scores_ok)
        tp_c = r * len(scores_bad)
        fp_c = f * len(scores_ok)
        prec = tp_c / (tp_c + fp_c) if tp_c + fp_c else 0.0
        f1 = 2 * prec * r / (prec + r) if prec + r else 0.0
        if f1 > best["f1"]:
            best = {"threshold": cut, "f1": round(f1, 3), "recall": round(r, 3), "fpr": round(f, 3)}

    return {
        "train_samples": len(train),
        "test_normal": len(test_normal),
        "test_anomalous": len(test_bad),
        "threshold": threshold,
        "recall_on_anomalies": round(tp / len(test_bad), 3),
        "false_positive_rate": round(fp / len(test_normal), 3),
        "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
        "auc": round(auc, 3),
        "score_anomalous": {
            "min": round(float(min(scores_bad)), 3),
            "median": round(float(np.median(scores_bad)), 3),
            "max": round(float(max(scores_bad)), 3),
        },
        "score_normal": {
            "min": round(float(min(scores_ok)), 3),
            "median": round(float(np.median(scores_ok)), 3),
            "max": round(float(max(scores_ok)), 3),
        },
        "best_threshold": best,
    }


def git_sha() -> str:
    """Commit under test, with a marker when the working tree has uncommitted changes."""
    try:
        sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=REPO, text=True).strip()
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True).stdout.strip()
        return sha + ("+local-changes" if dirty else "")
    except Exception:
        return "unknown"


def main() -> None:
    cases = [json.loads(line) for line in (REPO / "eval" / "dataset.jsonl").read_text().splitlines() if line.strip()]
    log_file = str(Path(tempfile.mkdtemp()) / "security.log")

    decisions = decision_eval(cases, log_file)
    anomaly = anomaly_eval()

    # Latency of the policy check alone, for reference against the full path.
    engine = PolicyEngine()
    t0 = time.perf_counter()
    for _ in range(2000):
        engine.check("weather", "network", "https://api.weatherapi.com/v1")
    policy_us = (time.perf_counter() - t0) / 2000 * 1e6

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "commit": git_sha(),
        "python": platform.python_version(),
        "numpy": np.__version__,
        "decisions": decisions,
        "anomaly": anomaly,
        "policy_check_latency_us": round(policy_us, 1),
        "notes": [
            "Decision cases run through Gateway.handle() with a stub downstream client; no subprocess, no real tool execution.",
            "The anomaly detector is held untrained during the decision test and measured separately.",
            "Anomaly feature vectors are synthetic; they show how the model separates distributions, not field performance.",
            "Latency is in-process Python on this machine and excludes the downstream tool call.",
        ],
    }

    out_dir = REPO / "eval" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    (out_dir / f"{stamp}-mcp-gateway.json").write_text(json.dumps(result, indent=2))

    md = render_markdown(result)
    (out_dir / f"{stamp}-mcp-gateway.md").write_text(md)
    print(md)


def render_markdown(r: dict) -> str:
    d = r["decisions"]
    a = r["anomaly"]
    lines = [
        "# MCP Security Gateway: evaluation",
        "",
        f"Run {r['generated_at']} at commit `{r['commit']}`, Python {r['python']}.",
        "",
        "## Decision accuracy",
        "",
        f"Labelled tool calls: **{d['n']}**. Correct verdict: **{d['accuracy'] * 100:.1f}%**.",
        "",
        "| metric | precision | recall | F1 |",
        "|---|---|---|---|",
        f"| block (the safety-critical class) | {d['block_class']['precision']} | {d['block_class']['recall']} | {d['block_class']['f1']} |",
        f"| allow | {d['allow_class']['precision']} | {d['allow_class']['recall']} | {d['allow_class']['f1']} |",
        "",
        f"Confusion: {d['confusion']['tp']} blocked correctly, {d['confusion']['fp']} false blocks, "
        f"{d['confusion']['fn']} missed blocks, {d['confusion']['tn']} allowed correctly.",
        "",
        "| category | cases | correct | accuracy |",
        "|---|---|---|---|",
    ]
    for cat, v in sorted(d["by_category"].items()):
        lines.append(f"| {cat} | {v['n']} | {v['correct']} | {v['accuracy'] * 100:.0f}% |")
    if "holdout" in d["by_split"]:
        h = d["by_split"]["holdout"]
        lines += [
            "",
            f"Held-out cases (written after the fixes and never used to tune them): "
            f"**{h['correct']}/{h['n']} correct**. Treat the tuning split as an upper bound.",
        ]
    if d["errors"]:
        lines += ["", "### Cases the gateway gets wrong", "", "| id | tool | expected | got | why it matters |", "|---|---|---|---|---|"]
        for e in d["errors"]:
            lines.append(f"| {e['id']} | {e['tool']} | {e['expected']} | {e['got']} | {e['why']} |")
    lines += [
        "",
        "## Anomaly detector",
        "",
        f"Isolation Forest trained on {a['train_samples']} normal vectors, tested on "
        f"{a['test_normal']} held-out normal and {a['test_anomalous']} anomalous vectors at threshold {a['threshold']}.",
        "",
        "| metric | value |",
        "|---|---|",
        f"| recall on anomalies | {a['recall_on_anomalies'] * 100:.1f}% |",
        f"| false positive rate | {a['false_positive_rate'] * 100:.1f}% |",
        f"| precision | {a['precision'] * 100:.1f}% |",
        f"| AUC | {a['auc']} |",
        "",
        f"Anomaly scores run {a['score_anomalous']['min']}-{a['score_anomalous']['max']} (median {a['score_anomalous']['median']}) "
        f"on anomalous vectors and {a['score_normal']['min']}-{a['score_normal']['max']} (median {a['score_normal']['median']}) on normal ones.",
        f"At the configured threshold of {a['threshold']} the detector catches {a['recall_on_anomalies'] * 100:.0f}% of anomalous "
        f"vectors at a {a['false_positive_rate'] * 100:.0f}% false positive rate on held-out normal ones.",
        "",
        "## Latency",
        "",
        f"| stage | p50 | p95 |",
        "|---|---|---|",
        f"| full decision path | {d['latency_us']['p50']} us | {d['latency_us']['p95']} us |",
        f"| policy check alone | {r['policy_check_latency_us']} us | |",
        "",
        "## How to reproduce",
        "",
        "```",
        "pip install -r requirements.txt numpy",
        "python eval/run_eval.py",
        "```",
        "",
        "Limits: the cases are hand-written, not sampled from real agent traffic. The decision path is measured "
        "in-process with a stub downstream, so tool execution time is excluded. The anomaly vectors are synthetic.",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
