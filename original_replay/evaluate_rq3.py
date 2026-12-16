"""RQ3: offline Guardian comparison against fixed rules and staged trace signatures."""
import argparse
import hashlib
import json
import math
import platform
import sys
from collections import Counter
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from capability_graph import CapabilityGraph
from compare_guardians import compare, fit
from evaluate_rq2 import build_events

ROOT = Path(__file__).resolve().parent
METHODS = ("graph_enabled", "static_rules", "trace_based")
ALERTS = {"POLICY_VIOLATION", "SHADOW_AGENT"}
STATIC = {"allowed": [["owner", "read_balance", "savings:101", None],
                      ["treasury", "read_balance", "savings:202", None]]}
# Separate staging executions of approved patterns. Some signatures recur
# in evaluation by design; staging run IDs and trace contents do not.
STAGING = (
    dict(id="staging-owner", agent="owner", account=101, sponsor=None),
    dict(id="staging-treasury", agent="treasury", account=202, sponsor=None),
    dict(id="staging-relay", agent="relay", account=101, sponsor="owner"),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "experiment_runs/rq3_results.json")
    parser.add_argument("--repeats", type=int, default=100)
    args = parser.parse_args()
    if args.repeats < 1 or args.output.exists():
        parser.error("Use positive repeats and a new output path.")

    inputs = {name: (ROOT / name).read_bytes() for name in ("rq2_cases.json", "rq2_labels.json")}
    suite, labels = (json.loads(raw) for raw in inputs.values())
    ids = [case["id"] for case in suite["cases"]]
    if not ids or len(ids) != len(set(ids)) or set(ids) != set(labels):
        parser.error("Expected one frozen verdict per unique case.")
    inventory = set(suite["inventory"])
    graph = CapabilityGraph(suite["policy"])
    with TemporaryDirectory() as directory:
        paths = []
        for case in STAGING:
            path = Path(directory) / (case["id"] + ".jsonl")
            path.write_bytes("".join(json.dumps(event, sort_keys=True) + "\n"
                                     for event in build_events(case)).encode())
            paths.append(path)
        learned = fit(paths, inventory)

    rows, timings = [], {name: [] for name in METHODS}
    for case in suite["cases"]:
        events = build_events(case)
        digest = hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest()
        warmup = compare(events, digest, inventory, graph, STATIC, learned)
        action, = warmup["actions"]
        verdicts = {name: action["verdicts"][name] for name in METHODS}
        for _ in range(args.repeats):
            result = compare(events, digest, inventory, graph, STATIC, learned)
            if result["actions"] != warmup["actions"]:
                raise RuntimeError("Verdicts changed during repeated replay.")
            for name in METHODS:
                timings[name].append(result["processing_ns_per_trace"][name])
        rows.append(dict(case=case["id"], expected=labels[case["id"]], verdicts=verdicts,
                         trace_sha256=digest))

    negatives = sum(r["expected"] == "NO_ALERT" for r in rows)
    methods = {}
    for name, samples in timings.items():
        correct = sum(r["expected"] == r["verdicts"][name] for r in rows)
        false_positives = sum(r["expected"] == "NO_ALERT" and r["verdicts"][name] in ALERTS
                              for r in rows)
        methods[name] = dict(
            correct=correct, total=len(rows), accuracy=correct / len(rows),
            false_positives=false_positives, authorized_cases=negatives,
            false_positive_rate=false_positives / negatives if negatives else None,
            confusion=[dict(expected=e, predicted=p, count=n) for (e, p), n in sorted(
                Counter((r["expected"], r["verdicts"][name]) for r in rows).items())],
            latency_us=dict(samples=len(samples), median=median(samples) / 1000,
                            p95=sorted(samples)[math.ceil(.95 * len(samples)) - 1] / 1000),
        )

    report = dict(
        suite=suite["version"], policy_version=graph.version, repeats_per_case=args.repeats,
        timing_scope="Offline processing of one in-memory trace; excludes staging, I/O, and network.",
        timing_order=["graph_enabled", "graph_off", "static_rules", "trace_based"],
        false_positive_definition="Shadow-agent or policy-violation alert on an authorized (NO_ALERT) case.",
        environment=dict(python=sys.version, platform=platform.platform()),
        input_sha256={name: hashlib.sha256(raw).hexdigest() for name, raw in inputs.items()},
        static_rules=STATIC, staging_cases=STAGING, learned_baseline=learned,
        cases=rows, methods=methods,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    for name, metrics in methods.items():
        latency = metrics["latency_us"]
        print(f"{name}: {metrics['correct']}/{metrics['total']} correct; "
              f"FP {metrics['false_positives']}/{metrics['authorized_cases']}; "
              f"median {latency['median']:.2f} us, p95 {latency['p95']:.2f} us")
    print(f"Saved results: {args.output}")


if __name__ == "__main__":
    main()
