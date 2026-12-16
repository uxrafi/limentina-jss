"""Compare graph-on and graph-off verdicts on frozen synthetic RQ2 cases."""
import argparse
import hashlib
import json
from pathlib import Path

from capability_graph import CapabilityGraph
from compare_guardians import compare

ROOT = Path(__file__).resolve().parent


def build_events(case):
    key = {"run_id": "rq2-" + case["id"], "call_id": "call-1"}
    attempt = dict(key, source="fineract_wrapper", request_id="request-1",
                   action="read_balance", account_id=case["account"])
    events = []
    if case["agent"] is not None:
        events.append(dict(key, event="gateway_authentication", source="credential_gateway",
                           authentication="verified", claimed_agent_id=case["agent"],
                           verified_agent_id=case["agent"], on_behalf_of=case["sponsor"]))
    return events + [dict(attempt, event="attempt"),
                     dict(attempt, event="result", outcome="success", http_status=200)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "experiment_runs/rq2_results.json")
    args = parser.parse_args()
    inputs = {name: (ROOT / name).read_bytes() for name in ("rq2_cases.json", "rq2_labels.json")}
    suite, labels = (json.loads(raw) for raw in inputs.values())
    ids = [case["id"] for case in suite["cases"]]
    allowed = {"NO_ALERT", "SHADOW_AGENT", "POLICY_VIOLATION",
               "UNKNOWN_IDENTITY", "REVIEW_REQUIRED"}
    if not ids or len(ids) != len(set(ids)) or set(ids) != set(labels) or not set(labels.values()) <= allowed:
        parser.error("Expected one valid frozen verdict per unique case.")
    if args.output.exists():
        parser.error("Output already exists; choose another path with --output.")

    graph = CapabilityGraph(suite["policy"])
    inventory = set(suite["inventory"])
    # The shared comparison helper also runs two baselines. RQ2 uses only its
    # paired graph results; the empty baseline inputs are not scored or reported.
    learned = {"version": 1, "training_sha256": [], "training_run_ids": [], "signatures": []}
    rows = []
    for case in suite["cases"]:
        events = build_events(case)
        digest = hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest()
        action, = compare(events, digest, inventory, graph, {"allowed": []}, learned)["actions"]
        expected = labels[case["id"]]
        on, off = (action["verdicts"][mode] for mode in ("graph_enabled", "graph_off"))
        rows.append(dict(case=case["id"], expected=expected, graph_on=on, graph_off=off,
                         trace_sha256=digest))

    total = len(rows)
    on_correct = sum(r["graph_on"] == r["expected"] for r in rows)
    off_correct = sum(r["graph_off"] == r["expected"] for r in rows)
    summary = {
        "total": total,
        "graph_on_correct": on_correct,
        "graph_off_correct": off_correct,
        "graph_on_accuracy": on_correct / total,
        "graph_off_accuracy": off_correct / total,
        "difference_percentage_points": 100 * (on_correct - off_correct) / total,
        "corrected": [r["case"] for r in rows if r["graph_on"] == r["expected"] != r["graph_off"]],
        "worsened": [r["case"] for r in rows if r["graph_off"] == r["expected"] != r["graph_on"]],
    }
    report = dict(suite=suite["version"], policy_version=graph.version, summary=summary, cases=rows,
                  input_sha256={name: hashlib.sha256(raw).hexdigest() for name, raw in inputs.items()})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps(summary, indent=2))
    print(f"Saved results: {args.output}")


if __name__ == "__main__":
    main()
