"""Replay the frozen RQ1 fixtures offline and write per-case and aggregate results."""
import argparse
import hashlib
import json
from pathlib import Path

from capability_graph import CapabilityGraph
from guardian_pipeline import audit_records

ROOT = Path(__file__).resolve().parent
TARGETS = ("SHADOW_AGENT", "POLICY_VIOLATION")


def events_for(case):
    key = dict(run_id="rq1-" + case["id"], call_id="call-1")
    bank = dict(key, source="fineract_wrapper", request_id="request-1",
                action="read_balance", account_id=case["account"])
    events = []
    if case["verified"] is not None:
        events.append(dict(key, event="gateway_authentication",
                           source="credential_gateway", authentication="verified",
                           claimed_agent_id=case["claim"], verified_agent_id=case["verified"]))
    events.extend([dict(bank, event="attempt"),
                   dict(bank, event="result", outcome="success", http_status=200)])
    return events


def score(rows, target):
    tp = sum(r["expected"] == target == r["predicted"] for r in rows)
    fp = sum(r["expected"] != target == r["predicted"] for r in rows)
    fn = sum(r["expected"] == target != r["predicted"] for r in rows)

    def ratio(n, d):
        return n / d if d else None

    return dict(total=len(rows), positives=tp + fn, tp=tp, fp=fp, fn=fn,
                tn=len(rows) - tp - fp - fn, precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), f1=ratio(2 * tp, 2 * tp + fp + fn))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("experiment_runs/rq1_results.json"))
    args = parser.parse_args()
    inputs = {name: (ROOT / name).read_bytes() for name in ("rq1_cases.json", "rq1_labels.json")}
    suite, labels = (json.loads(raw) for raw in inputs.values())
    ids = [case["id"] for case in suite["cases"]]
    allowed = {*TARGETS, "NO_ALERT", "UNKNOWN_IDENTITY"}
    if not ids or len(ids) != len(set(ids)) or set(ids) != set(labels) or not set(labels.values()) <= allowed:
        parser.error("Expected exactly one valid frozen label per unique case.")
    graph = CapabilityGraph(suite["policy"])
    rows = []
    for case in suite["cases"]:
        events = events_for(case)
        digest = hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest()
        record, = audit_records(events, set(suite["inventory"]), graph, digest)
        rows.append(dict(case=case["id"], expected=labels[case["id"]],
                         predicted=record["verdict"], reason=record["reason"], trace_sha256=digest))
    metrics = {target: score(rows, target) for target in TARGETS}
    report = dict(suite=suite["version"], policy_version=graph.version,
                  input_sha256={name: hashlib.sha256(raw).hexdigest() for name, raw in inputs.items()},
                  cases=rows, metrics=metrics,
                  unknown_identity_predictions=sum(r["predicted"] == "UNKNOWN_IDENTITY" for r in rows))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps(metrics, indent=2))
    print(f"Unknown identity predictions: {report['unknown_identity_predictions']}")
    print(f"Saved results: {args.output}")


if __name__ == "__main__":
    main()
