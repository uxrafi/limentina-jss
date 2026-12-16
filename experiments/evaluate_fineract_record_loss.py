"""Score single-record omissions on the frozen Fineract capture bundle."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from limentina.experiments.evaluate_fineract_validation import load_bundle
from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.guardian_pipeline import audit_records


def evaluate(bundle, manifest):
    suite, _, loaded = load_bundle(bundle, manifest)
    graph = CapabilityGraph(suite["policy"])
    inventory = set(suite["inventory"])
    rows = []
    for case in suite["cases"]:
        _, events, original_hash = loaded["cases", case["id"]]
        complete = case["expected"]
        conditions = [
            ("complete", None, complete, "linked"),
            ("omit_gateway", "gateway_authentication", "UNKNOWN_IDENTITY", "linked"),
            ("omit_attempt", "attempt",
             "REVIEW_REQUIRED" if complete in {"NO_ALERT", "POLICY_VIOLATION"} else complete,
             "unobserved"),
            ("omit_result", "result", complete, "unobserved"),
        ]
        for name, omitted, expected, expected_link in conditions:
            replay = [event for event in events if event["event"] != omitted]
            if omitted is not None and len(replay) != len(events) - 1:
                raise ValueError(f"{case['id']}: expected one {omitted} record")
            encoded = json.dumps(replay, sort_keys=True, separators=(",", ":")).encode()
            decision, = audit_records(replay, inventory, graph, hashlib.sha256(encoded).hexdigest())
            rows.append(dict(
                case=case["id"], condition=name, original_trace_sha256=original_hash,
                replay_sha256=decision["trace_sha256"], expected=expected,
                verdict=decision["verdict"], expected_link=expected_link,
                link=decision["bank_result"]["status"],
            ))
    matched = Counter(row["condition"] for row in rows
                      if row["expected"] == row["verdict"] and row["expected_link"] == row["link"])
    totals = Counter(row["condition"] for row in rows)
    return dict(rows=rows, summary={name: dict(matched=matched[name], total=total)
                                    for name, total in totals.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = evaluate(args.bundle, args.manifest)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(any(row["matched"] != row["total"] for row in report["summary"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
