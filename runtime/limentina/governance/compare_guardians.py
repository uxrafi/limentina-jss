"""
Compare governance configurations using the same recorded action evidence.

Used by evaluation scripts and comparison workflows. It can also be run
through the root compare_guardians.py command-line launcher.

Provides four configurations: graph-enabled Limentina, graph-off
monitoring, a static-rule baseline, and a simplified trace-signature
baseline fitted from supplied staging traces.

The graph-enabled configuration uses the shared governance reviewer.
The graph-off configuration retains identity and inventory checks but
disables action/resource authorisation validation.

The static-rule baseline checks the supplied rules. The trace-signature
baseline compares observed action patterns with signatures learned from
staging evidence; it is not an LLM or a general-purpose anomaly detector.

Returns comparison findings and measures processing time for the work
performed by each configuration. Evaluation scripts calculate aggregate
accuracy, false-positive rates and other reported metrics.

Uses identity_discovery.py, capability_graph.py and guardian_pipeline.py
for the relevant identity, permission and audit operations.

Reviews supplied evidence offline. It does not contact Fineract, block
requests, or establish that one method is superior outside the tested
cases and baseline configurations.
"""
from limentina.paths import CONFIG
import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from time import perf_counter_ns

from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.guardian_pipeline import INVENTORY, POLICY, audit_records
from limentina.governance.identity_discovery import discover
from limentina.governance.policy_validator import read_json

STATIC_RULES = CONFIG / 'static_rules.json'


def load_trace(path):
    raw = path.read_bytes()
    events = [json.loads(line) if line.strip() else {}
              for line in raw.decode("utf-8-sig").splitlines()]
    if not all(isinstance(event, dict) for event in events):
        raise ValueError("Trace lines must contain objects.")
    return events, hashlib.sha256(raw).hexdigest()


def observations(events, inventory):
    attempts = defaultdict(list)
    for event in events:
        if event.get("event") == "attempt" and event.get("source") == "fineract_wrapper":
            attempts[event.get("run_id"), event.get("call_id")].append(event)

    for finding in discover(events, inventory):
        key = finding["run_id"], finding["call_id"]
        matches = attempts[key]
        signature = None
        if len(matches) == 1:
            attempt = matches[0]
            action, account = attempt.get("action"), attempt.get("account_id")
            sponsors = [events[i - 1].get("on_behalf_of") for i in finding["gateway_lines"]]
            if (isinstance(action, str) and action and type(account) is int and account > 0
                and all(s is None or isinstance(s, str) and s.strip() for s in sponsors)
                and len(set(sponsors)) <= 1):
                signature = (finding["agent_id"], action, f"savings:{account}",
                             sponsors[0] if sponsors else None)
        yield key, finding["verdict"], signature


def fit(traces, inventory):
    signatures, digests, run_ids = set(), set(), set()
    for path in traces:
        events, digest = load_trace(path)
        rows = list(observations(events, inventory))
        if not rows or any(identity != "REGISTERED_AGENT" or signature is None
                           for _, identity, signature in rows):
            raise ValueError(f"Staging trace lacks registered, attributable actions: {path}")
        signatures.update(signature for _, _, signature in rows)
        digests.add(digest)
        run_ids.update(event["run_id"] for event in events if event.get("run_id"))
    return {"version": 1, "training_sha256": sorted(digests),
            "training_run_ids": sorted(run_ids),
            "signatures": sorted(signatures, key=json.dumps)}


def simple_detector(events, inventory, allowed=None):
    decisions = {}
    for key, identity, signature in observations(events, inventory):
        if identity != "REGISTERED_AGENT":
            verdict = identity
        elif signature is None:
            verdict = "REVIEW_REQUIRED"
        else:
            verdict = "NO_ALERT" if allowed is None or signature in allowed else "POLICY_VIOLATION"
        decisions[key] = verdict
    return decisions


def compare(events, digest, inventory, graph, rules, learned):
    if learned["version"] != 1:
        raise ValueError("Unsupported learned baseline version.")
    runs = {event.get("run_id") for event in events}
    if digest in learned["training_sha256"] or runs.intersection(learned["training_run_ids"]):
        raise ValueError("Evaluation trace overlaps with staging data.")
    learned_signatures = {tuple(row) for row in learned["signatures"]}
    fixed_signatures = {tuple(row) for row in rules["allowed"]}
    methods = {
        "graph_enabled": lambda: {
            (r["run_id"], r["call_id"]): r["verdict"]
            for r in audit_records(events, inventory, graph, digest)
        },
        "graph_off": lambda: simple_detector(events, inventory),
        "static_rules": lambda: simple_detector(events, inventory, fixed_signatures),
        "trace_based": lambda: simple_detector(events, inventory, learned_signatures),
    }
    decisions, elapsed = {}, {}
    for method, detect in methods.items():
        start = perf_counter_ns()
        decisions[method] = detect()
        elapsed[method] = perf_counter_ns() - start

    keys = decisions["graph_enabled"].keys()
    if any(values.keys() != keys for values in decisions.values()):
        raise ValueError("Detectors did not evaluate the same action IDs.")
    return {
        "trace_sha256": digest,
        "processing_ns_per_trace": elapsed,
        "actions": [
            {"run_id": run, "call_id": call,
             "verdicts": {name: values[run, call] for name, values in decisions.items()}}
            for run, call in sorted(keys)
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    commands = parser.add_subparsers(dest="command", required=True)
    training = commands.add_parser("fit")
    training.add_argument("traces", type=Path, nargs="+")
    training.add_argument("--output", type=Path, required=True)
    evaluation = commands.add_parser("compare")
    evaluation.add_argument("trace", type=Path)
    evaluation.add_argument("--learned", type=Path, required=True)
    evaluation.add_argument("--policy", type=Path, default=POLICY)
    evaluation.add_argument("--rules", type=Path, default=STATIC_RULES)
    args = parser.parse_args()
    try:
        inventory = read_json(args.inventory)
        if not isinstance(inventory, list) or not all(isinstance(x, str) and x.strip() for x in inventory):
            raise ValueError("Inventory must be a list of nonempty agent IDs.")
        inventory = set(inventory)
        if args.command == "fit":
            learned = fit(args.traces, inventory)
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(learned, stream, indent=2)
                stream.write("\n")
            print(f"Saved frozen baseline: {args.output}")
        else:
            events, digest = load_trace(args.trace)
            result = compare(events, digest, inventory, CapabilityGraph(read_json(args.policy)),
                             read_json(args.rules), read_json(args.learned))
            print(json.dumps(result, indent=2))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Comparison stopped: {error}\n")


if __name__ == "__main__":
    main()
