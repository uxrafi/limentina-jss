"""Replay Dreambank telemetry and emit one governance audit record per action."""
import argparse
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from capability_graph import CapabilityGraph
from identity_discovery import INVENTORY
from policy_validator import read_json, validate

POLICY = Path(__file__).with_name("capability_policy.json")


def audit_records(events, inventory, graph, trace_sha256):
    attempts, results = defaultdict(list), defaultdict(list)
    for line, event in enumerate(events, 1):
        if event.get("source") != "fineract_wrapper":
            continue
        key = event.get("run_id"), event.get("call_id")
        if event.get("event") == "attempt":
            attempts[key].append((line, event))
        elif event.get("event") == "result":
            results[key].append((line, event))

    for finding in validate(events, inventory, graph):
        key = finding["run_id"], finding["call_id"]
        observed = attempts[key]
        request_id = observed[0][1].get("request_id") if len(observed) == 1 else None
        matching = [(line, event) for line, event in results[key]
                    if request_id and event.get("request_id") == request_id]
        if len(matching) == 1:
            result_line, result = matching[0]
            bank = {"status": "linked", "result_line": result_line,
                    "http_status": result.get("http_status"), "outcome": result.get("outcome")}
        else:
            bank = {"status": "ambiguous" if len(matching) > 1 else "unobserved",
                    "result_line": None, "http_status": None, "outcome": None}

        identity, permission = finding["identity_verdict"], finding["verdict"]
        if identity == "SHADOW_AGENT":
            verdict = "SHADOW_AGENT"
        elif identity != "REGISTERED_AGENT":
            verdict = "UNKNOWN_IDENTITY"
        elif permission == "NOT_EVALUATED":
            verdict = "REVIEW_REQUIRED"
        else:
            verdict = permission

        yield {
            "schema_version": 1, "mode": "offline_replay",
            "trace_sha256": trace_sha256, "run_id": key[0], "call_id": key[1],
            "request_id": request_id, "agent_id": finding["agent_id"],
            "action": finding.get("action"), "resource": finding.get("resource"),
            "verdict": verdict, "identity_verdict": identity,
            "permission_verdict": permission, "reason": finding["reason"],
            "policy_version": finding["policy_version"],
            "rule_ids": finding["rule_ids"], "delegation_path": finding["path"],
            "evidence": {
                "identity_lines": finding["identity_lines"],
                "gateway_lines": finding["gateway_lines"],
                "attempt_lines": [line for line, _ in observed],
                "action_sources": finding["action_sources"],
            },
            "bank_result": bank,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    policies = parser.add_mutually_exclusive_group()
    policies.add_argument("--policy", type=Path, help="Use this JSON policy (default: capability_policy.json)")
    policies.add_argument("--postgres-policy", action="store_true", help="Read policy from the governance database")
    parser.add_argument("--policy-version", help="Select a PostgreSQL version instead of the active version")
    parser.add_argument("--output", type=Path, help="Write a new JSON audit file")
    args = parser.parse_args()
    try:
        raw = args.trace.read_bytes()
        lines = raw.decode("utf-8-sig").splitlines()
        events = [json.loads(line) if line.strip() else {} for line in lines]
        if not all(isinstance(event, dict) for event in events):
            raise ValueError("Trace lines must contain JSON objects.")
        inventory = read_json(args.inventory)
        if not isinstance(inventory, list) or not all(
            isinstance(agent, str) and agent.strip() for agent in inventory
        ):
            raise ValueError("Inventory must contain nonempty agent IDs.")
        from policy_db import load_graph

        graph = load_graph("postgres" if args.postgres_policy else "json",
                           args.policy or POLICY, args.policy_version)
        records = list(audit_records(events, set(inventory), graph,
                                     hashlib.sha256(raw).hexdigest()))
        output = json.dumps({
            "coverage": "observed_actions" if records else "no_observable_actions",
            "records": records,
        }, indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(output)
        else:
            print(output, end="")
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Guardian replay stopped: {error}\n")


if __name__ == "__main__":
    main()
