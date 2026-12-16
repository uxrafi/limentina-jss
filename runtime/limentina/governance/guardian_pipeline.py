"""
Review saved telemetry and produce governance verdicts with audit evidence.

This file brings together identity, registration, and authorization findings
to explain whether an observed agent action raises a governance concern.
It links each verdict to supporting evidance, keeping the bank's execution
result seperate from the decision about whether the action was permitted.

Who calls this file:
- dreambank_guardian.py calls main() as the demo compatibility entry point.
- dreambank_scheduler.py runs it to review a scheduled demonstration.
- Research evaluation and dashboard code can call audit_records() directly.
- It can also be run directly from the command line.

The command-line entry point reads the saved trace, approved inventory,
and selected policy, then passes the events to policy_validator.py.

Project modules used:
- policy_validator.py: supplies validate() and the JSON-reading helper.
- identity_discovery.py: supplies the default inventory path; identity
  discovery itself is called through policy_validator.py.
- capability_graph.py: represents the authorization graph.
- policy_db.py: loads the graph from JSON or PostgreSQL.

audit_records() turns the validator's findings into final verdicts:
UNKNOWN_IDENTITY, SHADOW_AGENT, REVIEW_REQUIRED, POLICY_VIOLATION,
or NO_ALERT. Each record includes a reason, policy version, supporting
rule identifiers, delegation path, and positions of the recorded evidence.

Banking attempts and results are grouped by run_id and call_id.
A result is linked only when it uniquely matches the request_id of a
single observed attempt and agrees on operation and account. Missing,
duplicate, or inconsistent matches are reported as unobserved, ambiguous,
or conflicting.

Bank execution and authorization remain different facts. HTTP 200 means
the bank completed a request; it does not mean policy permitted it.

This is an offline reviewer. It trusts the supplied records and does
not independently authenticate historical logs or prevent bank calls.
"""
from limentina.paths import CONFIG
import argparse
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from limentina.governance.identity_discovery import INVENTORY
from limentina.governance.policy_validator import read_json, validate
from limentina.storage.policy_db import load_review_inputs

POLICY = CONFIG / 'capability_policy.json'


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
        attempt = observed[0][1] if len(observed) == 1 else None
        request_id = attempt.get("request_id") if attempt else None
        matching = [(line, event) for line, event in results[key]
                    if request_id and event.get("request_id") == request_id]
        bank = {"status": "unobserved", "result_line": None,
                "http_status": None, "outcome": None}
        if len(matching) > 1:
            bank["status"] = "ambiguous"
        elif matching:
            result_line, result = matching[0]
            action, account = attempt.get("action"), attempt.get("account_id")
            if (isinstance(action, str) and action and result.get("action") == action
                    and type(account) is int and account > 0
                    and type(result.get("account_id")) is int and result["account_id"] == account):
                bank.update(status="linked", result_line=result_line,
                            http_status=result.get("http_status"), outcome=result.get("outcome"))
            else:
                bank.update(status="conflicting", result_line=result_line)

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
    parser.add_argument("--inventory", type=Path, help="Use this JSON approved-agent inventory")
    parser.add_argument("--source", choices=("json", "postgres"),
                        help="Read both inventory and policy from this source (default: json)")
    policies = parser.add_mutually_exclusive_group()
    policies.add_argument("--policy", type=Path, help="Use this JSON policy (default: capability_policy.json)")
    policies.add_argument("--postgres-policy", action="store_true", help="Read policy from the governance database")
    parser.add_argument("--policy-version", help="Select a PostgreSQL version instead of the active version")
    parser.add_argument("--output", type=Path, help="Write a new JSON audit file")
    args = parser.parse_args()
    if args.source is not None and args.postgres_policy:
        parser.error("--source cannot be combined with --postgres-policy")
    if args.source == "postgres" and (args.inventory is not None or args.policy is not None):
        parser.error("--source postgres cannot be combined with --inventory or --policy")
    source = args.source or ("postgres" if args.postgres_policy else "json")
    inventory_path = args.inventory
    if args.postgres_policy:
        inventory_path = inventory_path or INVENTORY
    try:
        raw = args.trace.read_bytes()
        lines = raw.decode("utf-8-sig").splitlines()
        events = [json.loads(line) if line.strip() else {} for line in lines]
        if not all(isinstance(event, dict) for event in events):
            raise ValueError("Trace lines must contain JSON objects.")
        inventory, graph = load_review_inputs(
            source, inventory_path=inventory_path, policy_path=args.policy or POLICY,
            version=args.policy_version,
        )
        records = list(audit_records(events, inventory, graph,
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
