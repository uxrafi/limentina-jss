"""Matched offline audit comparison using the standalone replication package.

Run from the package root with PYTHONPATH=runtime:experiments
(use the platform's path separator). No live Fineract service is needed.
"""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from evaluate_jss_delegation_pilot import reference, valid_witness
from limentina.experiments.evaluate_fineract_validation import load_bundle
from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.guardian_pipeline import audit_records


def sql_pipeline(events, inventory, policy):
    """Independent joins and evidence checks backed by the existing SQLite evaluator."""
    gateway = [e for e in events if
               (e["source"], e["event"]) == ("credential_gateway", "gateway_authentication")]
    attempts = [e for e in events if
                (e["source"], e["event"]) == ("fineract_wrapper", "attempt")]
    results = [e for e in events if
               (e["source"], e["event"]) == ("fineract_wrapper", "result")]
    attempt = attempts[0] if len(attempts) == 1 else None
    matches = [e for e in results if attempt and attempt.get("request_id")
               and all(e.get(k) == attempt.get(k) for k in ("run_id", "call_id", "request_id"))]
    if len(matches) > 1:
        link = "ambiguous"
    elif matches and all(matches[0].get(k) == attempt.get(k) for k in ("action", "account_id")):
        link = "linked"
    elif matches:
        link = "conflicting"
    else:
        link = "unobserved"
    verdict, path, rules = "UNKNOWN_IDENTITY", [], []
    if len(gateway) == 1 and gateway[0].get("authentication") == "verified":
        actor = gateway[0].get("verified_agent_id")
        sponsor = gateway[0].get("on_behalf_of")
        if isinstance(actor, str) and actor.strip():
            if actor not in inventory:
                verdict = "SHADOW_AGENT"
            elif (not attempt or not isinstance(attempt.get("action"), str) or not attempt["action"]
                  or type(attempt.get("account_id")) is not int or attempt["account_id"] <= 0
                  or (sponsor is not None and (not isinstance(sponsor, str) or not sponsor.strip()))):
                verdict = "REVIEW_REQUIRED"
            else:
                verdict, path, rules = reference(
                    policy, actor, attempt["action"], f'savings:{attempt["account_id"]}', sponsor)
    return verdict, link, path, rules


def scenarios(events, expected, inventory):
    gateway, attempt, result = events
    duplicate_identity = dict(gateway, verified_agent_id=next(
        x for x in sorted(inventory) if x != gateway["verified_agent_id"]))
    uncertain = expected if expected == "SHADOW_AGENT" else "REVIEW_REQUIRED"
    yield "intact", events, expected, "linked"
    yield "missing_gateway", [attempt, result], "UNKNOWN_IDENTITY", "linked"
    yield "missing_attempt", [gateway, result], uncertain, "unobserved"
    yield "missing_result", [gateway, attempt], expected, "unobserved"
    yield "conflicting_gateway_identity", [gateway, duplicate_identity, attempt, result], "UNKNOWN_IDENTITY", "linked"
    yield "conflicting_attempt_resource", [gateway, attempt, dict(attempt, account_id=999999), result], uncertain, "unobserved"
    yield "conflicting_result_resource", [gateway, attempt, dict(result, account_id=999999)], expected, "conflicting"


def cases(root):
    bundle = root / "data/fineract/run-001"
    if not bundle.exists():
        bundle = root / "archive/evidence/evidence/fineract/000"
    suite, _, captures = load_bundle(bundle, bundle / "manifest.json")
    for case in suite["cases"]:
        _, events, _ = captures["cases", case["id"]]
        yield "captured_direct", case["id"], suite["policy"], set(suite["inventory"]), events, case["expected"]
    suite = json.loads((root / "experiments/jss_delegation_pilot.json").read_text())
    for case in suite["cases"]:
        key = dict(run_id=case["id"], call_id="call-1")
        actor, action, account = suite["actor"], suite["action"], suite["account"]
        policy = dict(version=suite["version"], principals=suite["inventory"],
                      grants=case["grants"], delegations=case["delegations"])
        gateway = dict(key, event="gateway_authentication", source="credential_gateway",
                       authentication="verified", verified_agent_id=actor, on_behalf_of=case["sponsor"])
        attempt = dict(key, event="attempt", source="fineract_wrapper", request_id="request-1",
                       action=action, account_id=account)
        result = dict(attempt, event="result", http_status=200, outcome="success")
        yield "synthetic_pilot", case["id"], policy, set(suite["inventory"]), [gateway, attempt, result], case["expected"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = []
    for group, case, policy, inventory, original, expected in cases(args.package):
        graph = CapabilityGraph(policy)
        for condition, events, want, want_link in scenarios(deepcopy(original), expected, inventory):
            digest = hashlib.sha256(json.dumps(events, sort_keys=True).encode()).hexdigest()
            decision, = audit_records(events, inventory, graph, digest)
            methods = {
                "limentina": (decision["verdict"], decision["bank_result"]["status"],
                              decision["delegation_path"], decision["rule_ids"]),
                "sqlite_pipeline": sql_pipeline(events, inventory, policy),
            }
            gateway, attempt, _ = original
            row = dict(group=group, case=case, condition=condition, expected=want, expected_link=want_link)
            for name, (verdict, link, path, rules) in methods.items():
                valid = (valid_witness(policy, gateway["verified_agent_id"], attempt["action"],
                                       f'savings:{attempt["account_id"]}', gateway.get("on_behalf_of"), path, rules)
                         if want == "NO_ALERT" and verdict == want else None)
                row[name] = dict(verdict=verdict, link=link, path=path, rule_ids=rules, valid_witness=valid)
            rows.append(row)
    totals = {}
    for method in ("limentina", "sqlite_pipeline"):
        totals[method] = dict(Counter(
            key for row in rows for key, success in (
                ("correct_verdicts", row[method]["verdict"] == row["expected"]),
                ("correct_outcome_links", row[method]["link"] == row["expected_link"]),
                ("valid_allow_witnesses", row[method]["valid_witness"] is True),
                ("correct_abstentions", row["expected"] in {"UNKNOWN_IDENTITY", "REVIEW_REQUIRED"}
                 and row[method]["verdict"] == row["expected"]),
            ) if success))
    args.output.write_text(json.dumps(dict(totals=totals, rows=rows), indent=2) + "\n")
    print(json.dumps(totals, indent=2))
    print("Rows:", len(rows), "Expected:", Counter(row["expected"] for row in rows))


if __name__ == "__main__":
    main()
