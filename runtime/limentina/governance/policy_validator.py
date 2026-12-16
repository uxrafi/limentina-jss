"""
Check whether recorded agent actions were authorised.

Called by guardian_pipeline.py during governance review, and by tests or
the policy_validator.py command-line launcher for direct validation.

Uses identity_discovery.py to link recorded actions to identity evidence
and check whether the identified actor appears in the approved inventory.
Uses capability_graph.py to check direct grants and scoped delegation paths.

For a registered actor, checks whether the recorded action and resource
are covered by a direct grant or a valid delegation from the supplied
sponsor. A delegation must preserve the required action and resource scope.

Keeps missing identity evidence distinct from a confirmed shadow agent.
Incomplete or ambiguous action evidence may require review rather than
support a definite authorisation decision.

Reviews supplied records after execution. It does not block banking
requests, authenticate historical logs, or treat a successful banking
response as proof that the action was authorised.
"""
from limentina.paths import CONFIG
import argparse
import json
from collections import defaultdict
from pathlib import Path

from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.identity_discovery import INVENTORY, discover


def validate(events, inventory, graph):
    attempts = defaultdict(list)
    for event in events:
        if event.get("event") == "attempt" and event.get("source") == "fineract_wrapper":
            attempts[event.get("run_id"), event.get("call_id")].append(event)

    for finding in discover(events, inventory):
        outcome = dict(finding, identity_verdict=finding["verdict"],
                       policy_version=graph.version, path=[], rule_ids=[])
        if finding["verdict"] != "REGISTERED_AGENT":
            outcome["verdict"] = "NOT_EVALUATED"
            yield outcome
            continue

        key = finding["run_id"], finding["call_id"]
        observed = attempts[key]
        if len(observed) != 1:
            yield dict(outcome, verdict="NOT_EVALUATED", reason="missing_or_ambiguous_action")
            continue
        attempt = observed[0]
        action, account = attempt.get("action"), attempt.get("account_id")
        if not isinstance(action, str) or not action or type(account) is not int or account <= 0:
            yield dict(outcome, verdict="NOT_EVALUATED", reason="invalid_action_scope")
            continue

        resource = f"savings:{account}"
        outcome.update(action=action, resource=resource)
        gateway_events = [events[line - 1] for line in finding["gateway_lines"]]
        sponsors = [event.get("on_behalf_of") for event in gateway_events]
        if any(s is not None and (not isinstance(s, str) or not s.strip()) for s in sponsors):
            yield dict(outcome, verdict="NOT_EVALUATED", reason="invalid_sponsor_claim")
            continue
        if len(set(sponsors)) > 1:
            yield dict(outcome, verdict="NOT_EVALUATED", reason="conflicting_sponsor_claims")
            continue

        sponsor = sponsors[0] if sponsors else None
        allowed, reason, path, rules = graph.check(finding["agent_id"], action, resource, sponsor)
        yield dict(outcome, verdict="NO_ALERT" if allowed else "POLICY_VIOLATION",
                   reason=reason, sponsor=sponsor, path=path, rule_ids=rules)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--policy", type=Path,
                        default=CONFIG / 'capability_policy.json')
    args = parser.parse_args()
    try:
        inventory = read_json(args.inventory)
        if not isinstance(inventory, list) or not all(isinstance(x, str) and x.strip() for x in inventory):
            raise ValueError("Inventory must be a list of nonempty agent IDs.")
        with args.trace.open(encoding="utf-8-sig") as stream:
            events = [json.loads(line) for line in stream if line.strip()]
        if not all(isinstance(event, dict) for event in events):
            raise ValueError("Trace lines must contain objects.")
        findings = list(validate(events, set(inventory), CapabilityGraph(read_json(args.policy))))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Validation stopped: {error}\n")
    print(json.dumps({"findings": findings}, indent=2))


if __name__ == "__main__":
    main()
