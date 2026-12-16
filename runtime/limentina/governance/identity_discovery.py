"""
Identify agents from recorded gateway or simulated telemetery.

Who calls this module:
- policy_validator.py calls discover() during the main governance review.
- compare_guardians.py calls discover() for the comparison methods.
- Running this file directly calls main(), which also uses discover().

This file links identity evidence to observed calls using run_id and call_id.
It checks the established identity against the approved agent inventory and
returns REGISTERED_AGENT, SHADOW_AGENT, or UNKNOWN_IDENTITY.

Credential-gateway evidence takes priority over simulated identity claims.
Simulated evidence must be explicitly marked as test_harness evidence.
Missing or conflicting evidence is reported as an identity gap, not as proof
that an agent is unregistred.

The module trusts the supplied records; it does not authenticate historical
logs, detect stolen credentials, or determine whether software is an AI agent.
It does not decide whether an action was authorised—that check happens
seperately in policy_validator.py.

Each finding includes evidence positions to support later inspection.
"""
from limentina.paths import CONFIG
import argparse
import json
from collections import defaultdict
from pathlib import Path

INVENTORY = CONFIG / 'approved_agents.json'


def discover(events, inventory):
    identities = defaultdict(lambda: defaultdict(list))
    gateway = defaultdict(list)
    actions = {}
    authenticated = defaultdict(list)
    for line, event in enumerate(events, 1):
        run = event.get("run_id")
        call = event.get("call_id")
        kind, source = event.get("event"), event.get("source")
        if not run:
            continue
        claim = event.get("claimed_agent_id")
        simulated = event.get("identity_provenance") == "test_harness"
        if call and kind == "gateway_authentication" and source == "credential_gateway":
            authenticated[(run, call)].append((line, event))
            actions.setdefault((run, call), set()).add("credential_gateway")
        elif kind == "identity_observation" and source == "simulated_identity" and simulated:
            if isinstance(claim, str) and claim.strip():
                identities[run][claim].append(line)
        elif call and source == "simulated_gateway" and simulated and kind in (
            "gateway_intent", "gateway_observation"
        ):
            key = (run, call)
            gateway[key].append((line, claim))
            if kind == "gateway_observation":
                actions.setdefault(key, set()).add("simulated_gateway")
        elif call and kind == "attempt" and source == "fineract_wrapper":
            actions.setdefault((run, call), set()).add("fineract_wrapper")

    for (run, call), sources in sorted(actions.items()):
        signals = gateway[(run, call)]
        claims = {claim for _, claim in signals if isinstance(claim, str) and claim.strip()}
        confirmed = {claim for claim in claims if identities[run].get(claim)}
        agent = None
        auth = authenticated[(run, call)]
        if auth:
            signals = [(line, event.get("claimed_agent_id")) for line, event in auth]
            confirmed = set()
            if (len(auth) == 1 and auth[0][1].get("authentication") == "verified"
                    and isinstance(auth[0][1].get("verified_agent_id"), str)
                    and auth[0][1]["verified_agent_id"].strip()):
                agent = auth[0][1]["verified_agent_id"]
                verdict = "REGISTERED_AGENT" if agent in inventory else "SHADOW_AGENT"
                reason = "verified_gateway_credential"
            else:
                verdict, reason = "UNKNOWN_IDENTITY", "missing_or_ambiguous_gateway_authentication"
        elif len(claims) > 1:
            verdict, reason = "UNKNOWN_IDENTITY", "conflicting_gateway_claims"
        elif len(confirmed) != 1:
            verdict, reason = "UNKNOWN_IDENTITY", "missing_correlated_identity_evidence"
        else:
            agent = next(iter(confirmed))
            if agent in inventory:
                verdict, reason = "REGISTERED_AGENT", "inventory_match"
            else:
                verdict, reason = "SHADOW_AGENT", "observed_identity_not_in_inventory"

        yield {
            "run_id": run, "call_id": call, "agent_id": agent,
            "verdict": verdict, "reason": reason,
            "action_sources": sorted(sources),
            "gateway_lines": [line for line, _ in signals],
            "identity_lines": [line for line, _ in auth] if auth else sorted(line for claim in confirmed for line in identities[run][claim]),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    args = parser.parse_args()
    try:
        inventory = json.loads(args.inventory.read_text(encoding="utf-8-sig"))
        if not isinstance(inventory, list) or not all(
            isinstance(agent, str) and agent.strip() for agent in inventory
        ):
            raise ValueError("Inventory must be a JSON list of nonempty agent IDs.")
        with args.trace.open(encoding="utf-8-sig") as stream:
            events = [json.loads(line) for line in stream if line.strip()]
        if not all(isinstance(event, dict) for event in events):
            raise ValueError("Each trace line must contain a JSON object.")
        findings = list(discover(events, set(inventory)))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Discovery stopped: {error}\n")
    print(json.dumps({"findings": findings, "coverage": (
        "observed_actions" if findings else "no_observable_actions"
    )}, indent=2))


if __name__ == "__main__":
    main()
