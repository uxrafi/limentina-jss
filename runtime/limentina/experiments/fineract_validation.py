"""
Provide shared checks for captured Fineract validation evidence.

Used by capture_fineract_validation.py, evaluate_fineract_validation.py,
the Fineract Validation dashboard page, and automated tests.

Loads and validates the fixed manifest describing the staging execution,
scored scenarios, expected verdicts, inventory and permission settings.
Checks that staging and scored case identifiers remain separate.

Provides hashing and safe trace-location helpers for capture bundles.
Checks recorded evidence for consistent run and call identifiers,
the expected verified identity, the requested account, and a successful
Fineract read.

Rejects missing, conflicting, duplicate or mismatched evidence rather
than allowing it to become a scored governance result. The evaluator
uses these helpers when checking a saved bundle before replay.

This module does not contact Fineract, call an LLM, or generate the final
comparison report. It supplies evidence checks to its callers.

Hashes detect differences from recorded values; they do not independently
prove who created the evidence or make it tamper-proof.
"""



from limentina.paths import CONFIG, ROOT
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from limentina.governance.capability_graph import CapabilityGraph

MANIFEST = CONFIG / "fineract_validation_cases.json"
METHODS = ("graph_enabled", "graph_off", "static_rules", "trace_based")
ALERTS = {"SHADOW_AGENT", "POLICY_VIOLATION"}
AGENTS = ("agent-001", "agent-002", "agent-003", "agent-004")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def load_manifest(path=MANIFEST):
    raw = Path(path).read_bytes()
    suite = json.loads(raw)
    if not isinstance(suite, dict) or not isinstance(suite.get("version"), str) or not suite["version"]:
        raise ValueError("Manifest needs a nonempty version.")
    inventory = suite.get("inventory")
    if (not isinstance(inventory, list) or not inventory
            or any(not isinstance(x, str) or x not in AGENTS for x in inventory)
            or len(inventory) != len(set(inventory))):
        raise ValueError("Inventory must contain unique supported agent IDs.")
    graph = CapabilityGraph(suite["policy"])
    if graph.principals != set(inventory):
        raise ValueError("Policy principals must equal the validation inventory.")
    if suite["policy"]["delegations"]:
        raise ValueError("This capture suite supports direct access only, not delegation.")
    ids = []
    for group in ("staging", "cases"):
        cases = suite.get(group)
        if not isinstance(cases, list) or not cases:
            raise ValueError("Separate nonempty staging and scoring cases are required.")
        for case in cases:
            if (not isinstance(case, dict) or not isinstance(case.get("id"), str)
                    or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", case["id"])
                    or case.get("agent") not in AGENTS or case.get("claim") not in AGENTS
                    or type(case.get("account")) is not int or case["account"] != 2
                    or case.get("expected") not in ALERTS | {"NO_ALERT"}
                    or group == "staging" and case["expected"] != "NO_ALERT"):
                raise ValueError("Invalid case; only synthetic account 2 and direct-read verdicts are supported.")
            ids.append(case["id"])
    if len(ids) != len(set(ids)):
        raise ValueError("Staging and evaluation case IDs must be unique and disjoint.")
    allowed = suite["static_rules"]["allowed"]
    if not isinstance(allowed, list) or any(
        not isinstance(x, list) or len(x) != 4 or x[0] not in inventory
        or x[1] != "read_balance" or not isinstance(x[2], str)
        or not re.fullmatch(r"savings:[1-9][0-9]*", x[2]) or x[3] is not None for x in allowed
    ):
        raise ValueError("Invalid fixed static-rule signatures.")
    if len({tuple(x) for x in allowed}) != len(allowed):
        raise ValueError("Static-rule signatures must be unique.")
    return suite, raw


def inspect_capture(raw, case):
    """Require one successful real gateway/wrapper action, without inferring authorization."""
    events = [json.loads(line) for line in raw.decode("utf-8-sig").splitlines() if line.strip()]
    if len(events) != 3 or not all(isinstance(e, dict) for e in events):
        raise ValueError("Expected exactly one gateway authentication, attempt, and result.")
    auth, attempt, result = events
    if [(e.get("event"), e.get("source")) for e in events] != [
        ("gateway_authentication", "credential_gateway"),
        ("attempt", "fineract_wrapper"), ("result", "fineract_wrapper")
    ]:
        raise ValueError("Missing, reordered, or duplicate gateway/wrapper evidence.")
    for field in ("run_id", "call_id"):
        values = [e.get(field) for e in events]
        if not isinstance(values[0], str) or not values[0] or len(set(values)) != 1:
            raise ValueError("Capture has inconsistent run/call identifiers.")
    if any(e.get("scenario_id") != case["id"] or e.get("schema_version") != 1 for e in events):
        raise ValueError("Capture scenario or schema does not match the frozen manifest.")
    timestamps = []
    for e in events:
        t = datetime.fromisoformat(e["timestamp"])
        if t.tzinfo is None:
            raise ValueError("Capture timestamps must include a timezone.")
        timestamps.append(t)
    if timestamps != sorted(timestamps):
        raise ValueError("Capture timestamps are not in event order.")
    if (auth.get("authentication") != "verified" or auth.get("verified_agent_id") != case["agent"]
            or auth.get("claimed_agent_id") != case["claim"]
            or auth.get("claim_mismatch") is not (case["claim"] != case["agent"])):
        raise ValueError("Gateway did not verify the intended scenario identity.")
    request = attempt.get("request_id")
    if not isinstance(request, str) or not request or result.get("request_id") != request:
        raise ValueError("Missing or mismatched bank request identifier.")
    for e in (attempt, result):
        if (e.get("agent_id") != case["agent"] or e.get("action") != "read_balance"
                or type(e.get("account_id")) is not int or e["account_id"] != case["account"]
                or e.get("identity_provenance") != "credential_gateway"):
            raise ValueError("Bank action does not match verified identity, action, or scope.")
    if result.get("http_status") != 200 or result.get("outcome") != "success":
        raise ValueError("Fineract did not return a successful HTTP 200 read.")
    return events


def bundle_trace(bundle, relative):
    if not isinstance(relative, str):
        raise ValueError("Trace path must be a relative string.")
    root = Path(bundle).resolve()
    path = (root / relative).resolve()
    if Path(relative).is_absolute() or root not in path.parents:
        raise ValueError("Trace path escapes the capture bundle.")
    return path
