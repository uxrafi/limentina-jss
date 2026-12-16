"""Compare scoped delegation verdicts on the eight JSS Appendix A cases."""

import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3

from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.policy_validator import validate


FIXTURE = Path(__file__).with_name("jss_delegation_pilot.json")
# Enumerate simple paths for the small pilot. This is a correctness and
# evidence comparison. A larger benchmark needs a scalable witness query.
PATH_QUERY = """
WITH RECURSIVE paths(node, nodes, rules) AS (
    SELECT :sponsor, json_array(:sponsor), json_array(:grant)
    UNION ALL
    SELECT e.target, json_insert(p.nodes, '$[#]', e.target),
           json_insert(p.rules, '$[#]', e.id)
    FROM paths p JOIN edge e ON e.source = p.node
    WHERE e.action = :action AND e.resource = :resource
      AND NOT EXISTS (SELECT 1 FROM json_each(p.nodes) WHERE value = e.target)
)
SELECT nodes, rules FROM paths WHERE node = :actor LIMIT 1
"""


def reference(policy, actor, action, resource, sponsor):
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE grant_rule (id, principal, action, resource);
            CREATE TABLE edge (id, source, target, action, resource);
        """)
        db.executemany(
            "INSERT INTO grant_rule VALUES (:id, :principal, :action, :resource)",
            policy["grants"],
        )
        db.executemany(
            "INSERT INTO edge VALUES (:id, :from, :to, :action, :resource)",
            policy["delegations"],
        )
        owner = actor if sponsor is None else sponsor
        grant = db.execute(
            "SELECT id FROM grant_rule WHERE principal=? AND action=? AND resource=?",
            (owner, action, resource),
        ).fetchone()
        if grant is None or sponsor == actor:
            return "POLICY_VIOLATION", [], []
        if sponsor is None:
            return "NO_ALERT", [actor], [grant[0]]
        witness = db.execute(PATH_QUERY, dict(
            sponsor=sponsor, grant=grant[0], actor=actor, action=action, resource=resource,
        )).fetchone()
        if witness is None:
            return "POLICY_VIOLATION", [], []
        return "NO_ALERT", json.loads(witness[0]), json.loads(witness[1])


def valid_witness(policy, actor, action, resource, sponsor, path, rules):
    owner = actor if sponsor is None else sponsor
    if not path or len(path) != len(rules) or path[0] != owner or path[-1] != actor:
        return False
    if (sponsor is None and len(path) != 1) or (sponsor is not None and len(path) < 2):
        return False
    grant = dict(id=rules[0], principal=owner, action=action, resource=resource)
    return grant in policy["grants"] and all(
        {"id": rule, "from": src, "to": dst, "action": action, "resource": resource}
        in policy["delegations"]
        for src, dst, rule in zip(path[:-1], path[1:], rules[1:], strict=True)
    )


def pilot_row(suite, case):
    actor, action, account = suite["actor"], suite["action"], suite["account"]
    resource, sponsor = f"savings:{account}", case["sponsor"]
    policy = dict(version=suite["version"], principals=suite["inventory"],
                  grants=case["grants"], delegations=case["delegations"])
    key = dict(run_id=case["id"], call_id="call-1")
    # Follow the RQ2 event shape. Resolved identity and action are supplied
    # directly to the reference and encoded as verified records for Limentina.
    events = [
        dict(key, event="gateway_authentication", source="credential_gateway",
             authentication="verified", verified_agent_id=actor,
             claimed_agent_id=actor, on_behalf_of=sponsor),
        dict(key, event="attempt", source="fineract_wrapper", action=action, account_id=account),
    ]
    finding, = validate(events, set(suite["inventory"]), CapabilityGraph(policy))
    ref = reference(policy, actor, action, resource, sponsor)
    row = {key: case[key] for key in ("id", "expected", "expected_reason")}
    for name, result in (
        ("limentina", (finding["verdict"], finding["path"], finding["rule_ids"])),
        ("relational_reference", ref),
    ):
        verdict, path, rules = result
        evidence_ok = (valid_witness(policy, actor, action, resource, sponsor, path, rules)
                       if verdict == "NO_ALERT" else not path and not rules)
        row[name] = dict(verdict=verdict, path=path, rule_ids=rules,
                         matches_expected=verdict == case["expected"], evidence_valid=evidence_ok)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = FIXTURE.read_bytes()
    suite = json.loads(raw)
    rows = [pilot_row(suite, case) for case in suite["cases"]]
    methods = ("limentina", "relational_reference")
    report = dict(
        suite=suite["version"], fixture_sha256=hashlib.sha256(raw).hexdigest(),
        total=len(rows), agreements=sum(r[methods[0]]["verdict"] == r[methods[1]]["verdict"] for r in rows),
        correct={m: sum(r[m]["matches_expected"] for r in rows) for m in methods},
        valid_allowed_witnesses={m: sum(r[m]["verdict"] == "NO_ALERT" and r[m]["evidence_valid"]
                                        for r in rows) for m in methods},
        cases=rows,
    )
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return int(not all(r[m]["matches_expected"] and r[m]["evidence_valid"]
                       for m in methods for r in rows))


if __name__ == "__main__":
    raise SystemExit(main())
