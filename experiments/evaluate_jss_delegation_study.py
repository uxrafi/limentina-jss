"""Run the expanded, synthetic matched authorization evaluation."""

import argparse
from contextlib import closing
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
import sqlite3
from statistics import median, quantiles
from time import perf_counter_ns

from evaluate_jss_delegation_pilot import PATH_QUERY, valid_witness
from limentina.governance.capability_graph import CapabilityGraph

DESIGN = Path(__file__).with_name("jss_delegation_study_design.json")
ACTION, RESOURCE = "read_balance", "savings:2"


def policy_for(version, depth, branching, cycle, scenario):
    origin, actor = "S", "P"
    chain = [origin, *(f"M{i}" for i in range(1, depth)), actor]
    edges = []

    def edge(source, target, action=ACTION, resource=RESOURCE):
        edges.append({"id": f"d{len(edges) + 1}", "from": source, "to": target,
                      "action": action, "resource": resource})

    for i, (src, dst) in enumerate(zip(chain, chain[1:])):
        for branch in range(branching):
            edge(src, f"B{i}_{branch}")
        if i == depth // 2 and scenario == "wrong_account_edge":
            edge(src, dst, resource="savings:999")
        elif i == depth // 2 and scenario == "wrong_action_edge":
            edge(src, dst, action="read_other")
        else:
            edge(src, dst)
    if cycle:
        # Use a branch from the sponsor so the cycle is reachable even in
        # one-hop denied cases. It adds no new route to the actor.
        edge(origin, "C")
        edge("C", origin)
    grants = [] if scenario == "missing_origin_grant" else [
        dict(id="g1", principal=origin, action=ACTION, resource=RESOURCE)
    ]
    principals = sorted({*chain, *(e["from"] for e in edges), *(e["to"] for e in edges)})
    return dict(version=version, principals=principals, grants=grants, delegations=edges)


def load_reference(db, policy):
    db.executescript("""
        CREATE TABLE grant_rule (id, principal, action, resource);
        CREATE TABLE edge (id, source, target, action, resource);
        CREATE INDEX grant_scope ON grant_rule(principal, action, resource);
        CREATE INDEX edge_scope ON edge(source, action, resource);
    """)
    db.executemany("INSERT INTO grant_rule VALUES (:id, :principal, :action, :resource)",
                   policy["grants"])
    db.executemany("INSERT INTO edge VALUES (:id, :from, :to, :action, :resource)",
                   policy["delegations"])


def relational_check(db):
    params = dict(sponsor="S", actor="P", action=ACTION, resource=RESOURCE)
    grant = db.execute("""
        SELECT id FROM grant_rule WHERE principal=:sponsor AND action=:action AND resource=:resource
    """, params).fetchone()
    if grant:
        row = db.execute(PATH_QUERY, dict(params, grant=grant[0])).fetchone()
        if row:
            return True, json.loads(row[0]), json.loads(row[1])
    return False, [], []


def graph_check(graph):
    allowed, _, path, rules = graph.check("P", ACTION, RESOURCE, "S")
    return allowed, path, rules


def paired_times(methods, warmups, samples, offset):
    names = tuple(methods)
    times = {name: [] for name in names}
    for trial in range(warmups + samples):
        order = names if (offset + trial) % 2 == 0 else names[::-1]
        for name in order:
            start = perf_counter_ns()
            methods[name]()
            elapsed = perf_counter_ns() - start
            if trial >= warmups:
                times[name].append(elapsed)
    return times


def evaluate(design):
    rows = []
    for depth, branching, cycle, scenario in product(
        design["depths"], design["dead_end_branches_per_hop"],
        design["cycles"], design["scenarios"],
    ):
        policy = policy_for(design["version"], depth, branching, cycle, scenario)
        graph = CapabilityGraph(policy)
        expected = design["scenarios"][scenario]
        with closing(sqlite3.connect(":memory:")) as db:
            load_reference(db, policy)
            methods = {"limentina": lambda: graph_check(graph),
                       "sqlite": lambda: relational_check(db)}
            row = dict(depth=depth, dead_end_branches_per_hop=branching, cycle=cycle,
                       scenario=scenario, expected=expected)
            for name, check in methods.items():
                allowed, path, rules = check()
                verdict = "NO_ALERT" if allowed else "POLICY_VIOLATION"
                evidence_valid = (valid_witness(policy, "P", ACTION, RESOURCE, "S", path, rules)
                                  if allowed else not path and not rules)
                row[name] = dict(verdict=verdict, matches_expected=verdict == expected,
                                 evidence_valid=evidence_valid, path=path, rule_ids=rules)
            row["timings_ns"] = paired_times(methods, design["warmups_per_method_per_case"],
                                             design["samples_per_method_per_case"], len(rows))
        rows.append(row)
    return rows


def summarize(rows, method):
    timings = [value for row in rows for value in row["timings_ns"][method]]
    return dict(correct=sum(row[method]["matches_expected"] for row in rows),
                valid_allowed_witnesses=sum(row[method]["verdict"] == "NO_ALERT"
                                            and row[method]["evidence_valid"] for row in rows),
                measurements=len(timings), match_only_median_ns=None,
                witness_median_ns=median(timings), witness_p95_ns=quantiles(timings, n=100)[94])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = DESIGN.read_bytes()
    rows = evaluate(json.loads(raw))
    report = dict(design_sha256=hashlib.sha256(raw).hexdigest(),
                  environment=dict(python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                                   platform=platform.platform()),
                  case_count=len(rows), summary={m: summarize(rows, m) for m in ("limentina", "sqlite")},
                  cases=rows)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return int(not all(row[m]["matches_expected"] and row[m]["evidence_valid"]
                       for row in rows for m in ("limentina", "sqlite")))


if __name__ == "__main__":
    raise SystemExit(main())
