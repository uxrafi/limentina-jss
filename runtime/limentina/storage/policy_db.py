"""
Load governance policies from JSON or the optional PostgreSQL database.

Used by governance demonstration entry points and dashboard pages to
select and load their policy source. Also available through the root
policy_db.py command-line launcher.

Supports the JSON capability policy and optional database-backed policy
storage. Constructs a CapabilityGraph for the selected policy so callers
can check direct grants and scoped delegation paths.

Provides database policy-management operations, including version handling,
verification and activation. Callers must handle policy-source failures
rather than silently assume that a missing policy permits an action.

Keeps demonstration policy management separate from the frozen research
fixtures. Changing an active database policy does not change the fixed
policies embedded in the original evaluation suites.

This module supplies policy data and management operations. It does not
authenticate agents, call Fineract, or enforce decisions before banking
requests. The governance reviewer applies the loaded policy to evidence.
"""
from limentina.paths import CONFIG
import argparse
import hashlib
import json
import os
from pathlib import Path

from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.identity_discovery import INVENTORY

DEFAULT_POLICY = CONFIG / 'capability_policy.json'


class PolicySourceError(ValueError):
    """Safe-to-display policy configuration or database error."""


def connect():
    try:
        from limentina.storage.registry_db import connect as registry_connect
    except ImportError as error:
        raise PolicySourceError("Install psycopg[binary] to use PostgreSQL policies.") from error
    return registry_connect()


def load_from_connection(conn, version=None):
    if version is None:
        row = conn.execute("SELECT policy_version FROM public.policy_versions WHERE status = 'active'").fetchone()
    else:
        row = conn.execute("SELECT policy_version FROM public.policy_versions WHERE policy_version = %s",
                           (version,)).fetchone()
    if row is None:
        raise PolicySourceError("No matching PostgreSQL policy version. Seed and activate the demo policy first.")
    version = row[0]
    direct = conn.execute("""
        SELECT rule_id, agent_id, action, resource FROM public.capability_grants
        WHERE policy_version = %s ORDER BY rule_id
    """, (version,)).fetchall()
    delegated = conn.execute("""
        SELECT rule_id, delegator_id, delegate_id, action, resource FROM public.delegation_grants
        WHERE policy_version = %s ORDER BY rule_id
    """, (version,)).fetchall()
    # The existing schema stores principals on rules. Principals with no edges
    # have no effect on authorization; registration is a separate input.
    principals = {row[1] for row in direct}
    principals.update(agent for row in delegated for agent in row[1:3])
    return {
        "version": version,
        "principals": sorted(principals),
        "grants": [dict(id=i, principal=p, action=a, resource=r) for i, p, a, r in direct],
        "delegations": [{"id": i, "from": f, "to": t, "action": a, "resource": r}
                        for i, f, t, a, r in delegated],
    }


def load_graph(source="json", policy_path=DEFAULT_POLICY, version=None):
    if source == "json":
        if version is not None:
            raise PolicySourceError("Policy version selection requires PostgreSQL.")
        return CapabilityGraph(json.loads(Path(policy_path).read_text(encoding="utf-8-sig")))
    if source != "postgres":
        raise PolicySourceError("Policy source must be json or postgres.")
    try:
        with connect() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            return CapabilityGraph(load_from_connection(conn, version))
    except PolicySourceError:
        raise
    except Exception as error:
        raise PolicySourceError("Could not read the PostgreSQL policy. Check the registry connection and policy tables.") from error


def load_inventory(path):
    inventory = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(inventory, list) or not all(
        isinstance(agent, str) and agent.strip() for agent in inventory
    ):
        raise PolicySourceError("Inventory must contain nonempty agent IDs.")
    return set(inventory)


def load_review_inputs(source="json", *, inventory_path=None,
                       policy_path=DEFAULT_POLICY, version=None):
    """Load the approved inventory and capability graph for offline review.

    An explicit JSON inventory with a PostgreSQL policy supports the legacy CLI.
    """
    if source != "postgres":
        return load_inventory(inventory_path or INVENTORY), load_graph(
            source, policy_path, version
        )

    inventory = load_inventory(inventory_path) if inventory_path is not None else None
    try:
        with connect() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            if inventory is None:
                rows = conn.execute(
                    "SELECT agent_id FROM agents WHERE status = 'approved'"
                ).fetchall()
                inventory = {agent_id for (agent_id,) in rows}
            return inventory, CapabilityGraph(load_from_connection(conn, version))
    except PolicySourceError:
        raise
    except Exception as error:
        raise PolicySourceError(
            "Could not load PostgreSQL review inputs. Check the registry connection and governance tables."
        ) from error


def demo_policy_source():
    return os.environ.get("DREAMBANK_POLICY_SOURCE", "json")


def initialize(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS public.policy_versions (
            policy_version text PRIMARY KEY, status text NOT NULL
                CHECK (status IN ('draft', 'active', 'retired')),
            created_at timestamptz NOT NULL DEFAULT now(), activated_at timestamptz,
            CHECK (status <> 'active' OR activated_at IS NOT NULL)
        )
    """)
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS policy_versions_one_active
        ON public.policy_versions (status) WHERE status = 'active'
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS public.capability_grants (
            policy_version text NOT NULL REFERENCES public.policy_versions(policy_version),
            rule_id text NOT NULL, agent_id text NOT NULL, action text NOT NULL, resource text NOT NULL,
            PRIMARY KEY (policy_version, rule_id), UNIQUE (policy_version, agent_id, action, resource)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS public.delegation_grants (
            policy_version text NOT NULL REFERENCES public.policy_versions(policy_version),
            rule_id text NOT NULL, delegator_id text NOT NULL, delegate_id text NOT NULL,
            action text NOT NULL, resource text NOT NULL,
            PRIMARY KEY (policy_version, rule_id),
            UNIQUE (policy_version, delegator_id, delegate_id, action, resource),
            CHECK (delegator_id <> delegate_id)
        )
    """)


def check_rules(expected, stored):
    for key in ("grants", "delegations"):
        if sorted(expected[key], key=lambda r: r["id"]) != stored[key]:
            raise PolicySourceError(f"PostgreSQL and JSON differ in {key}.")


def seed(conn, policy):
    CapabilityGraph(policy)
    version = policy["version"]
    initialize(conn)
    conn.execute("LOCK TABLE public.policy_versions, public.capability_grants, public.delegation_grants IN SHARE ROW EXCLUSIVE MODE")
    row = conn.execute("SELECT status FROM public.policy_versions WHERE policy_version = %s",
                       (version,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO public.policy_versions (policy_version, status) VALUES (%s, 'draft')",
                     (version,))
        for rule in policy["grants"]:
            conn.execute("""
                INSERT INTO public.capability_grants (policy_version, rule_id, agent_id, action, resource)
                VALUES (%s, %s, %s, %s, %s)
            """, (version, rule["id"], rule["principal"], rule["action"], rule["resource"]))
        for rule in policy["delegations"]:
            conn.execute("""
                INSERT INTO public.delegation_grants
                    (policy_version, rule_id, delegator_id, delegate_id, action, resource)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (version, rule["id"], rule["from"], rule["to"], rule["action"], rule["resource"]))
    check_rules(policy, load_from_connection(conn, version))


def replay_parity(policy, stored, traces, inventory):
    from limentina.governance.guardian_pipeline import audit_records

    check_rules(policy, stored)
    graphs = CapabilityGraph(policy), CapabilityGraph(stored)
    checked = 0
    for trace in traces:
        raw = trace.read_bytes()
        events = [json.loads(line) if line.strip() else {}
                  for line in raw.decode("utf-8-sig").splitlines()]
        digest = hashlib.sha256(raw).hexdigest()
        first, second = [
            [{k: v for k, v in record.items() if k != "evaluated_at"}
             for record in audit_records(events, inventory, graph, digest)]
            for graph in graphs
        ]
        if not first or first != second:
            raise PolicySourceError(f"Parity failed or no auditable actions found: {trace.name}")
        checked += sum(record["permission_verdict"] in {"NO_ALERT", "POLICY_VIOLATION"}
                       for record in first)
    if not checked:
        raise PolicySourceError("Include at least one trace with an evaluated authorization verdict.")
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("seed", help="Create policy tables and import the JSON policy as a draft")
    verify = commands.add_parser("verify", help="Compare JSON and PostgreSQL replay results")
    verify.add_argument("traces", type=Path, nargs="+")
    verify.add_argument("--activate", action="store_true", help="Activate this version after parity passes")
    args = parser.parse_args()
    try:
        policy = json.loads(args.policy.read_text(encoding="utf-8-sig"))
        with connect() as conn:
            if args.command == "seed":
                seed(conn, policy)
                message = f"Stored rules match JSON for {policy['version']}; status unchanged for existing versions."
            else:
                if args.activate:
                    conn.execute("LOCK TABLE public.policy_versions, public.capability_grants, public.delegation_grants IN SHARE ROW EXCLUSIVE MODE")
                else:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                version = policy["version"]
                inventory = load_inventory(args.inventory)
                checked = replay_parity(policy, load_from_connection(conn, version), args.traces, inventory)
                message = f"Parity passed: {len(args.traces)} trace(s), {checked} authorization verdict(s)."
                if args.activate:
                    row = conn.execute("SELECT policy_version FROM public.policy_versions WHERE status = 'active'").fetchone()
                    if row and row[0] != version:
                        raise PolicySourceError("A different version is active; no policy was changed.")
                    changed = conn.execute("""
                        UPDATE public.policy_versions SET status = 'active', activated_at = now()
                        WHERE policy_version = %s AND status = 'draft'
                    """, (version,)).rowcount
                    if not changed and not row:
                        raise PolicySourceError("Only a draft policy can be activated.")
                    message += f" Active PostgreSQL policy: {version}."
        print(message)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(1, f"Policy setup stopped: {error}\n")
    except Exception:
        parser.exit(1, "Policy setup stopped. Check PostgreSQL connectivity, table schema, and permissions.\n")


if __name__ == "__main__":
    main()
