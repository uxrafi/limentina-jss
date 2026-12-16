"""
Represent permissions and check scoped delegation paths between principals.

Used by policy_validator.py during authorisation checks. Experiment runners,
comparison methods and tests also construct and query this graph directly.

A principal is an identity that can hold or delegate permissions. A direct
grant permits a principal to perform a particular action on a resource.
Delegation allows another principal to exercise that permission within
the same action and resource scope.

Checks direct grants and searches for a valid delegation path from the
supplied sponsor to the acting principal. The sponsor must hold the
original grant; delegation alone cannot create a permission.

Tracks visited principals during the search to avoid looping through
cycles. Self-delegation is not accepted as a valid delegation path.

This module supplies permission checks to its callers. It does not discover
identities, access Fineract, call an LLM, or produce the final governance
verdict. Its checks are deterministic for the supplied graph and request.
"""
from collections import defaultdict, deque


class CapabilityGraph:
    def __init__(self, policy):
        self.version = policy["version"]
        self.principals = set(policy["principals"])
        self.grants = {}
        self.edges = defaultdict(list)
        ids = set()
        for kind in ("grants", "delegations"):
            for rule in policy[kind]:
                rule_id = rule["id"]
                if not rule_id or rule_id in ids:
                    raise ValueError("Policy rule IDs must be nonempty and unique.")
                ids.add(rule_id)
                scope = (rule["action"], rule["resource"])
                if kind == "grants":
                    principal = rule["principal"]
                    if principal not in self.principals:
                        raise ValueError(f"Unknown grant principal: {principal}")
                    key = (principal, *scope)
                    if key in self.grants:
                        raise ValueError("Duplicate grant scope.")
                    self.grants[key] = rule_id
                else:
                    source, target = rule["from"], rule["to"]
                    if not {source, target} <= self.principals:
                        raise ValueError("Delegation endpoint is not a policy principal.")
                    self.edges[(source, *scope)].append((target, rule_id))

    def check(self, agent, action, resource, sponsor=None):
        owner = agent if sponsor is None else sponsor
        grant = self.grants.get((owner, action, resource))
        if not grant:
            return False, "missing_direct_grant" if sponsor is None else "missing_sponsor_grant", [], []
        if sponsor is None:
            return True, "direct_grant", [agent], [grant]
        if sponsor == agent:
            return False, "self_delegation", [], []
        queue = deque([(sponsor, [sponsor], [grant])])
        visited = {sponsor}
        while queue:
            node, path, rules = queue.popleft()
            for target, rule in self.edges[(node, action, resource)]:
                if target in visited:
                    continue
                if target == agent:
                    return True, "delegation_path", path + [target], rules + [rule]
                visited.add(target)
                queue.append((target, path + [target], rules + [rule]))
        return False, "missing_delegation_path", [], []
