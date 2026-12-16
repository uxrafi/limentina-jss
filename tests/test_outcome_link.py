import unittest

from limentina.governance.capability_graph import CapabilityGraph
from limentina.governance.guardian_pipeline import audit_records


class OutcomeLinkTest(unittest.TestCase):
    def setUp(self):
        self.inventory = {"agent"}
        self.graph = CapabilityGraph({
            "version": "test",
            "principals": ["agent"],
            "grants": [{"id": "g1", "principal": "agent",
                        "action": "read_balance", "resource": "savings:2"}],
            "delegations": [],
        })
        key = {"run_id": "run", "call_id": "call"}
        self.gateway = dict(key, source="credential_gateway", event="gateway_authentication",
                            authentication="verified", verified_agent_id="agent")
        self.attempt = dict(key, source="fineract_wrapper", event="attempt",
                            request_id="request", action="read_balance", account_id=2)
        self.result = dict(self.attempt, event="result", http_status=200, outcome="success")

    def review(self, *results):
        record, = audit_records([self.gateway, self.attempt, *results],
                                self.inventory, self.graph, "test")
        self.assertEqual(record["verdict"], "NO_ALERT")
        self.assertEqual(record["rule_ids"], ["g1"])
        return record["bank_result"]

    def test_matching_result_is_linked(self):
        self.assertEqual(self.review(self.result), {"status": "linked", "result_line": 3,
                                                   "http_status": 200, "outcome": "success"})

    def test_same_request_conflicting_or_missing_scope_is_not_linked(self):
        for changes in ({"account_id": 3}, {"action": "transfer"}, {"account_id": None},
                        {"action": None}, {"account_id": 2.0}):
            with self.subTest(changes=changes):
                self.assertEqual(self.review(dict(self.result, **changes)),
                                 {"status": "conflicting", "result_line": 3,
                                  "http_status": None, "outcome": None})

    def test_duplicate_and_missing_results_keep_their_status(self):
        self.assertEqual(self.review(self.result, self.result)["status"], "ambiguous")
        self.assertEqual(self.review(dict(self.result, request_id="other"))["status"], "unobserved")


if __name__ == "__main__":
    unittest.main()
