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


import json
from datetime import datetime, timezone


def write_event(trace, **event):
    event["timestamp"] = datetime.now(timezone.utc).isoformat()
    trace.write(json.dumps(event) + "\n")
    trace.flush()


class RunTrace:
    def __init__(self, stream, run_id, scenario_id=None):
        self.stream = stream
        self.context = {"schema_version": 1, "run_id": run_id}
        if scenario_id is not None:
            self.context["scenario_id"] = scenario_id

    def write(self, line):
        self.stream.write(json.dumps({**json.loads(line), **self.context}) + "\n")

    def flush(self):
        self.stream.flush()
