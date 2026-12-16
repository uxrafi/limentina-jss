"""Versioned JSONL events for a single Dreambank experiment run."""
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
