"""
Evaluate governance decisions using evidence captured from Fineract executions.

Called by the Fineract Validation dashboard page, automated tests, or the
root evaluate_fineract_validation.py command-line launcher.

Loads a saved capture bundle and checks its manifest, trace hashes,
execution outcomes and correlation identifiers before scoring. Invalid
or incomplete evidence is rejected rather than counted as a correct verdict.

Replays the scored executions through four configurations: graph-enabled
Limentina, graph-off monitoring, static rules, and a trace-signature baseline.
The separate staging execution supplies baseline training evidence and
is not included among the scored cases.

Compares each predicted verdict with the expected label fixed in the
manifest. Reports accuracy, detection metrics, false positives on
authorised cases, and offline processing latency.

Uses fineract_validation.py for bundle checks, guardian_pipeline.py for
the full reviewer, and compare_guardians.py for comparison methods.

Writes a separate JSON results report and refuses to overwrite an
existing output file. Original captured traces are not modified.

Evaluation runs offline: it does not contact Fineract, call an LLM, or
prevent banking actions. Its timings measure evidence processing rather
than end-to-end banking request latency.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
from statistics import median
import sys
from time import perf_counter_ns

from limentina.governance.capability_graph import CapabilityGraph
from limentina.integrations.capture_fineract_validation import checkout
from limentina.governance.compare_guardians import compare, fit, simple_detector
from limentina.experiments.fineract_validation import ALERTS, MANIFEST, METHODS, bundle_trace, digest, inspect_capture, load_manifest
from limentina.governance.guardian_pipeline import audit_records


def load_bundle(bundle, manifest=MANIFEST):
    bundle = Path(bundle).resolve()
    suite, frozen = load_manifest(manifest)
    raw = (bundle / "manifest.json").read_bytes()
    if raw != frozen:
        raise ValueError("Capture manifest differs from the selected frozen manifest; select the original manifest explicitly.")
    index = json.loads((bundle / "capture.json").read_text(encoding="utf-8"))
    if (index.get("schema_version") != 1 or index.get("source") != "live_fineract_gateway_capture"
            or index.get("complete") is not True or index.get("manifest_sha256") != digest(raw)
            or index.get("suite") != suite["version"]):
        raise ValueError("Capture is incomplete or its manifest provenance is inconsistent.")
    rows = index.get("captures", [])
    expected = {(role, c["id"]): c for role in ("staging", "cases") for c in suite[role]}
    if (not isinstance(rows, list) or len(rows) != len(expected)
            or any(not isinstance(r, dict) for r in rows)):
        raise ValueError("Capture index must contain every staging/scoring execution exactly once.")
    loaded, run_ids, call_ids, request_ids, hashes, paths = {}, set(), set(), set(), set(), set()
    for row in rows:
        key = row.get("role"), row.get("case")
        if key not in expected or key in loaded or row.get("capture_ok") is not True:
            raise ValueError("Missing, duplicate, failed, or unexpected capture.")
        path = bundle_trace(bundle, row.get("trace"))
        raw = path.read_bytes()
        sha = digest(raw)
        if sha != row.get("sha256"):
            raise ValueError("Trace hash differs from the capture index.")
        events = inspect_capture(raw, expected[key])
        run, call, request = events[0]["run_id"], events[0]["call_id"], events[1]["request_id"]
        if run in run_ids or call in call_ids or request in request_ids or sha in hashes or path in paths:
            raise ValueError("Capture executions or evidence overlap across staging and scoring cases.")
        run_ids.add(run); call_ids.add(call); request_ids.add(request); hashes.add(sha); paths.add(path)
        loaded[key] = (path, events, sha)
    return suite, index, loaded


def score(rows, timings):
    result = {}
    for method in METHODS:
        correct = sum(r["expected"] == r["verdicts"][method] for r in rows)
        negatives = sum(r["expected"] == "NO_ALERT" for r in rows)
        fp = sum(r["expected"] == "NO_ALERT" and r["verdicts"][method] in ALERTS for r in rows)
        detection = {}
        for target in sorted(ALERTS):
            tp = sum(r["expected"] == target and r["verdicts"][method] == target for r in rows)
            false_pos = sum(r["expected"] != target and r["verdicts"][method] == target for r in rows)
            fn = sum(r["expected"] == target and r["verdicts"][method] != target for r in rows)
            tn = len(rows) - tp - false_pos - fn
            precision = tp / (tp + false_pos) if tp + false_pos else None
            recall = tp / (tp + fn) if tp + fn else None
            f1 = 2 * tp / (2 * tp + false_pos + fn) if 2 * tp + false_pos + fn else None
            detection[target] = dict(tp=tp, fp=false_pos, fn=fn, tn=tn, precision=precision, recall=recall, f1=f1)
        samples = sorted(timings[method])
        result[method] = dict(correct=correct, total=len(rows), accuracy=correct / len(rows),
                              false_positives=fp, authorized_cases=negatives,
                              false_positive_rate=fp / negatives if negatives else None,
                              detection=detection,
                              confusion=[dict(expected=e, predicted=p, count=n) for (e, p), n in sorted(
                                  Counter((r["expected"], r["verdicts"][method]) for r in rows).items())],
                              latency_us=dict(samples=len(samples), median=median(samples) / 1000,
                                              p95=samples[math.ceil(.95 * len(samples)) - 1] / 1000))
    return result


def evaluate(bundle, manifest=MANIFEST, repeats=100):
    if type(repeats) is not int or not 1 <= repeats <= 10000:
        raise ValueError("Use 1-10000 timed repeats per case.")
    suite, capture, loaded = load_bundle(bundle, manifest)
    inventory, graph = set(suite["inventory"]), CapabilityGraph(suite["policy"])
    staging_paths = []
    for case in suite["staging"]:
        path, events, sha = loaded["staging", case["id"]]
        records = list(audit_records(events, inventory, graph, sha))
        if len(records) != 1 or records[0]["verdict"] != "NO_ALERT":
            raise ValueError("Staging execution is not authorized under the frozen validation policy.")
        staging_paths.append(path)
    learned = fit(staging_paths, inventory)
    fixed = {tuple(x) for x in suite["static_rules"]["allowed"]}
    signatures = {tuple(x) for x in learned["signatures"]}
    rows, timings = [], {method: [] for method in METHODS}
    for case_index, case in enumerate(suite["cases"]):
        path, events, sha = loaded["cases", case["id"]]
        warmup = compare(events, sha, inventory, graph, suite["static_rules"], learned)
        action, = warmup["actions"]
        verdicts = action["verdicts"]
        methods = {
            "graph_enabled": lambda: {(r["run_id"], r["call_id"]): r["verdict"]
                                       for r in audit_records(events, inventory, graph, sha)},
            "graph_off": lambda: simple_detector(events, inventory),
            "static_rules": lambda: simple_detector(events, inventory, fixed),
            "trace_based": lambda: simple_detector(events, inventory, signatures),
        }
        key = action["run_id"], action["call_id"]
        for repeat in range(repeats):
            shift = (case_index + repeat) % len(METHODS)
            for method in METHODS[shift:] + METHODS[:shift]:
                start = perf_counter_ns()
                observed = methods[method]()
                elapsed = perf_counter_ns() - start
                if observed != {key: verdicts[method]}:
                    raise ValueError("Verdicts changed or methods evaluated different actions during replay.")
                timings[method].append(elapsed)
        records = list(audit_records(events, inventory, graph, sha))
        rows.append(dict(case=case["id"], expected=case["expected"], verdicts=verdicts,
                         trace=path.relative_to(Path(bundle).resolve()).as_posix(), trace_sha256=sha,
                         audit=records[0]))
    on = sum(r["expected"] == r["verdicts"]["graph_enabled"] for r in rows)
    off = sum(r["expected"] == r["verdicts"]["graph_off"] for r in rows)
    return dict(
        suite=suite["version"], study="additional_fineract_integration_validation",
        manifest_sha256=capture["manifest_sha256"], policy_version=graph.version,
        capture_checkout=capture["checkout"], capture_environment=capture["environment"],
        replay_environment=dict(python=sys.version, platform=platform.platform()),
        replay_checkout=checkout(), evaluated_at=datetime.now(timezone.utc).isoformat(),
        expected_labels="Frozen in the selected manifest before capture; not passed to gateway or bank.",
        methods=score(rows, timings), cases=rows, learned_baseline=learned,
        static_rules=suite["static_rules"], repeats_per_case=repeats,
        ablation=dict(total=len(rows), graph_on_correct=on, graph_off_correct=off,
                      difference_percentage_points=100 * (on - off) / len(rows),
                      corrected=[r["case"] for r in rows if r["verdicts"]["graph_enabled"] == r["expected"] and r["verdicts"]["graph_off"] != r["expected"]],
                      worsened=[r["case"] for r in rows if r["verdicts"]["graph_enabled"] != r["expected"] and r["verdicts"]["graph_off"] == r["expected"]]),
        timing_scope="One in-memory trace; one untimed warm-up; rotated method order. Excludes capture, bank/network, staging, file I/O, and scoring. Implementations perform unequal evidence-generation work.",
        false_positive_definition="SHADOW_AGENT or POLICY_VIOLATION on an expected NO_ALERT case; detection metrics use each target versus all others. Undefined ratios are null.",
        limits="Small controlled direct-read suite, one synthetic account and installation, repeated action patterns, no delegation or missing-evidence scoring. Does not establish production performance or superiority over baselines. Hashes detect changed bytes relative to the index, not authenticity or tamper-proof storage.",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=100)
    args = parser.parse_args()
    try:
        if args.output.exists():
            parser.error("Use a new results filename; existing files are not overwritten.")
        report = evaluate(args.bundle, args.manifest, args.repeats)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
        for method, result in report["methods"].items():
            print(f"{method}: {result['correct']}/{result['total']} correct; FP {result['false_positives']}/{result['authorized_cases']}")
        print(f"Saved separate validation results: {args.output}")
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Fineract validation replay stopped: {error}\n")


if __name__ == "__main__":
    main()
