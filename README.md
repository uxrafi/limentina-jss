# Limentina JSS replication code

This directory contains experiment runners, synthetic inputs, and paper-specific results. All Python code needed for the offline replays is included here. Use Python 3.12 with standard-library SQLite. No live banking instance, credentials, database server, or third-party Python packages are needed.

The Fineract integration and omission replays require the frozen six-case `run-001` capture in [`data/fineract/run-001`](data/fineract/run-001). Use the directory containing the capture's `manifest.json` and `capture.json`. The synthetic studies can run without the capture.

## Replay the synthetic studies

Run from this directory.

```sh
output="$(mktemp -d)"

PYTHONPATH="$PWD/runtime" python experiments/evaluate_jss_delegation_pilot.py --output "$output/pilot.json"
PYTHONPATH="$PWD/runtime" python experiments/evaluate_jss_delegation_study.py --output "$output/expanded.json"

python original_replay/evaluate_rq1.py --output "$output/rq1.json"
python original_replay/evaluate_rq2.py --output "$output/rq2.json"
python original_replay/evaluate_rq3.py --output "$output/rq3.json"
```

## Replay the Fineract integration and omission studies

Set `bundle` to the included capture directory.

```sh
bundle="$PWD/data/fineract/run-001"
python original_replay/evaluate_fineract_validation.py "$bundle" \
  --manifest "$bundle/manifest.json" --output "$output/fineract.json"
PYTHONPATH="$PWD/runtime" python experiments/evaluate_fineract_record_loss.py "$bundle" \
  --manifest "$bundle/manifest.json" --output "$output/omission.json"
```

Compare the new verdicts and authorization evidence with the archived reports. Latency depends on the execution environment.

## Check outcome links

A result must match the attempt's request identifier, operation, and account
before its outcome is attached to the attempt. Conflicting records retain
their line reference and omit the HTTP status and outcome from the audit record.

```sh
PYTHONPATH="$PWD/runtime" python -m unittest discover -s tests -v
PYTHONPATH="$PWD/runtime" python experiments/evaluate_matched_audit.py --output "$output/matched_audit.json"
```

The matched comparison uses controlled telemetry perturbations and the existing
SQLite evaluator. The original replication snapshot remains available at
`fb69ca1cfa4dd77eb237648181d5c1d45ac9c683`. The files under
`original_replay/` preserve the archived implementation.

## Source provenance

- `runtime/` contains the required modules from commit `b9ead2d133ac3e07d99a7e3d87804482474e4e61` used to verify the paper-specific studies.
- `original_replay/` contains the replay code and inputs from the archived source snapshot recorded at revision `2af67d96ae588f4c56757a4eeadf2f7a9b16af2e`. This identifies the archived snapshot used for replay. The exact checkout for the historical RQ3 timing run remains unverified.
