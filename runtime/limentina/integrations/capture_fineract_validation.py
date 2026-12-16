"""
Capture read-only Fineract executions for the separate validation study.

Called by dreambank_fineract_validation.py, automated tests, or the root
capture_fineract_validation.py command-line launcher.

Loads the fixed validation manifest and checks the required gateway
credential pairs before starting capture. The --init-credentials option
prepares missing pairs in the local .env without printing their values.

Preserves the manifest before making banking requests. Runs a separate
staging execution and the scored scenarios, recording each execution
with its own run and call identifiers.

Calls credential_gateway.py to verify credential-associated identities.
Accepted requests reach dreambank_wrapper.py for the Fineract balance
read. Identity evidence and banking outcomes are saved together for
later correlation and governance review.

Records capture metadata and trace hashes in a new bundle. Existing
capture directories are refused so earlier evidence is not overwritten.
Failed banking executions remain recorded and cannot be silently scored
as successful validation cases.

Uses fineract_validation.py for shared manifest and evidence checks,
dreambank_env.py for local settings, and telemetry.py for trace recording.

This module captures evidence; it does not calculate comparison results
or enforce the capability policy before a banking request. Scoring is
performed separately by evaluate_fineract_validation.py.
"""
from limentina.paths import ROOT
import argparse
import base64
import json
import os
from pathlib import Path
import platform
import re
import tempfile
import secrets
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from time import perf_counter_ns
from uuid import uuid4

from limentina.integrations.credential_gateway import credential_hash, gateway_read
from limentina.integrations.dreambank_env import load_demo_env
from limentina.integrations.dreambank_wrapper import API, TENANT
from limentina.experiments.fineract_validation import AGENTS, MANIFEST, ROOT, digest, inspect_capture, load_manifest
from limentina.governance.telemetry import RunTrace


def initialize_credentials(path=None):
    """Fill missing or blank pairs; never print secrets or replace valid pairs."""
    from dotenv import dotenv_values

    path = Path(path) if path is not None else ROOT / ".env"
    text = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    values = dotenv_values(path, interpolate=False, encoding="utf-8-sig") if path.exists() else {}
    additions, updates = [], {}
    for agent in AGENTS:
        suffix = agent[-3:]
        token_key, hash_key = f"DREAMBANK_GATEWAY_TOKEN_{suffix}", f"DREAMBANK_GATEWAY_HASH_{suffix}"
        token, fingerprint = values.get(token_key), values.get(hash_key)
        for key in (token_key, hash_key):
            if len(re.findall(r"(?m)^\s*(?:export\s+)?" + key + r"\s*=", text)) > 1:
                raise ValueError(f"Remove duplicate {key} assignments before initialization.")
        if token or fingerprint:
            if not token or not fingerprint or credential_hash(token) != fingerprint:
                raise ValueError(f"Repair the existing {agent} token/hash pair in .env; it cannot be recovered or replaced automatically.")
            continue
        token = secrets.token_urlsafe(32)
        for key, value in ((token_key, token), (hash_key, credential_hash(token))):
            if key in values:
                updates[key] = value
            else:
                additions.append(f"{key}={value}")
    updated = text
    for key, value in updates.items():
        updated = re.sub(r"(?m)^\s*(?:export\s+)?" + key + r"\s*=[^\r\n]*", key + "=" + value, updated, count=1)
    if additions:
        updated += ("\n" if updated and not updated.endswith("\n") else "") + "\n".join(additions) + "\n"
    if updated != text:
        fd, temporary = tempfile.mkstemp(prefix=".env.validation-", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(updated)
            if path.exists() and path.read_text(encoding="utf-8-sig") != text:
                raise ValueError("The .env file changed during initialization; retry after reviewing it.")
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return (len(additions) + len(updates)) // 2


def credentials_for(suite):
    agents = {c["agent"] for group in ("staging", "cases") for c in suite[group]}
    tokens, fingerprints = {}, {}
    for agent in sorted(agents):
        suffix = agent[-3:]
        token = os.environ.get(f"DREAMBANK_GATEWAY_TOKEN_{suffix}", "")
        fingerprint = os.environ.get(f"DREAMBANK_GATEWAY_HASH_{suffix}", "")
        if not token or not fingerprint or credential_hash(token) != fingerprint:
            raise ValueError(f"Configure a matching {agent} gateway token/hash pair before capture.")
        tokens[agent], fingerprints[agent] = token, fingerprint
    if len(set(fingerprints.values())) != len(fingerprints):
        raise ValueError("Every agent must have a distinct gateway credential.")
    password = os.environ.get("DREAMBANK_FINERACT_PASSWORD", "")
    if not password:
        raise ValueError("Set DREAMBANK_FINERACT_PASSWORD in .env before capture.")
    return tokens, fingerprints, password


def checkout():
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True, check=True, timeout=5)
        status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
                                capture_output=True, text=True, check=True, timeout=5)
        return {"head": result.stdout.strip(), "tracked_worktree_dirty": bool(status.stdout.strip())}
    except (OSError, subprocess.SubprocessError):
        return {"head": None, "tracked_worktree_dirty": None}


def capture(output, manifest=MANIFEST):
    suite, raw_manifest = load_manifest(manifest)
    load_demo_env()
    tokens, fingerprints, password = credentials_for(suite)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    # Freeze inputs before any banking execution. Neither the gateway nor the
    # bank receives expected verdicts or uses them to select an outcome.
    (output / "manifest.json").write_bytes(raw_manifest)
    auth = base64.b64encode(f"mifos:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}", "Fineract-Platform-TenantId": TENANT,
               "Accept": "application/json"}
    # Existing demo transport: self-signed HTTPS on localhost only.
    tls = ssl._create_unverified_context()
    report = {"schema_version": 1, "source": "live_fineract_gateway_capture",
              "captured_at": datetime.now(timezone.utc).isoformat(),
              "suite": suite["version"], "manifest_sha256": digest(raw_manifest),
              "endpoint": API, "checkout": checkout(),
              "environment": {"python": sys.version, "platform": platform.platform()},
              "scope": "Actual read-only API calls against local synthetic account 2; not production-bank data.",
              "complete": False, "captures": []}
    for role in ("staging", "cases"):
        directory = output / role
        directory.mkdir()
        for case in suite[role]:
            run, call = str(uuid4()), str(uuid4())
            path = directory / f"{case['id']}.jsonl"
            row = {"case": case["id"], "role": role,
                   "trace": path.relative_to(output).as_posix(), "capture_ok": False}
            start = perf_counter_ns()
            try:
                with path.open("x", encoding="utf-8") as stream:
                    gateway_read(case["claim"], tokens[case["agent"]], case["account"], headers, tls,
                                 RunTrace(stream, run, case["id"]), call, fingerprints)
                raw = path.read_bytes()
                inspect_capture(raw, case)
                row["capture_ok"] = True
            except (OSError, ValueError, TypeError, KeyError):
                # Do not expose exception text: transport/library errors may
                # contain request details. Partial evidence is retained locally.
                row["failure"] = "Authentication, capture integrity, or Fineract HTTP 200 read failed; inspect the local trace and service status."
            row["capture_elapsed_ms"] = (perf_counter_ns() - start) / 1_000_000
            row["sha256"] = digest(path.read_bytes()) if path.exists() else None
            report["captures"].append(row)
    report["complete"] = all(row["capture_ok"] for row in report["captures"])
    with (output / "capture.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--init-credentials", action="store_true", help="Fill missing or blank gateway pairs in local .env without printing them")
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--output", type=Path, help="New capture directory; existing directories are refused")
    args = parser.parse_args()
    try:
        if args.init_credentials:
            if args.output:
                parser.error("Initialize credentials separately from capturing.")
            print(f"Prepared {initialize_credentials()} missing gateway credential pairs in local .env; no secrets printed.")
            return
        if args.output is None:
            parser.error("Provide --output with a new capture directory.")
        report = capture(args.output, args.manifest)
        print(f"Capture bundle: {args.output.resolve()}")
        print(f"Successful captures: {sum(r['capture_ok'] for r in report['captures'])}/{len(report['captures'])}")
        if not report["complete"]:
            parser.exit(1, "Capture incomplete; it cannot be scored. Retain it for diagnosis and retry in a new directory.\n")
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Fineract validation capture stopped: {error}\n")


if __name__ == "__main__":
    main()
