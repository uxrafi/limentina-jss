"""Credential check at the Dreambank balance tool boundary."""
import argparse
import base64
import getpass
import hashlib
import hmac
import os
import secrets
import ssl
from pathlib import Path
from uuid import uuid4

from dreambank_wrapper import TENANT, read_balance
from telemetry import RunTrace, write_event

AGENTS = ("agent-001", "agent-002", "agent-003")


def credential_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def gateway_read(claim, token, account, headers, tls, trace, call_id, fingerprints):
    digest = credential_hash(token)
    matches = [agent for agent, fingerprint in fingerprints.items()
               if hmac.compare_digest(digest, fingerprint)]
    verified = matches[0] if token and len(matches) == 1 else None
    write_event(trace, event="gateway_authentication", source="credential_gateway",
                call_id=call_id, claimed_agent_id=claim, verified_agent_id=verified,
                authentication="verified" if verified else "rejected",
                claim_mismatch=bool(verified and claim != verified))
    if not verified:
        return {"error": "Invalid agent credential."}
    if type(account) is not int or account != 2:
        return {"error": "Only synthetic savings account 2 is available."}
    return read_balance(verified, account, headers, tls, trace, call_id=call_id,
                        identity_provenance="credential_gateway")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--claim", default="agent-001")
    args = parser.parse_args()
    if args.generate:
        for agent in AGENTS:
            token = secrets.token_urlsafe(32)
            print(f"{agent}: token={token} fingerprint={credential_hash(token)}")
        return
    fingerprints = {
        agent: os.environ.get(f"DREAMBANK_GATEWAY_HASH_{agent[-3:]}", "")
        for agent in AGENTS
    }
    if not any(fingerprints.values()):
        parser.error("Set the DREAMBANK_GATEWAY_HASH_001/002/003 fingerprints first.")
    token = getpass.getpass("Agent credential: ")
    password = os.environ.get("DREAMBANK_FINERACT_PASSWORD") or getpass.getpass(
        "Local Fineract password for mifos: "
    )
    auth = base64.b64encode(f"mifos:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}", "Fineract-Platform-TenantId": TENANT}
    run = uuid4().hex
    path = Path(__file__).with_name(f"dreambank_agent_{run}.jsonl")
    with path.open("x", encoding="utf-8") as stream:
        result = gateway_read(args.claim, token, 2, headers, ssl._create_unverified_context(),
                              RunTrace(stream, run, "credential_gateway"), uuid4().hex,
                              fingerprints)
    print(f"Trace: {path}")
    print(result)


if __name__ == "__main__":
    main()
