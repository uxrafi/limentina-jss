"""
Verify demonstration gateway credentials and record caller identity evidence.

Used by the Fineract capture workflows and LangSmith demonstration.
It can also be run through the root credential_gateway.py launcher.

Hashes the supplied token and compares it with configured credential
fingerprints to establish the associated agent identity. The caller's
claimed agent ID is recorded separately from the verified identity.

Records a gateway authentication event with the run and call identifiers
so later governance review can connect identity evidence to an action.
Rejected credentials stop the request before it reaches the banking wrapper.

For accepted credentials, forwards supported savings requests to the banking
wrapper. Synthetic withdrawals always require inline authorization.
Authentication establishes which credential-associated identity acted;
it does not establish whether that identity had permission for the action.

The --generate command creates demonstration tokens and their fingerprints.
Tokens are secrets; fingerprints are used to check the supplied tokens.

The live guardian can supply an inline authorizer after authentication.
"""
from limentina.paths import ROOT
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

from limentina.integrations.dreambank_wrapper import TENANT, read_balance
from limentina.governance.telemetry import RunTrace, write_event

AGENTS = ("agent-001", "agent-002", "agent-003")


def configured_fingerprints():
    return {agent: os.environ.get(f"DREAMBANK_GATEWAY_HASH_{agent[-3:]}", "") for agent in AGENTS}


def credential_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate(claim, token, trace, call_id, fingerprints, *, sponsor=None):
    digest = credential_hash(token) if isinstance(token, str) and token else None
    matches = [agent for agent, fingerprint in fingerprints.items()
               if digest is not None and hmac.compare_digest(digest, fingerprint)]
    verified = matches[0] if token and len(matches) == 1 else None
    context = {"on_behalf_of": sponsor} if sponsor is not None else {}
    write_event(trace, event="gateway_authentication", source="credential_gateway",
                call_id=call_id, claimed_agent_id=claim, verified_agent_id=verified,
                authentication="verified" if verified else "rejected",
                claim_mismatch=bool(verified and claim != verified), **context)
    return verified


def gateway_read(claim, token, account, headers, tls, trace, call_id, fingerprints, *,
                 guardian=None, sponsor=None, managed=False):
    """Authenticate and dispatch a read. Sponsor is trusted workflow context."""
    verified = authenticate(claim, token, trace, call_id, fingerprints, sponsor=sponsor)
    request_id = str(uuid4()) if managed or guardian else None
    if not verified or type(account) is not int or account != 2:
        reason = "invalid_credential" if not verified else "invalid_resource"
        if managed or guardian:
            write_event(trace, event="gateway_blocked", source="credential_gateway",
                        call_id=call_id, request_id=request_id, agent_id=verified, reason=reason)
        if managed:
            return {"outcome": "gateway_rejected", "http_status": None, "request_id": request_id}
        error = "Invalid agent credential." if not verified else "Only synthetic savings account 2 is available."
        return {"error": error}
    if guardian:
        context = {"sponsor": sponsor} if sponsor is not None else {}
        if not guardian.authorize(verified, account, call_id, request_id, **context):
            return {"outcome": "policy_denied", "http_status": None, "request_id": request_id}
    result = read_balance(verified, account, headers, tls, trace, call_id=call_id,
                          request_id=request_id, identity_provenance="credential_gateway")
    if guardian:
        guardian.observe(verified, account, call_id, request_id, result)
    return result


def gateway_withdraw(claim, token, account, amount, transaction_date, headers, tls,
                     trace, call_id, fingerprints, *, guardian):
    """Transfer control of the request to the inline withdrawal guardian."""
    return guardian.handle_withdrawal(claim, token, account, amount, transaction_date,
                                      headers, tls, trace, call_id, fingerprints)


def main():
    from limentina.integrations.governance_modes import DEFAULT_MODE, GovernanceRun, add_mode_options

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--claim", default="agent-001")
    add_mode_options(parser, default=None, source_default=None)
    args = parser.parse_args()
    if args.generate:
        for agent in AGENTS:
            token = secrets.token_urlsafe(32)
            print(f"{agent}: token={token} fingerprint={credential_hash(token)}")
        return
    fingerprints = configured_fingerprints()
    if not any(fingerprints.values()):
        parser.error("Set the DREAMBANK_GATEWAY_HASH_001/002/003 fingerprints first.")
    token = getpass.getpass("Agent credential: ")
    password = os.environ.get("DREAMBANK_FINERACT_PASSWORD") or getpass.getpass(
        "Local Fineract password for mifos: "
    )
    auth = base64.b64encode(f"mifos:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}", "Fineract-Platform-TenantId": TENANT}
    run = uuid4().hex
    path = (ROOT / f"dreambank_agent_{run}.jsonl")
    with path.open("x", encoding="utf-8") as stream:
        trace = RunTrace(stream, run, "credential_gateway")
        governance = None
        if args.governance_mode or args.source:
            governance = GovernanceRun(args.governance_mode or DEFAULT_MODE, args.source or "json", trace)
        result = gateway_read(args.claim, token, 2, headers, ssl._create_unverified_context(),
                              trace, uuid4().hex, fingerprints,
                              guardian=governance.guardian if governance else None, managed=bool(governance))
        if governance:
            governance.print_report(path.read_bytes())
    print(f"Trace: {path}")
    print(result)


if __name__ == "__main__":
    main()
