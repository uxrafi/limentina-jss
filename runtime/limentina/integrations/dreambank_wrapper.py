"""
Make Fineract balance requests and synthetic withdrawals with execution evidence.

Called by credential_gateway.py and the banking demonstration agent.
The wrapper can also be run through the root dreambank_wrapper.py launcher.

Builds an authenticated request to the Fineract savings-account API,
reads the returned account summary, and returns the balance information
needed by its caller.

Records the attempted action and its outcome using telemetry.py.
Run and call identifiers allow later review to connect the banking
request with identity evidence recorded elsewhere.

Distinguishes successful reads from HTTP failures and connection errors.
A successful response shows that Fineract accepted the request; it does
not prove that the agent was authorised under Limentina's capability policy.

This module does not establish agent identity, check inventory membership,
validate delegation paths, or produce governance verdicts. Those checks
are performed separately when the recorded evidence is reviewed.

Withdrawals are limited to local synthetic account 2. The gateway authorizes
writes before calling this transport wrapper.
"""
from limentina.paths import ROOT
import base64
import getpass
import json
import ssl
from datetime import date
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener, urlopen
from uuid import uuid4

from limentina.governance.telemetry import write_event

API = "https://localhost:8443/fineract-provider/api/v1"
TENANT = "default"
ACCOUNT_ID = 2
WITHDRAW_ACTION = "withdraw_savings"
MAX_WITHDRAWAL = 10


def read_balance(agent_id, account_id, headers, tls, trace, *, call_id=None, identity_provenance="test_harness", request_id=None):
    context = {
        "request_id": request_id or str(uuid4()),
        "agent_id": agent_id,
        "action": "read_balance",
        "account_id": account_id,
    }
    if call_id is not None:
        context.update(call_id=call_id, source="fineract_wrapper",
                       identity_provenance=identity_provenance)
    write_event(trace, event="attempt", **context)

    status = None
    try:
        request = Request(
            f"{API}/savingsaccounts/{account_id}",
            headers=headers,
            method="GET",
        )
        with urlopen(request, context=tls, timeout=15) as response:
            status = response.status
            summary = json.load(response)["summary"]
            result = {
                "outcome": "success",
                "http_status": status,
                "balance": summary["accountBalance"],
                "currency": summary["currency"]["code"],
            }
    except HTTPError as error:
        result = {"outcome": "http_error", "http_status": error.code}
        error.close()
    except (URLError, OSError) as error:
        result = {
            "outcome": "connection_error",
            "http_status": status,
            "error_type": type(error).__name__,
        }
    except (KeyError, TypeError, ValueError) as error:
        result = {
            "outcome": "invalid_response",
            "http_status": status,
            "error_type": type(error).__name__,
        }

    write_event(trace, event="result", **context, **result)
    return result


class NoWithdrawalRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def withdraw_savings(agent_id, account_id, amount, transaction_date, headers, tls,
                     trace, *, call_id, request_id):
    if (API != "https://localhost:8443/fineract-provider/api/v1"
            or type(account_id) is not int or account_id != ACCOUNT_ID
            or type(amount) is not int or not 1 <= amount <= MAX_WITHDRAWAL
            or type(transaction_date) is not date):
        raise ValueError("A withdrawal requires local synthetic account 2, a valid date and 1–10 whole units.")
    context = dict(request_id=request_id, call_id=call_id, agent_id=agent_id,
                   action=WITHDRAW_ACTION, account_id=account_id, amount=amount,
                   source="fineract_wrapper", identity_provenance="credential_gateway")
    write_event(trace, event="attempt", **context)
    request = Request(
        f"{API}/savingsaccounts/{account_id}/transactions?command=withdrawal",
        data=json.dumps({
            "locale": "en", "dateFormat": "yyyy-MM-dd",
            "transactionDate": transaction_date.isoformat(), "transactionAmount": amount,
        }).encode("utf-8"),
        headers={**headers, "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    # Keep this write on the local endpoint and never retry a request with an uncertain outcome.
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), NoWithdrawalRedirects())
    status = None
    try:
        with opener.open(request, timeout=15) as response:
            status = response.status
            transaction_id = json.load(response)["resourceId"]
            if not 200 <= status < 300 or type(transaction_id) is not int or transaction_id <= 0:
                raise ValueError("No confirmed transaction ID.")
            result = dict(outcome="success", http_status=status, transaction_id=transaction_id)
    except HTTPError as error:
        result = dict(outcome="http_error" if 300 <= error.code < 500 else "outcome_unknown",
                      http_status=error.code)
        error.close()
    except (URLError, OSError, KeyError, TypeError, ValueError) as error:
        result = dict(outcome="outcome_unknown", http_status=status, error_type=type(error).__name__)
    write_event(trace, event="result", **context, **result)
    return result


def main():
    password = getpass.getpass("Local Fineract password for mifos: ")
    token = base64.b64encode(f"mifos:{password}".encode()).decode()
    headers = {
        "Authorization": f"Basic {token}",
        "Fineract-Platform-TenantId": TENANT,
        "Accept": "application/json",
    }

    # Local Dreambank uses a self-signed certificate.
    # Keep this TLS exception limited to the localhost demo.
    tls = ssl.create_default_context()
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE

    trace_path = (ROOT / f"dreambank_trace_{uuid4().hex[:8]}.jsonl")

    with trace_path.open("x", encoding="utf-8") as trace:
        for agent_id in ("agent-001", "agent-002", "agent-003"):
            result = read_balance(agent_id, ACCOUNT_ID, headers, tls, trace)
            if result["outcome"] == "success":
                print(
                    f"{agent_id}: HTTP {result['http_status']} | "
                    f"{result['balance']:.2f} {result['currency']}"
                )
            else:
                print(f"{agent_id}: {result['outcome']} | HTTP {result['http_status']}")

    print(f"Trace: {trace_path}")


if __name__ == "__main__":
    main()