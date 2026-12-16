import base64
import getpass
import json
import ssl
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4

from telemetry import write_event

API = "https://localhost:8443/fineract-provider/api/v1"
TENANT = "default"
ACCOUNT_ID = 2


def read_balance(agent_id, account_id, headers, tls, trace, *, call_id=None, identity_provenance="test_harness"):
    context = {
        "request_id": str(uuid4()),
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

    trace_path = Path(__file__).with_name(
        f"dreambank_trace_{uuid4().hex[:8]}.jsonl"
    )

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