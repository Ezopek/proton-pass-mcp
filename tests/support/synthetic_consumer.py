"""Synthetic API consumer with a mock transport (harness only, design section 11).

Not a tool and not product code. It calls the registered ``protonpass_read_login``
handler in-process, and on ``ok`` builds a bearer-header request for a mock
transport. No sockets, no HTTP client, no logging, no processes. It returns only
the API status and the read outcome, never the value.
"""

import json
from dataclasses import dataclass, field

API_URL = "https://api.synthetic.invalid/v1/whoami"


@dataclass(frozen=True)
class MockRequest:
    method: str
    url: str
    headers: object = field(repr=False)  # carries the selected value; deliberately hidden from repr


class MockTransport:
    """Records requests in memory; 200 if the Authorization header matches, else 401."""

    def __init__(self, expected_authorization):
        self._expected = expected_authorization
        self.requests = []

    def send(self, request):
        self.requests.append(request)
        return 200 if request.headers.get("Authorization") == self._expected else 401


def run_synthetic_api_call(read_handler, vault, item_id, transport):
    return _call(read_handler, {"vault": vault, "item_id": item_id, "field": "login.password"}, transport)


def run_synthetic_note_call(read_handler, vault, item_id, transport):
    """Story 2.1: the same journey with the registered ``protonpass_read_note`` handler (a note used as the token)."""
    return _call(read_handler, {"vault": vault, "item_id": item_id}, transport)


def _call(read_handler, args, transport):
    raw = read_handler(args)
    try:
        receipt = json.loads(raw)
    except (TypeError, ValueError):
        return {"api_status": None, "read_outcome": None, "read_code": None}
    if type(receipt) is not dict:  # valid JSON that is not an object is garbage too; the transport is never used
        return {"api_status": None, "read_outcome": None, "read_code": None}
    status = None
    if receipt.get("outcome") == "ok":
        request = MockRequest("GET", API_URL, {"Authorization": "Bearer " + receipt["value"]})
        status = transport.send(request)
    return {"api_status": status, "read_outcome": receipt.get("outcome"), "read_code": receipt.get("code")}
