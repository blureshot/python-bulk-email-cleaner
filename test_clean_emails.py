import csv
import io
import json
from unittest.mock import MagicMock, Mock, patch

import pytest

from clean_emails import BULKO_URL, DISPOSABLE, VERIBULK_URL, audit_row, build_verifier, clean_csv, normalize


@pytest.mark.parametrize("value, expected", [
    (" Alice@bücher.example ", "Alice@xn--bcher-kva.example"),
    ("x..y@example.com", None),
    ("x@y@z.example", None),
    ("x@invalid-.example", None),
    ("x@a.123", None),
    ("x" * 65 + "@example.com", None),
])
def test_normalize(value, expected):
    assert normalize(value) == expected


def test_audit_and_preserve_fields():
    result = io.StringIO()
    source = io.StringIO("name,email\nAlice,Alice@EXAMPLE.com\nCopy,Alice@example.com\nCase,alice@example.com\nRole,sales+tag@example.com\nTemp,user@sub.mailinator.com\n")
    assert not clean_csv(source, result, "email", DISPOSABLE)
    rows = list(csv.DictReader(io.StringIO(result.getvalue())))
    assert [row["clean_status"] for row in rows] == ["candidate", "duplicate", "candidate", "excluded", "excluded"]
    assert rows[-1]["clean_reason"] == "disposable"
    assert rows[0]["name"] == "Alice"


@pytest.mark.parametrize("route, status", [("null_mx", "invalid"), ("implicit_mx", "candidate"), ("dns_error", "unknown")])
def test_mx_classification(route, status):
    assert audit_row("person@example.com", set(), DISPOSABLE, lambda _: route)[1:] == (status, route)


@pytest.mark.parametrize("endpoint, body", [
    (VERIBULK_URL, {"status": "catch_all"}),
    (BULKO_URL, {"success": True, "result": {"status": "catch-all"}}),
])
def test_api_contract_and_stops_after_failure(endpoint, body):
    with patch("clean_emails.urllib.request.build_opener") as factory:
        opener = factory.return_value
        response = Mock()
        response.read.return_value = json.dumps(body).encode()
        context = MagicMock()
        context.__enter__.return_value = response
        opener.open.side_effect = [context, TimeoutError()]
        verify = build_verifier("example-key", endpoint)
        assert verify("person@example.com") == ("catch-all", "api")
        request = opener.open.call_args.args[0]
        assert request.full_url == endpoint
        assert json.loads(request.data) == {"email": "person@example.com"}
        assert request.get_header("Authorization") == "Bearer example-key"
        assert verify("other@example.com") == ("unknown", "api_error")
        assert verify("third@example.com") == ("unknown", "api_stopped")
        assert opener.open.call_count == 2


def test_rejects_malformed_csv():
    with pytest.raises(ValueError, match="wrong number"):
        clean_csv(io.StringIO("name,email\nAlice\n"), io.StringIO(), "email", DISPOSABLE)
