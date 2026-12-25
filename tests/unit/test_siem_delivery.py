import json
from unittest.mock import MagicMock, patch
from urllib.error import URLError

from shadow313.v3.siem.siem import ElasticsearchSender, SplunkHECSender, WazuhSender


def _http_response(payload):
    response = MagicMock()
    response.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    return response


def test_wazuh_sender_reports_partial_delivery_instead_of_suppressing_errors():
    sender = WazuhSender("https://wazuh.example", password="test")
    sender._token = "test-token"

    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen") as urlopen,
    ):
        urlopen.side_effect = [_http_response({}), URLError("network unavailable")]
        result = sender.send([{"id": 1}, {"id": 2}])

    assert result["sent"] == 1
    assert result["total"] == 2
    assert result["failed"] == 1
    assert result["status"] == "partial"
    assert result["errors"] == [{"index": 1, "error_type": "URLError"}]


def test_wazuh_sender_reports_all_events_failed():
    sender = WazuhSender("https://wazuh.example", password="test")
    sender._token = "test-token"

    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen", side_effect=URLError("offline")),
    ):
        result = sender.send([{"id": 1}])

    assert result["sent"] == 0
    assert result["total"] == 1
    assert result["failed"] == 1
    assert result["status"] == "failed"
    assert result["errors"][0]["error_type"] == "URLError"


def test_wazuh_authentication_failure_includes_error_type():
    sender = WazuhSender("https://wazuh.example", password="test")

    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen", side_effect=URLError("offline")),
    ):
        result = sender.send([{"id": 1}])

    assert result["status"] == "failed"
    assert result["failed"] == 1
    assert result["error"] == "authentication_failed"
    assert result["error_type"] == "URLError"


def test_elasticsearch_bulk_sender_counts_per_item_success_and_failure():
    sender = ElasticsearchSender("https://elastic.example")
    payload = {
        "errors": True,
        "items": [
            {"index": {"status": 201}},
            {"index": {"status": 429, "error": {"type": "es_rejected_execution_exception"}}},
        ],
    }

    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen", return_value=_http_response(payload)),
    ):
        result = sender.send([{"id": 1}, {"id": 2}])

    assert result["sent"] == 1
    assert result["total"] == 2
    assert result["failed"] == 1
    assert result["errors"] is True
    assert result["status"] == "partial"


def test_elasticsearch_invalid_bulk_response_does_not_claim_success():
    sender = ElasticsearchSender("https://elastic.example")

    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen", return_value=_http_response({"errors": False})),
    ):
        result = sender.send([{"id": 1}])

    assert result["sent"] == 0
    assert result["failed"] == 1
    assert result["status"] == "failed"
    assert result["error"] == "invalid_bulk_response"


def test_splunk_hec_counts_sent_only_when_response_code_confirms_acceptance():
    sender = SplunkHECSender("https://splunk.example", token="test-token")
    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen", return_value=_http_response({"text": "Success", "code": 0})),
    ):
        result = sender.send([{"id": 1}, {"id": 2}])
    assert result["sent"] == 2 and result["failed"] == 0 and result["status"] == "complete"


def test_splunk_hec_application_rejection_in_http_200_is_not_sent():
    sender = SplunkHECSender("https://splunk.example", token="test-token")
    with (
        patch("shadow313.v3.siem.siem.validate_http_url"),
        patch("shadow313.v3.siem.siem.urlreq.urlopen", return_value=_http_response({"text": "Invalid data format", "code": 6})),
    ):
        result = sender.send([{"id": 1}])
    assert result["sent"] == 0 and result["failed"] == 1
    assert result["status"] == "failed" and result["error"] == "hec_rejected"


def test_splunk_hec_malformed_or_codeless_response_is_not_sent():
    sender = SplunkHECSender("https://splunk.example", token="test-token")
    malformed = MagicMock()
    malformed.__enter__.return_value.read.return_value = b"not json"
    for response, error in ((malformed, None), (_http_response({"text": "Success"}), "invalid_hec_response")):
        with (
            patch("shadow313.v3.siem.siem.validate_http_url"),
            patch("shadow313.v3.siem.siem.urlreq.urlopen", return_value=response),
        ):
            result = sender.send([{"id": 1}])
        assert result["sent"] == 0 and result["failed"] == 1 and result["status"] == "failed"
        if error:
            assert result["error"] == error
