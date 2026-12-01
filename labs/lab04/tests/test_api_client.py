"""Тести HTTP-клієнта з підміною requests.get."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EMPTY = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}


def make_response(status_code=200, payload=None):
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = EMPTY if payload is None else payload
    return response


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
def test_headers_blank_key_ignored(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key_stripped(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }


def test_fetch_uses_expected_request(monkeypatch):
    response = make_response()
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == EMPTY
    fake_get.assert_called_once_with(
        URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_passes_key_in_header_not_url(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key")
    fake_get = Mock(return_value=make_response())
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_response("CVE-2021-44228")
    _, kwargs = fake_get.call_args
    assert fake_get.call_args.args == (URL,)
    assert kwargs["headers"]["apiKey"] == "fake-key"
    assert kwargs["params"] == {"cveId": "CVE-2021-44228"}
    assert "Authorization" not in kwargs["headers"]


@pytest.mark.parametrize("status", [404, 500, 503])
def test_fetch_http_error_propagates(monkeypatch, status):
    response = make_response(status_code=status)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        f"{status} Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.HTTPError) as error:
        api_client.fetch_response("CVE-2099-10001")
    assert error.value.response.status_code == status
    response.json.assert_not_called()


@pytest.mark.parametrize(
    "exception",
    [
        requests.exceptions.ConnectTimeout,
        requests.exceptions.ReadTimeout,
        requests.ConnectionError,
    ],
)
def test_fetch_network_errors_propagate(monkeypatch, exception):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=exception("boom")))
    with pytest.raises(exception):
        api_client.fetch_response("CVE-2099-10001")


@pytest.mark.parametrize("status", [204, 301, 302])
def test_fetch_unexpected_status(monkeypatch, status):
    response = make_response(status_code=status)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.UnexpectedStatusError) as error:
        api_client.fetch_response("CVE-2099-10001")
    assert error.value.status_code == status
    response.json.assert_not_called()


def test_fetch_invalid_json(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")


def test_real_network_is_blocked():
    with pytest.raises(AttributeError):
        requests.get(URL, timeout=1)
