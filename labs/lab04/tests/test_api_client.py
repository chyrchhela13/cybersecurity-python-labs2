from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE_ID = "CVE-2099-10001"


@pytest.mark.parametrize(
    "key, expected",
    [
        (None, {"Accept": "application/json"}),
        ("", {"Accept": "application/json"}),
        ("   ", {"Accept": "application/json"}),
        (
            " fake-key ",
            {"Accept": "application/json", "apiKey": "fake-key"},
        ),
    ],
)
def test_headers(monkeypatch, key, expected):
    if key is not None:
        monkeypatch.setenv("NVD_API_KEY", key)

    assert api_client.build_headers() == expected


def test_successful_request(monkeypatch, payload):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE_ID) == payload

    fake_get.assert_called_once_with(
        api_client.NVD_URL,
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.Timeout(),
        requests.exceptions.ConnectionError(),
    ],
)
def test_network_errors(monkeypatch, error):
    fake_get = Mock(side_effect=error)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NvdError):
        api_client.fetch_response(CVE_ID)


def test_http_error(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 500
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=response
    )
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(api_client.NvdError, match="500"):
        api_client.fetch_response(CVE_ID)

    response.json.assert_not_called()


def test_invalid_json(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(api_client.NvdError, match="JSON"):
        api_client.fetch_response(CVE_ID)


def test_redirect_is_not_accepted(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 302
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=response),
    )

    with pytest.raises(api_client.NvdError, match="302"):
        api_client.fetch_response(CVE_ID)
