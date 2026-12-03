import json
from unittest.mock import Mock

import pytest

from labs.lab04 import api_client
from labs.lab04 import main as cli

CVE_ID = "CVE-2099-10001"


def test_local_run_without_network(tmp_path, payload, monkeypatch, capsys):
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    fake_fetch = Mock(side_effect=AssertionError("Зайвий HTTP-запит."))
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)

    result = cli.main(["--cve", CVE_ID, "--input", str(path)])
    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert result == 0
    assert captured.err == ""
    assert report["variant"] == 6
    assert report["decision"] == "review"
    fake_fetch.assert_not_called()


def test_api_run_with_mock(payload, monkeypatch, capsys):
    fake_fetch = Mock(return_value=payload)
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)

    assert cli.main(["--cve", CVE_ID]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "review"
    fake_fetch.assert_called_once_with(CVE_ID)


@pytest.mark.parametrize("content", [None, b"{", b"\xff"])
def test_local_file_errors(tmp_path, content, capsys):
    path = tmp_path / "bad.json"

    if content is not None:
        path.write_bytes(content)

    assert cli.main(["--cve", CVE_ID, "--input", str(path)]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err


def test_api_error(monkeypatch, capsys):
    fake_fetch = Mock(side_effect=api_client.NvdError("Помилка NVD."))
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)

    assert cli.main(["--cve", CVE_ID]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Помилка NVD" in captured.err


@pytest.mark.parametrize("value", [True, 0, 16, "6"])
def test_invalid_variant(monkeypatch, capsys, value):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", value)

    assert cli.main(["--cve", CVE_ID]) == 2
    assert capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "wrong"],
        ["--cve", "cve-2021-44228"],
    ],
)
def test_invalid_arguments(argv):
    with pytest.raises(SystemExit) as error:
        cli.main(argv)

    assert error.value.code == 2


def test_invalid_response_data(monkeypatch, capsys):
    monkeypatch.setattr(
        cli.api_client,
        "fetch_response",
        Mock(return_value=[]),
    )

    assert cli.main(["--cve", CVE_ID]) == 1
    assert "Помилка даних" in capsys.readouterr().err
