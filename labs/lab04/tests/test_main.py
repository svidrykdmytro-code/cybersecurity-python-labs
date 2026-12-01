"""Інтеграційні тести командного інтерфейсу."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import main as cli
from labs.lab04.tests.helpers import SAMPLE_CVE, SAMPLE_PATH


@pytest.fixture
def no_network(monkeypatch):
    """Будь-яке звернення до клієнта NVD завершує тест помилкою."""
    fake = Mock(side_effect=AssertionError("мережевий запит не очікувався"))
    monkeypatch.setattr(cli.api_client, "fetch_response", fake)
    return fake


def test_local_run_builds_report_without_network(capsys, no_network):
    code = cli.main(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)])
    out, err = capsys.readouterr()

    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["variant"] == 3
    assert report["observed"] == "NONE"
    assert report["decision"] == "review"
    no_network.assert_not_called()


def test_output_keeps_non_ascii(capsys, tmp_path, payload, no_network):
    payload["vulnerabilities"][0]["cve"]["descriptions"] = [
        {"lang": "en", "value": "Тест ü"}
    ]
    path = tmp_path / "nvd.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    assert cli.main(["--cve", SAMPLE_CVE, "--input", str(path)]) == 0
    out, _ = capsys.readouterr()
    assert "Тест ü" in out


def test_not_found_file_report_exit_0(capsys, tmp_path, no_network):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert cli.main(["--cve", SAMPLE_CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_invalid_json_file(capsys, tmp_path, no_network):
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")
    code = cli.main(["--cve", SAMPLE_CVE, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "некоректний JSON" in err
    assert "Traceback" not in err


def test_missing_file(capsys, tmp_path, no_network):
    code = cli.main(["--cve", SAMPLE_CVE, "--input", str(tmp_path / "absent.json")])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "файл не знайдено" in err


def test_structure_error_exit_1(capsys, tmp_path, no_network):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": "none"}', encoding="utf-8")
    code = cli.main(["--cve", SAMPLE_CVE, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "некоректні дані" in err


def test_cve_id_mismatch_exit_1(capsys, no_network):
    code = cli.main(["--cve", "CVE-2099-10002", "--input", str(SAMPLE_PATH)])
    assert code == 1
    assert "не збігається" in capsys.readouterr().err


@pytest.mark.parametrize(
    "cve", ["cve-2021-44228", "CVE-21-44228", "CVE-2021-123", " CVE-2021-44228"]
)
def test_invalid_cve_format_exit_2(capsys, cve, no_network):
    assert cli.main(["--cve", cve]) == 2
    assert "формат" in capsys.readouterr().err


def test_missing_cve_argument_exit_2(capsys):
    with pytest.raises(SystemExit) as error:
        cli.main([])
    assert error.value.code == 2
    assert "--cve" in capsys.readouterr().err


@pytest.mark.parametrize("variant", [0, 16, True, "3"])
def test_invalid_variant_exit_2(monkeypatch, capsys, variant, no_network):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)
    assert cli.main(["--cve", SAMPLE_CVE, "--input", str(SAMPLE_PATH)]) == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err


def test_network_mode_calls_client(monkeypatch, capsys, payload):
    fake = Mock(return_value=payload)
    monkeypatch.setattr(cli.api_client, "fetch_response", fake)
    assert cli.main(["--cve", SAMPLE_CVE]) == 0
    fake.assert_called_once_with(SAMPLE_CVE)
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError(f"{status} secret body", response=response)


@pytest.mark.parametrize(
    "exception, message",
    [
        (requests.exceptions.ReadTimeout("details"), "час очікування"),
        (requests.exceptions.ConnectionError("details"), "з'єднатися"),
        (http_error(404), "статус 404"),
        (http_error(503), "статус 503"),
        (requests.exceptions.JSONDecodeError("Invalid", "{", 1), "не є коректним JSON"),
    ],
)
def test_network_errors_exit_1(monkeypatch, capsys, exception, message):
    monkeypatch.setenv("NVD_API_KEY", "fake-secret-key")
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=exception))
    code = cli.main(["--cve", SAMPLE_CVE])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert message in err
    assert "fake-secret-key" not in err
    assert "secret body" not in err
    assert "details" not in err


def test_unexpected_status_exit_1(monkeypatch, capsys):
    error = cli.api_client.UnexpectedStatusError(302)
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))
    assert cli.main(["--cve", SAMPLE_CVE]) == 1
    assert "302" in capsys.readouterr().err


def test_network_client_with_mocked_requests(monkeypatch, capsys):
    """Повний ланцюжок: CLI -> справжній fetch_response -> двійник requests.get."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = {"vulnerabilities": []}
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(cli.api_client.requests, "get", fake_get)

    assert cli.main(["--cve", "CVE-2021-44228"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"
    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)
