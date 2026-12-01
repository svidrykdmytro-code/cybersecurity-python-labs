"""Консольна утиліта перегляду запису CVE з NVD за правилом варіанта.

Приклади запуску з кореня репозиторію:
    python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2

_FAILED = object()


def load_response(path: Path) -> Any:
    """Прочитати локальну відповідь NVD з UTF-8 JSON-файла."""
    return json.loads(path.read_text(encoding="utf-8"))


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD і застосування правила варіанта.",
    )
    parser.add_argument(
        "--cve", required=True, help="ідентифікатор, наприклад CVE-2021-44228"
    )
    parser.add_argument("--input", type=Path, help="локальний JSON-файл відповіді NVD")
    return parser


def _variant_is_valid(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 15


def _get_payload(cve_id: str, input_path: Path | None) -> Any:
    """Отримати відповідь із файла або мережі; у разі помилки повернути _FAILED."""
    if input_path is not None:
        try:
            return load_response(input_path)
        except FileNotFoundError:
            _error(f"файл не знайдено: {input_path}")
        except UnicodeDecodeError:
            _error(f"файл не є текстом UTF-8: {input_path}")
        except json.JSONDecodeError as exc:
            _error(
                f"некоректний JSON у файлі (рядок {exc.lineno}, стовпець {exc.colno})"
            )
        except OSError as exc:
            _error(f"не вдалося прочитати файл ({type(exc).__name__})")
        return _FAILED

    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.Timeout:
        _error("перевищено час очікування відповіді NVD")
    except requests.exceptions.ConnectionError:
        _error("не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомо"
        _error(f"NVD повернув HTTP-помилку, статус {status}")
    except api_client.UnexpectedStatusError as exc:
        _error(
            f"неочікуваний HTTP-статус {exc.status_code} (перенаправлення не приймаються)"
        )
    except requests.exceptions.JSONDecodeError:
        _error("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException as exc:
        _error(f"помилка HTTP-запиту ({type(exc).__name__})")
    return _FAILED


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту й повернути код завершення 0, 1 або 2."""
    if not _variant_is_valid(VARIANT_NUMBER):
        _error("VARIANT_NUMBER у shared/student.py має бути цілим числом від 1 до 15")
        return EXIT_USAGE_ERROR

    args = _build_parser().parse_args(argv)
    if not CVE_PATTERN.fullmatch(args.cve):
        _error("ідентифікатор має формат CVE-РРРР-NNNN (наприклад, CVE-2021-44228)")
        return EXIT_USAGE_ERROR

    payload = _get_payload(args.cve, args.input)
    if payload is _FAILED:
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        _error(f"некоректні дані відповіді: {exc}")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
