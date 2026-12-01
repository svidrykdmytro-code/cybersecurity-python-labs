# Лабораторна робота №4 — NVD Web API та pytest

Консольна утиліта шукає запис CVE у NVD CVE API 2.0 (або читає локальну
відповідь), вибирає оцінку CVSS v3.1, застосовує правило варіанта та виводить
JSON-звіт.

**Варіант 3** — відсутність потрібних попередніх привілеїв:
`score >= 7.0` і `cvssData.privilegesRequired == "NONE"` у тій самій вибраній оцінці.
Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER = 3`).

## Встановлення

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt  # requests, pytest, ruff
```

Потрібен Python 3.12 або новіший. Усі команди виконуються з кореня репозиторію.

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один ручний запит до NVD:

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Необов'язковий ключ NVD передається через змінну середовища `NVD_API_KEY`
(у заголовку `apiKey`, не в URL). Ключ не зберігайте у файлах проєкту.

## Коди завершення

| Код | Значення |
|-----|----------|
| 0 | Звіт сформовано (включно з `not_found` та `insufficient_data`) |
| 1 | Помилка мережі, HTTP, читання файла, JSON або структури даних |
| 2 | Неправильні аргументи або номер варіанта |

## Формат звіту

Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`,
`score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`,
`decision`.

Стани `decision` (у порядку застосування): `not_found`, `rejected`,
`insufficient_data`, `review`, `other`. Стани `other` та `insufficient_data` не
означають, що вразливість безпечна.

Вибір оцінки: перший елемент `cvssMetricV31` з `type="Primary"`, інакше перший
елемент списку.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` вимикає
`requests.sessions.Session.request` і видаляє `NVD_API_KEY` перед кожним тестом.
