# LogSentry — План разработки (.ai/PLAN.md)

## Легенда статусов
- `PENDING` — шаг спроектирован Архитектором (Neon) и ожидает взятия в работу Исполнителем (Hydrogen).
- `IN_PROGRESS` — шаг в работе у Исполнителя (Hydrogen) или возвращён на доработку после `VERDICT: REJECTED`.
- `DONE` — шаг проверен Архитектором (`VERDICT: APPROVED`) и готов/зафиксирован в git.
- `BLOCKED` — выполнение остановлено (двойной сбой `GATE_CMD` или необходимость выхода за пределы `ALLOWED_FILES`); требуется вмешательство Архитектора.

## Формат шага (обязательные поля)
```markdown
### STEP_ID: S1-01 — <Краткое название>
- **STATUS:** PENDING
- **ALLOWED_FILES:**
  - `path/to/file.py`
- **SPEC:**
  - Сигнатуры, типы, краевые случаи и требования к тестам.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Проверяемые условия завершения шага.
```

---

## Активный спринт

### ШАГ 0 — Довести `python scripts/check_gate.py` до 100% зелёного статуса (ruff 0.17.8: 52 ошибки)

**Базовая статистика (`python -m ruff check --statistics`):**

| Кол-во | Код | Описание | Автофикс | Где |
|---:|---|---|---|---|
| 20 | UP045 | `Optional[X]` → `X \| None` | safe | `core/parser.py`(9), `generator/log_generator.py`(6), `core/evaluator.py`(4), `core/database.py`(1) |
| 14 | C408 | `dict(...)` → литерал `{}` | unsafe | `app.py` (478–501, 874–899, 1250–1251) |
| 7 | BLE001 | голый `except Exception` | нет | `core/database.py`(2), `core/parser.py`(1), `scripts/check_gate.py`(3) |
| 3 | S110 | `try/except/pass` | нет | `core/database.py`(2), `scripts/check_gate.py`(1) |
| 3 | I001 | несортированные импорты | safe | `app.py`, `core/database.py`, `generator/log_generator.py` |
| 2 | FLY002 | `"\n".join([...])` → f-string | нет | `tests/test_parser.py` (23, 40) |
| 1 | UP035 | `typing.Sequence` → `collections.abc` | safe | `core/evaluator.py` |
| 1 | F811 | **дубликат метода** `get_summary_metrics` | нет | `core/detector.py` (84 и 279) |
| 1 | RUF046 | лишний `int(round(...))` | нет | `generator/log_generator.py:196` |

Итого: 24 safe-фикса (UP045+I001+UP035), 28 ручных.

**Решение по конфигурации:** ошибок E501/длины строк НЕТ, поэтому ослаблять правила через `[tool.ruff]` не нужно — исправляем код. Набор правил (UP, C4, BLE, S110, I, FLY, F, RUF046) соответствует встроенному набору `ruff 0.17.8`, однако на других версиях ruff и в CI дефолты могут отличаться. Поэтому в рамках **S0-03** фиксируем точный набор правил в `pyproject.toml` (`target-version = "py311"`, `line-length = 88`), чтобы гейт работал воспроизводимо на любой машине и в CI. Заглушать правила или ставить `# noqa` для массового скрытия запрещено.

**Заметка по F811:** в `core/detector.py` второй `get_summary_metrics` (стр. 279, ключи `total_records`, `anomaly_rate_pct`, ...) перекрывает первый (стр. 84, ключи `total_events`, `error_rate_5xx`, ...). Фактически работает только второй; первый — мёртвый код. Это единственная ошибка с риском изменения поведения.

---

### STEP_ID: S0-01 — Безопасные автофиксы ruff (UP045, I001, UP035)
- **STATUS:** DONE
- **ALLOWED_FILES:**
  - `app.py`
  - `core/database.py`
  - `core/evaluator.py`
  - `core/parser.py`
  - `generator/log_generator.py`
- **SPEC:**
  - Исключение из лимита «1–3 файла»: дифф полностью механический (генерируется ruff), ~30 однострочных замен.
  - Выполнить РОВНО: `python -m ruff check --fix --select I001,UP045,UP035 app.py core generator`. Флаг `--unsafe-fixes` ЗАПРЕЩЁН. Ручные правки кода на этом шаге запрещены.
  - Во всех затронутых модулях уже есть `from __future__ import annotations`, поэтому `X | None` безопасно для рантайма.
  - После фикса убедиться, что не осталось неиспользуемых импортов `Optional` (если ruff их не убрал — удалить только эту строку импорта вручную).
  - Контроль: `git diff --stat` не должен затрагивать файлы вне `ALLOWED_FILES`; в диффе только смена аннотаций и порядок/состав импортов.
  - Тесты не менять.
- **GATE_CMD:** `python -m pytest -q`
  _(осознанное исключение из шаблона: полный `check_gate.py` на этом шаге ещё вернёт код 1 из-за 28 ручных ошибок ruff; без исключения сработал бы СТОП-КРАН. Дополнительно обязателен прогон `python -m ruff check --statistics` для отчёта.)_
- **DONE_CRITERIA:**
  - `python -m pytest -q` → код 0, `12 passed`.
  - `python -m ruff check --statistics` → ровно 28 ошибок: C408=14, BLE001=7, S110=3, FLY002=2, F811=1, RUF046=1; кодов UP045, UP035, I001 не осталось.
  - Изменены только файлы из `ALLOWED_FILES`; никаких `--unsafe-fixes`, `# noqa`, правок тестов.

---

### STEP_ID: S0-02 — Ручное исправление оставшихся 28 ошибок ruff
- **STATUS:** PENDING (стартует только после `VERDICT: APPROVED` по S0-01)
- **ALLOWED_FILES:**
  - `app.py`
  - `core/database.py`
  - `core/detector.py`
  - `core/parser.py`
  - `generator/log_generator.py`
  - `scripts/check_gate.py`
  - `tests/test_parser.py`
  - _(исключение согласовано пользователем: лимит «1–3 файла / ~150 строк diff» на этот технический шаг снят; дробить шаг не нужно.)_
- **SPEC:**
  - **C408 (14, `app.py`):** заменить `dict(k=v, ...)` на литерал `{"k": v, ...}` вручную, без `--unsafe-fixes`. Ключи и значения идентичны. Особо следить за ключами, не являющимися валидными идентификаторами, и за kwargs-распаковкой в `**dict(...)` вызовах Plotly (`font=dict(...)` → `font={...}`).
  - **F811 (1, `core/detector.py`):** удалить ПЕРВОЕ, перекрытое определение `AnomalyDetector.get_summary_metrics` (стр. ~84–118, ключи `total_events`/`error_rate_5xx`/...). Второе определение (стр. ~279) оставить без изменений. Перед удалением обязателен grep по `app.py`/`tests/`: убедиться, что используются только ключи второго варианта; иначе шаг → `BLOCKED` с описанием. Диагностический тест не нужен: поведение рантайма не меняется (первое определение уже мертво), но Hydrogen обязан подтвердить это `git grep get_summary_metrics`.
  - **BLE001 / S110 (`core/database.py`, `core/parser.py`):** сузить `except Exception` до конкретных типов: DuckDB-ошибки → `duckdb.Error`; в `parser.py:286` определить реально возможные исключения (`ValueError`, `TypeError`, `json.JSONDecodeError`, `UnicodeDecodeError` и т.п.) по коду в try-блоке. Для `pass` в `close()`/`register()` либо сузить тип и оставить осмысленный комментарий-обоснование, либо заменить на `contextlib.suppress(duckdb.Error)`. Контракт `execute_query`: при невалидном SQL по-прежнему возвращается `(empty_df, elapsed, error_message)`; `close()` идемпотентен и не бросает.
  - **BLE001 / S110 (`scripts/check_gate.py`):** `stream.reconfigure(...)` → `except (OSError, ValueError)` (через `contextlib.suppress` либо явный `pass` с узким типом). В `check_smoke_imports` (стр. 112, 122) широкий перехват ОБОСНОВАН (smoke-check должен поймать любое исключение при импорте/компиляции): оставить `except Exception` с точечным `# noqa: BLE001 - smoke-check must report any import/compile failure` на обеих строках. Это единственное допустимое использование `noqa` на весь Шаг 0 (2 вхождения).
  - **FLY002 (2, `tests/test_parser.py:23,40`):** переписать `"\n".join([...])` в эквивалентную f-string/конкатенацию строк. Строка-результат должна остаться ПОБАЙТОВО идентичной (Hydrogen проверяет разовым сравнением старого и нового значения). Ассерты не менять, тесты не удалять и не ослаблять.
  - **RUF046 (1, `generator/log_generator.py:196`):** `int(round(self.num_records * ratio))` → `round(self.num_records * ratio)`. Результат `round(float)` с одним аргументом — `int`, поведение идентично.
  - Новых зависимостей и импортов вне стандартной библиотеки не добавлять. Сигнатуры публичных функций не менять.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - `python scripts/check_gate.py` → код возврата 0, вывод: `[PASS] ruff` (а не `[WARN]`), `[PASS] pytest: 12 passed`, `[PASS] smoke-import`.
  - `python -m ruff check .` → `All checks passed!`.
  - Нет `--unsafe-fixes`; единственные `# noqa` — два обоснованных `BLE001` в `check_gate.py` (smoke-check); в `tests/` изменены только 2 строки с `join`.
  - Файлы вне `ALLOWED_FILES` не изменены, число тестов не уменьшилось.

---

### STEP_ID: S0-03 — Зафиксировать правила ruff в `pyproject.toml`
- **STATUS:** PENDING (стартует только после `VERDICT: APPROVED` по S0-02)
- **ALLOWED_FILES:**
  - `pyproject.toml`
- **SPEC:**
  - Создать файл `pyproject.toml` в корне репозитория с секциями `[tool.ruff]` и `[tool.ruff.lint]`, фиксирующими актуальный набор правил (выверен под Python 3.11 из `Dockerfile`/CI и 1-в-1 совпадает с базовым профилем проверок Шага 0 без ложных срабатываний `RUF001` на кириллицу/символы):
    ```toml
    [tool.ruff]
    target-version = "py311"
    line-length = 88
    respect-gitignore = true
    extend-exclude = [".ai", ".agent"]

    [tool.ruff.lint]
    select = [
        "E4",
        "E7",
        "E9",
        "F",
        "I",
        "UP",
        "B",
        "C4",
        "BLE",
        "S110",
        "FLY",
        "RUF046",
    ]
    ```
  - Не добавлять секции `[project]` / `[build-system]` и не менять `requirements.txt` (установка пакета через PEP 517 не входит в задачу).
  - Не ослаблять правила и не добавлять `ignore` / `per-file-ignores`.
  - Проверить, что `python -m ruff check . --show-settings` подхватывает именно локальный `pyproject.toml`.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Создан только `pyproject.toml` в точном соответствии со `SPEC`.
  - `python -m ruff check .` → `All checks passed!`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest: 12 passed`, `[PASS] smoke-import`).
  - Код приложения и тесты не изменены.
