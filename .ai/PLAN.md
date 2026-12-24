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
- **STATUS:** DONE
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
- **STATUS:** DONE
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

---

## СПРИНТ 1 — MITRE ATT&CK маппинг и воспроизводимый CLI-бенчмарк (Cybersecurity / SRE)

### STEP_ID: S1-01 — Модуль маппинга угроз MITRE ATT&CK (`core/mitre.py`) и unit-тесты
- **STATUS:** DONE
- **ALLOWED_FILES:**
  - `core/mitre.py`
  - `tests/test_mitre.py`
- **SPEC:**
  - Создать `core/mitre.py` (`from __future__ import annotations`, только stdlib `dataclasses`):
    - `@dataclass(frozen=True) class MitreTechnique`: поля `technique_id: str`, `technique_name: str`, `tactic: str`.
    - Константа `MITRE_ATTACK_MAPPING: dict[str, MitreTechnique]`, покрывающая все 5 классов угроз из `core/detector.py`:
      - `"Auth / Brute-Force Pattern (401/403)"` → `MitreTechnique("T1110", "Brute Force", "Credential Access")`
      - `"HTTP 5xx + Latency Spike"` → `MitreTechnique("T1499.003", "Application Exhaustion Flood", "Impact")`
      - `"Server Error (HTTP 5xx)"` → `MitreTechnique("T1499.004", "Application or System Exploitation", "Impact")`
      - `"High Latency Spike (Z-Score)"` → `MitreTechnique("T1499", "Endpoint Denial of Service", "Impact")`
      - `"Multivariate Anomaly (Isolation Forest)"` → `MitreTechnique("T1190", "Exploit Public-Facing Application", "Initial Access")`
    - Константа `MITRE_NONE_PLACEHOLDER = "—"`.
    - `get_mitre_mapping(anomaly_reason: str) -> MitreTechnique | None`: возвращает `MitreTechnique` по ключу или `None` для `"Normal"` / пустых / неизвестных строк (устойчиво к пробелам по краям).
    - `format_mitre_label(anomaly_reason: str) -> str`: возвращает `f"{t.technique_id} · {t.technique_name} ({t.tactic})"` или `MITRE_NONE_PLACEHOLDER` (`"—"`).
    - `get_runbook_mitre_techniques(runbook_key: str) -> tuple[MitreTechnique, ...]`: для `"AUTH-01"` возвращает `(T1110,)`, для `"DB-01"` возвращает `(T1499.003, T1499.004, T1499)`, для неизвестного ключа — `()`.
  - Создать `tests/test_mitre.py`:
    - Проверка покрытия всех 5 классов аномалий и соответствия формата ID регулярному выражению `^T\d{4}(\.\d{3})?$`.
    - Проверка краевых случаев: `"Normal"`, `""`, `"Unknown Reason"` → `None` и `"—"`.
    - Проверка `format_mitre_label` и `get_runbook_mitre_techniques` (`"AUTH-01"`, `"DB-01"`, неизвестный ключ).
  - Никаких сетевых вызовов и внешних зависимостей.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Созданы только `core/mitre.py` и `tests/test_mitre.py`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest` с новыми тестами, `[PASS] smoke-import`).

---

### STEP_ID: S1-02 — Обогащение DataFrame полями MITRE ATT&CK в `core/detector.py` и smoke-check
- **STATUS:** DONE
- **ALLOWED_FILES:**
  - `core/detector.py`
  - `scripts/check_gate.py`
  - `tests/test_detector.py`
- **SPEC:**
  - В `core/detector.py`:
    - Импортировать `MITRE_NONE_PLACEHOLDER`, `get_mitre_mapping` из `core.mitre`.
    - В `AnomalyDetector.detect()` (включая edge-case `if df.empty:`) и `_classify()` гарантировать добавление 3 колонок: `mitre_id`, `mitre_technique`, `mitre_tactic` (строковые `object`-колонки; для `Normal` и неаномальных строк — `"—"`, для угроз — значения из `get_mitre_mapping`).
    - Маппинг выполнять векторизованно через `.map(...)` по `df["anomaly_reason"]` (без построчного `.apply()` в Python-цикле, чтобы сохранить скорость и низкое ОЗУ на 100 000 строк).
    - В `AnomalyDetector.get_summary_metrics()` добавить ключ `mitre_technique_counts: dict[str, int]` (счётчик аномалий по формату `f"{mitre_id} · {mitre_technique}"`, исключая `"—"`). Все существующие ключи (`total_records`, `anomaly_count`, `anomaly_rate_pct`, `avg_latency_ms`, `p95_latency_ms`, `error_rate_pct`, `top_anomaly_services`, `anomaly_reason_counts`) и их типы не менять.
    - Обновить docstring модуля и `detect_anomalies`.
  - В `scripts/check_gate.py` добавить `"core.mitre"` в `SMOKE_MODULES`.
  - В `tests/test_detector.py` (не изменяя и не ослабляя существующие тесты!) добавить тесты:
    - пустой DataFrame возвращает все 8 выходных колонок детектора, включая `mitre_id`, `mitre_technique`, `mitre_tactic`;
    - на `brute_force_401` все аномалии 401/403 имеют `mitre_id == "T1110"` и `mitre_tactic == "Credential Access"`, а строки `Normal` имеют `"—"`;
    - на `db_pool_leak_500` аномалии 5xx имеют `mitre_id` из `{"T1499.003", "T1499.004"}` и `mitre_tactic == "Impact"`;
    - `get_summary_metrics` возвращает непустой `mitre_technique_counts` для аномального датафрейма и `{}` для пустого.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены только `core/detector.py`, `scripts/check_gate.py`, `tests/test_detector.py`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest`, `[PASS] smoke-import` включает `core.mitre`).
  - Контракт Schema Lock (6 входных колонок) и анти-утечка `is_attack` не нарушены.

---

### STEP_ID: S1-03 — Интеграция MITRE ATT&CK в интерфейс и SRE-ранбуки (`app.py`)
- **STATUS:** DONE
- **ALLOWED_FILES:**
  - `app.py`
- **SPEC:**
  - Импортировать `get_runbook_mitre_techniques` из `core.mitre`.
  - **Tab 1 — Detected Anomaly Feed (~стр. 935–985):**
    - Добавить в `feed_table` колонки `"MITRE ATT&CK"` (`feed["mitre_id"].astype(str) + " · " + feed["mitre_technique"].astype(str)`) и `"MITRE Tactic"` (`feed["mitre_tactic"].astype(str)`), а также их `st.column_config.TextColumn`.
    - Расширить текстовый фильтр `search_query` на `mitre_id`, `mitre_technique` и `mitre_tactic`.
    - Кнопка экспорта CSV автоматически сохраняет новые колонки (так как экспортирует `feed`).
  - **Tab 3 — SRE Runbooks (~стр. 1148–1265):**
    - Вверху вкладки (когда `not df_anom_rb.empty`) добавить компактную сводку **MITRE ATT&CK Coverage** (`st.dataframe` со столбцами `Technique ID`, `Technique`, `Tactic`, `Events`, отсортировано по `Events DESC`, исключая `"—"`).
    - В заголовочную карточку `Runbook #AUTH-01` вывести теги MITRE ATT&CK из `get_runbook_mitre_techniques("AUTH-01")` (ID, название, тактика) с экранированием через `html.escape`.
    - В заголовочную карточку `Runbook #DB-01` вывести теги MITRE ATT&CK из `get_runbook_mitre_techniques("DB-01")` (ID, название, тактика) с экранированием через `html.escape`.
  - Строгий Air-Gapped: никаких внешних URL/запросов/CDN; использовать только существующий `PALETTE` и офлайн CSS.
  - Проверить соответствие правилам `ruff` (включая `C408` — литералы словарей `{...}`, без `dict(...)`).
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменён только `app.py`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest`, `[PASS] smoke-import` включая компиляцию `app.py`).

---

### STEP_ID: S1-04 — Профилирование в `core/evaluator.py`, CLI-бенчмарк `scripts/benchmark.py` (100k строк) и unit-тесты
- **STATUS:** DONE
- **ALLOWED_FILES:**
  - `core/evaluator.py`
  - `scripts/benchmark.py`
  - `tests/test_benchmark.py`
- **SPEC:**
  - **`core/evaluator.py`:**
    - Добавить замеры времени через `time.perf_counter()` непосредственно вокруг `parse_logs(blind_df)` (`parse_time_ms`) и `detector.detect(parsed_df)` (`detect_time_ms`), а также `total_time_ms` и `throughput_eps` (`round(n / (total_sec), 1)` с защитой от деления на ноль).
    - Добавить keyword-only параметр `measure_memory: bool = False` в `evaluate_detector()`. При `True`: замерять пик Python-памяти (`peak_memory_mb: float`, в MiB, округление до 2 знаков) через stdlib `tracemalloc` (если `tracemalloc.is_tracing()` было `False` — запускать и останавливать в `finally`; если уже был запущен — вызывать `reset_peak()` и не останавливать). При `False`: `peak_memory_mb = None`.
    - Все существующие ключи возвращаемого словаря (`scenario`, `num_records`, `actual_positives`, `attack_ratio`, `z_threshold`, `contamination`, `baseline_zscore`, `hybrid_logsentry`, `f1_delta`) и дефолты параметров сохранить без изменений.
    - Добавить функцию `format_benchmark_markdown(reports: Sequence[dict[str, Any]]) -> str`: генерирует готовую Markdown-таблицу для README со столбцами `Scenario | Records | Method | Precision | Recall | F1-Score | Parse (ms) | Detect (ms) | Peak RAM (MB)` (две строки на сценарий: `Baseline MAD Z-Score` и `Hybrid LogSentry`, форматирование чисел 4 знака для Precision/Recall/F1, 1 знак для ms, 2 знака для MB или `N/A` если `None`).
  - **`scripts/benchmark.py`:**
    - Кроссплатформенный CLI-скрипт (Windows/Linux, UTF-8 `reconfigure` через `contextlib.suppress(OSError, ValueError)`), использующий только stdlib (`argparse`, `contextlib`, `gc`, `json`, `pathlib`, `sys`) и `core.evaluator`.
    - Поддерживаемые аргументы `parse_args(argv: Sequence[str] | None = None)`:
      - `--records` (`int`, default `100_000`; валидация `>= 10`, иначе код возврата `2` / `ValueError`)
      - `--seed` (`int`, default `42`)
      - `--scenarios` (`nargs="+"`, default `["brute_force_401", "db_pool_leak_500", "mixed_storm"]`; валидация по допустимому множеству `{"normal", "brute_force_401", "db_pool_leak_500", "mixed_storm"}`)
      - `--z-threshold` (`float`, default `3.0`)
      - `--contamination` (`float`, default `0.15`)
      - `--attack-ratio` (`float`, default `0.15`)
      - `--output` (`Path | None`, default `None` — сохраняет готовый Markdown-отчёт в файл в UTF-8)
      - `--json` (`action="store_true"` — выводит JSON-отчёт вместо Markdown)
    - Перед каждым сценарием вызывает `gc.collect()` для чистоты замера `peak_memory_mb`.
    - Функция `main(argv: Sequence[str] | None = None) -> int` возвращает `0` при успехе.
  - **`tests/test_benchmark.py`:**
    - Тест воспроизводимости: два запуска `evaluate_detector(scenario="mixed_storm", num_records=300, seed=42)` дают идентичные Precision/Recall/F1.
    - Тест телеметрии: проверка типов и границ `parse_time_ms >= 0`, `detect_time_ms >= 0`, `total_time_ms >= 0`, `throughput_eps > 0`, `peak_memory_mb is None` при `measure_memory=False` и `peak_memory_mb > 0` при `measure_memory=True`.
    - Тест `format_benchmark_markdown()`: проверяет заголовки таблицы, наличие обеих строк (`Baseline MAD Z-Score` и `Hybrid LogSentry`), форматирование при `peak_memory_mb=None` и при числовом значении.
    - Тест CLI `scripts.benchmark.main`: прогон с `["--records", "200", "--seed", "42", "--scenarios", "mixed_storm"]` в Markdown и `--json` режимах + `--output` во временный файл `tmp_path` + ошибка на `--records 5`.
  - **Контрольный прогон на 100 000 строк:** после прохождения `check_gate.py` выполнить `python scripts/benchmark.py --records 100000 --seed 42` и приложить итоговую Markdown-таблицу в запись `.ai/EXECUTION_LOG.md` (файл README на этом шаге не редактировать).
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены/созданы только `core/evaluator.py`, `scripts/benchmark.py`, `tests/test_benchmark.py`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest`, `[PASS] smoke-import`).
  - `python scripts/benchmark.py --records 100000 --seed 42` завершается с кодом 0 и выводит готовую Markdown-таблицу с метриками, временем парсинга/детекции и пиковым ОЗУ.

---

## Закрытие Спринта 1 — Документация и чистка контекста

### STEP_ID: D1-01 — Обновление `README.md` (MITRE ATT&CK, 100k бенчмарк, сравнение с ELK/Splunk) и архивация журнала
- **STATUS:** DONE
- **ALLOWED_FILES:**
  - `README.md`
  - `.ai/ARCHIVE_LOG.md`
  - `.ai/EXECUTION_LOG.md`
- **SPEC:**
  - **1. Обновление `README.md` (в едином английском стиле существующего README, без битых якорей и без правок кода):**
    - Обновить **Table of Contents**, добавив ссылки на новые/обновлённые разделы (MITRE ATT&CK Threat Mapping, Comparison: LogSentry vs ELK Stack vs Splunk).
    - **Раздел MITRE ATT&CK Threat Mapping:** добавить таблицу маппинга всех 5 классов угроз из `core/mitre.py` (`T1110` — Brute Force / Credential Access; `T1499.003` — Application Exhaustion Flood / Impact; `T1499.004` — Application or System Exploitation / Impact; `T1499` — Endpoint Denial of Service / Impact; `T1190` — Exploit Public-Facing Application / Initial Access), упомянуть интеграцию в Detected Anomaly Feed, таблицу MITRE ATT&CK Coverage и SRE Runbooks (`#AUTH-01`, `#DB-01`). Также обновить таблицу обогащённых колонок в `Detection Model Details` (добавить `mitre_id`, `mitre_technique`, `mitre_tactic` — итого 8 колонок после детекции) и `Project Structure` (`core/mitre.py`, `scripts/benchmark.py`, `tests/test_mitre.py`, `tests/test_benchmark.py`).
    - **Раздел ML Benchmark (Baseline vs Hybrid):** заменить прежнюю таблицу (1 000 строк) на актуальную Markdown-таблицу реального прогона на **100 000 строк** (`seed=42`, `z_threshold=3.0`, `contamination=0.15`, `attack_ratio=0.15`):
      - `brute_force_401`: Baseline F1 `0.0000` vs Hybrid F1 `0.9457` (Precision `0.8970`, Recall `1.0000`), Parse `57.4 ms`, Detect `5004.7 ms`, Peak RAM `39.11 MB`;
      - `db_pool_leak_500`: Baseline F1 `0.9683` vs Hybrid F1 `0.9521` (Precision `0.9086`, Recall `1.0000`), Parse `57.3 ms`, Detect `5080.8 ms`, Peak RAM `40.57 MB`;
      - `mixed_storm`: Baseline F1 `0.6341` vs Hybrid F1 `0.9604` (Precision `0.9279`, Recall `0.9953`), Parse `55.6 ms`, Detect `4936.2 ms`, Peak RAM `38.88 MB`.
      - Указать точную команду воспроизведения: `python scripts/benchmark.py` (с параметрами по умолчанию `--records 100000 --seed 42`, плюс пример `--output` / `--json`).
      - Добавить честную сноску: `Parse (ms)`, `Detect (ms)` и `Peak RAM (MB)` отражают полный прогон пайплайна (`parse_logs` + `AnomalyDetector.detect`), из которого извлекаются прогнозы обеих моделей; `Peak RAM (MB)` — пик Python-аллокаций по `tracemalloc`.
      - Обновить **Engineering Takeaway**: подчеркнуть выигрыш **`+0.3263` F1** на `mixed_storm` (`0.6341` → `0.9604`), детекцию `brute_force_401` (`F1 = 0.9457` против `0.0000` у baseline) и низкое потребление памяти (`~39–41 MB` peak Python RAM при ~5 s на 100 000 событий).
    - **Честная таблица сравнения `LogSentry vs ELK Stack vs Splunk`:**
      - Явно признать превосходство ELK Stack и Splunk в горизонтальном масштабировании, кластеризации, распределённой индексации/хранении терабайтов и enterprise-экосистеме SIEM.
      - Чётко показать сильные стороны LogSentry: строгая Air-Gapped автономность (0 байт наружу), `$0` лицензий (MIT, без платных подписок и ограничений по объёму/суткам), запуск за 1 команду (`docker-compose up --build` или `START_LOGSENTRY.bat`), встроенный гибридный ML + MITRE ATT&CK + DuckDB SQL без JVM/кластерного администрирования, минимальный footprint (~40 MB RAM на 100k событий).
  - **2. Архивация журнала выполнения (`.ai/EXECUTION_LOG.md` → `.ai/ARCHIVE_LOG.md`):**
    - Создать `.ai/ARCHIVE_LOG.md` с кратким заголовком архива (Шаг 0 `S0-01`–`S0-03` и Спринт 1 `S1-01`–`S1-04`) и перенести туда дословно все закрытые записи из `.ai/EXECUTION_LOG.md` без потери данных.
    - Очистить `.ai/EXECUTION_LOG.md`, оставив заголовок, форматы записей Hydrogen/Neon и раздел `## Записи спринта`, после чего дописать в конец `.ai/EXECUTION_LOG.md` запись о выполнении `D1-01` (`READY_FOR_REVIEW`).
  - Код приложения, тесты и `requirements.txt` не трогать.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены/созданы только `README.md`, `.ai/ARCHIVE_LOG.md`, `.ai/EXECUTION_LOG.md` (плюс статус в `.ai/PLAN.md`).
  - В `README.md` присутствуют: раздел MITRE ATT&CK (5 техник), точная таблица бенчмарка на 100 000 строк (`seed=42`) с командой `python scripts/benchmark.py`, честной сноской и разбором, а также сбалансированная таблица сравнения LogSentry vs ELK Stack vs Splunk.
  - Все прошлые записи Шага 0 и Спринта 1 целиком сохранены в `.ai/ARCHIVE_LOG.md`, а `.ai/EXECUTION_LOG.md` очищен под Спринт 2 (содержит только шаблон и текущую запись `D1-01`).
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest: 30 passed`, `[PASS] smoke-import`).
