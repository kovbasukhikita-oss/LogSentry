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

---

## СПРИНТ 2 — LogSentry v2.0 (Автономный программный комплекс)

**Режим исполнения Спринта 2 (Claude):** лимит «1–3 файла / 150 строк» снят — работа разбита на 4 архитектурно цельных этапа (`M2-01`..`M2-04`). Все жёсткие инварианты сохраняются: строгие границы `ALLOWED_FILES`, запрет ослабления/удаления тестов, строгий Air-Gapped по умолчанию, `GATE_CMD = python scripts/check_gate.py` (exit 0) и отчёт в `.ai/EXECUTION_LOG.md`.

**Архитектурное решение по Drain:** реализуем собственный легковесный pure-Python модуль `core/drain.py` (классический алгоритм Drain с префиксным деревом фиксированной глубины и предмаскированием) без установки `drain3` — это сохраняет нулевой рост `requirements.txt`, строгую Air-Gapped переносимость (Windows/Linux/Docker, Python 3.11–3.14) и полный контроль над кэшированием на 100k+ строках.

---

### STEP_ID: M2-01 — Оптимизация ML-ядра (`core/detector.py`)
- **STATUS:** PENDING
- **ALLOWED_FILES:**
  - `core/detector.py`
  - `tests/test_detector.py`
- **SPEC:**
  - **Диагностика узких мест (подтверждено профилированием 100k строк, v1 = ~5000 ms под `tracemalloc` / ~2780 ms без него):**
    1. Двойной скоринг в `_isolation_forest`: вызываются и `iso.predict(features)`, и `iso.decision_function(features)`, хотя `predict` эквивалентен `np.where(raw_scores < 0, -1, 1)`.
    2. `IsolationForest(..., n_estimators=200, n_jobs=-1)` создаёт оверхед пула потоков и прогоняет `fit()` на всех 100k строках в `float64` (вместо `float32`).
    3. `_classify()` (~777 ms) повторно считает `_rolling_auth_stats(df)` и делает 3 отдельных `Series.map()` по 100k object-строкам вместо индексного маппинга через предсобранные numpy-таблицы классов `0..5`.
    4. `_rolling_error_rate` / `_rolling_auth_stats` используют `pd.Series.rolling(10)` вместо векторизованного `np.cumsum` (O(n) без pandas-обёрток).
  - **Требуемые оптимизации в `core/detector.py`:**
    - Исключить двойной вызов скоринга: считать `raw_scores = iso.decision_function(features)` один раз, а `preds = np.where(raw_scores < 0.0, -1, 1).astype(np.int64)`.
    - Передавать матрицу признаков в `np.float32` (сокращает ОЗУ вдвое и убирает скрытое приведение внутри sklearn).
    - Использовать `n_jobs=1` (проверено: быстрее и экономичнее по RAM при `max_samples=64`), оптимизировать число деревьев и/или детерминированную подвыборку для `fit()` при `n > 10_000` (фиксированный `np.random.default_rng(42)`), при этом скоринг `decision_function()` всегда выполняется на всех `n` строках.
    - Вычислять `rolling_auth_count`, `rolling_auth_rate` и `rolling_error_rate` векторизованно через `np.cumsum` один раз за вызов `detect()` и передавать `rolling_auth_count` в `_classify()` без повторного расчёта.
    - В `_classify()` классифицировать строки целочисленными кодами `0..5` через numpy-маски и заполнять `anomaly_reason`, `mitre_id`, `mitre_technique`, `mitre_tactic` прямым индексированием предсобранных массивов (`_REASON_LUT[codes]`, `_MITRE_ID_LUT[codes]`, `_MITRE_NAME_LUT[codes]`, `_MITRE_TACTIC_LUT[codes]`), сохраняя `object` dtype и 100% совместимость значений.
    - В `_compute_z_scores()` оптимизировать группировку по `service` через `pd.factorize` / предвычисленные индексы (избежать многократного сканирования строкового массива), сохранив математику MAD/mean-std fallback и односторонность `max(0.0, z)`.
    - Не менять сигнатуры публичных методов (`AnomalyDetector`, `detect`, `get_summary_metrics`, `detect_anomalies`, `evaluate_detector`) и имена 8 выходных колонок.
  - **Тесты (`tests/test_detector.py`):**
    - Не менять и не ослаблять существующие тесты.
    - Добавить регрессионный тест производительности/корректности: эквивалентность классификации и MITRE-колонок на `mixed_storm`, `brute_force_401`, `db_pool_leak_500`, а также граничные случаи (`n=0`, `n=1`, `n=9`, константная задержка).
  - **Обязательный контрольный прогон:** зафиксировать в `.ai/EXECUTION_LOG.md` результаты **ДО** (база из README v1: `brute_force_401` F1 `0.9457` / `5004.7 ms`, `db_pool_leak_500` F1 `0.9521` / `5080.8 ms`, `mixed_storm` F1 `0.9604` / `4936.2 ms`, RAM `38.88–40.57 MB`) и **ПОСЛЕ** запуска `python scripts/benchmark.py --records 100000 --seed 42`.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены только `core/detector.py` и `tests/test_detector.py`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest`, `[PASS] smoke-import`).
  - На прогоне `python scripts/benchmark.py --records 100000 --seed 42`:
    - `detect_time_ms` ускорен минимум в **2x** (ориентир `< 2000 ms` против `~5000 ms` в v1);
    - F1-score `Hybrid LogSentry` **не ниже** базовых значений v1: `brute_force_401 >= 0.9457`, `db_pool_leak_500 >= 0.9521`, `mixed_storm >= 0.9604`;
    - `peak_memory_mb` не выше базы v1 (`<= 42 MB`, желательно снижение).

---

### STEP_ID: M2-02 — Универсальный парсер шаблонов (Drain-модуль `core/drain.py` + `core/parser.py` + `core/database.py`)
- **STATUS:** PENDING (стартует только после `VERDICT: APPROVED` по M2-01)
- **ALLOWED_FILES:**
  - `core/drain.py`
  - `core/parser.py`
  - `core/database.py`
  - `scripts/check_gate.py`
  - `tests/test_drain.py`
  - `tests/test_parser.py`
  - `tests/test_database.py`
- **SPEC:**
  - **Новый модуль `core/drain.py` (только stdlib: `dataclasses`, `re`, `collections.abc`):**
    - `@dataclass(frozen=True) class LogTemplate`: поля `template_id: str` (формат `TPL-0001`), `pattern: str`, `count: int`.
    - Класс `DrainParser(depth: int = 4, sim_threshold: float = 0.5, max_children: int = 100, max_clusters: int = 2000)`:
      - Предмаскирование переменных токенов (компилированные regex): IPv4 → `<IP>`, UUID → `<UUID>`, ISO/log timestamps → `<TS>`, hex-идентификаторы (`0x...`, `txn_...`, длинные hex) → `<HEX>`, числа/длительности (`1420ms`, `502`, `4821`) → `<NUM>`, пути с параметрами/URL query values → нормализация значений.
      - Префиксное дерево фиксированной глубины (корень по числу токенов `len(tokens)` → ветвление по первым `depth - 2` токенам с заменой масок на `<*>` → листья-кластеры).
      - Поиск лучшего кластера по доле совпадающих позиционных токенов (`>= sim_threshold`) и слияние различающихся токенов в `<*>`.
      - Методы:
        - `add_message(message: str) -> tuple[str, str]` — возвращает `(template_id, pattern)`.
        - `extract_templates(messages: Sequence[str]) -> tuple[list[str], list[str]]` — **обязательная дедупликация по уникальным сообщениям** (парсит каждое уникальное сырое сообщение ровно 1 раз и мапит результат обратно на весь вектор, чтобы 100k строк обрабатывались за десятки мс).
        - `get_templates(top_n: int | None = None) -> list[LogTemplate]` — список шаблонов, отсортированный по `count DESC`, `template_id ASC`.
    - Удобная функция `extract_log_templates(messages: Sequence[str], ...) -> tuple[list[str], list[str], list[LogTemplate]]`.
  - **Интеграция в `core/parser.py`:**
    - `CANONICAL_COLUMNS` остаётся неизменным (6 базовых колонок — сохраняем контракт Schema Lock и анти-утечку в `evaluator.py`).
    - Добавить в `LogParser.parse(data, filename=None, *, extract_templates: bool = True)` и `parse_logs(..., extract_templates: bool = True)` извлечение шаблонов через `DrainParser` (по `df["message"]`, включая пустой `DataFrame` и неструктурированные логи, попавшие в heuristic fallback) с добавлением строковых `object`-колонок `template_id` и `log_template`.
    - В `LogParser.empty_dataframe()` гарантировать наличие базовых 6 колонок (не ломая `test_empty_dataframe_schema`); при `parse(empty)` добавлять `template_id` и `log_template` (пустые `object`-серии).
    - Обеспечить минимальный оверхед на 100k строк (благодаря дедупликации по `pd.unique(df["message"])`, `parse_time_ms` должен оставаться `< 300 ms`).
  - **Интеграция в `core/database.py`:**
    - Добавить 5-й пресет в `PRESET_QUERIES`: `"Top Log Templates (Drain)"` — агрегация `template_id`, `log_template`, `COUNT(*) AS hits`, `COUNT(*) FILTER (WHERE is_anomaly) AS anomalies` с `GROUP BY template_id, log_template ORDER BY hits DESC LIMIT 25`.
    - Убедиться, что существующие 4 пресета не изменены и все 5 работают на DataFrame из `detect_anomalies(parse_logs(...))`.
  - **Smoke-check (`scripts/check_gate.py`):** добавить `"core.drain"` в `SMOKE_MODULES`.
  - **Тесты (`tests/test_drain.py`, `tests/test_parser.py`, `tests/test_database.py`):**
    - `tests/test_drain.py`: схлопывание вариативных логов (разные IP, user IDs, hex-токены, числа) в один `template_id`/`log_template`, разделение структурно разных форматов, детерминированность ID, пустые строки, лимит `max_clusters`, работа `extract_templates` с дубликатами.
    - `tests/test_parser.py`: проверка, что неструктурированный/незнакомый формат логов получает корректные `template_id` и `log_template` через `parse_logs()`, а существующие тесты не ослаблены.
    - `tests/test_database.py`: обновить/дополнить тест так, чтобы `PRESET_QUERIES` проверялись на `detect_anomalies(parse_logs(generate_logs(...)))`, подтверждая работу нового пресета `"Top Log Templates (Drain)"` без ослабления старых проверок.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены/созданы только файлы из `ALLOWED_FILES`.
  - `requirements.txt` не изменён (0 новых внешних зависимостей).
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest`, `[PASS] smoke-import` включая `core.drain`).

---

### STEP_ID: M2-03 — Потоковый мониторинг (`core/stream.py`, `scripts/watch_agent.py`) и безопасное реагирование (`core/responder.py`)
- **STATUS:** PENDING (стартует только после `VERDICT: APPROVED` по M2-02)
- **ALLOWED_FILES:**
  - `core/stream.py`
  - `core/responder.py`
  - `scripts/watch_agent.py`
  - `scripts/check_gate.py`
  - `tests/test_stream_responder.py`
- **SPEC:**
  - **Модуль потокового чтения и оконной детекции `core/stream.py`:**
    - `@dataclass(frozen=True) class StreamAlert`: поля `timestamp: str`, `service: str`, `status_code: int`, `response_time_ms: float`, `anomaly_score: float`, `anomaly_reason: str`, `mitre_id: str`, `mitre_technique: str`, `mitre_tactic: str`, `template_id: str`, `message: str`.
    - Класс `FileTailer(path: Path, from_end: bool = False, encoding: str = "utf-8")`:
      - Инкрементальное чтение растущего файла с сохранением байтового смещения (`offset`).
      - Кроссплатформенная обработка ротации/усечения файла (`file_size < offset` → сброс `offset = 0`), отсутствующего файла (не падает, возвращает `[]`), неполных строк без завершающего `\n` (буферизует хвост до завершения строки).
      - Метод `read_lines(max_lines: int = 1000) -> list[str]`.
    - Класс `StreamWindowProcessor(window_size: int = 2000, z_threshold: float = 3.0, contamination: float = 0.15)`:
      - Поддерживает ограниченный по памяти скользящий буфер последних `window_size` канонических событий (O(window) RAM, без утечек при длительной работе).
      - Метод `process_lines(lines: Sequence[str], filename: str | None = None) -> list[StreamAlert]`: парсит только новый батч через `parse_logs()`, объединяет с окном-бейзлайном, запускает `AnomalyDetector.detect()` и возвращает алерты **только по новым строкам батча** (без дублирования старых событий из окна).
  - **Модуль безопасного реагирования и уведомлений `core/responder.py`:**
    - `@dataclass(frozen=True) class ResponseAction`: поля `timestamp: str`, `runbook_id: str`, `mitre_id: str`, `target: str`, `command: str`, `dry_run: bool`, `status: str` (`"DRY_RUN_LOGGED"` | `"SKIPPED"`).
    - Класс `SafeResponder(dry_run: bool = True, audit_log_path: Path | None = None)`:
      - По умолчанию жёстко `dry_run=True` (никогда не вызывает `subprocess` / системные команды; даже при передаче `dry_run=False` без явного `allow_live_execution=True` выбрасывает `PermissionError` — защита от случайной блокировки хоста).
      - Метод `plan_actions(alerts: Sequence[StreamAlert]) -> list[ResponseAction]`:
        - Для `T1110` (`#AUTH-01`): извлекает валидные IPv4 из сообщений, дедуплицирует и генерирует команды вида `deny <ip>; # nginx -s reload (DRY-RUN)`.
        - Для `T1499.003` / `T1499.004` / `T1499` (`#DB-01`): генерирует диагностическую/защитную команду по затронутому сервису (с валидацией имени сервиса по `^[A-Za-z0-9_.-]+$`, защита от command injection).
        - Для `T1190`: генерирует команду аудита подозрительного паттерна.
      - При заданном `audit_log_path` дописывает действия в JSONL (UTF-8).
    - Класс `WebhookNotifier(webhook_url: str | None = None, enabled: bool = False, timeout_sec: float = 5.0)`:
      - **Строгий Air-Gapped по умолчанию:** `enabled=False`. При `enabled=False` или пустом `webhook_url` гарантированно не совершает никаких сетевых вызовов и возвращает `{"sent": False, "reason": "disabled"}`.
      - При `enabled=True` валидирует схему URL (допустимы строго `http://` и `https://`, иначе `ValueError`), отправляет JSON-полезную нагрузку через stdlib `urllib.request.urlopen(..., timeout=timeout_sec)` с перехватом `(urllib.error.URLError, TimeoutError, OSError)` — сбой сети не роняет агента.
  - **CLI-агент `scripts/watch_agent.py`:**
    - Только stdlib + `core.stream`, `core.responder`. UTF-8 `reconfigure`.
    - Аргументы: `--file` (обязательный путь к логу), `--poll-interval` (float, default `1.0`), `--batch-size` (int, default `500`), `--window-size` (int, default `2000`), `--z-threshold` (`3.0`), `--contamination` (`0.15`), `--from-end` (flag), `--state-output` (`Path | None`, атомарная запись JSON-снимка состояния через temp-файл + `os.replace` для безопасного чтения из `app.py`), `--audit-log` (`Path | None`), `--webhook-url` (`str | None`), `--enable-webhook` (flag, default `False`), `--once` (обработать доступные строки и выйти с кодом 0), `--max-iterations` (`int | None`).
    - Корректное завершение по `KeyboardInterrupt` с сохранением последнего снимка состояния.
  - **Smoke-check (`scripts/check_gate.py`):** добавить `"core.stream"` и `"core.responder"` в `SMOKE_MODULES`.
  - **Тесты (`tests/test_stream_responder.py`):**
    - `FileTailer`: дозапись новых строк, неполная строка без `\n`, усечение/ротация файла, отсутствующий файл.
    - `StreamWindowProcessor`: обработка последовательных батчей, отсутствие дублей алертов из старого окна, ограничение размера буфера `window_size`.
    - `SafeResponder`: генерация действий в `dry_run=True`, запись JSONL audit log, блокировка `dry_run=False` без явного opt-in (`PermissionError`), защита от невалидных имён сервисов.
    - `WebhookNotifier`: при `enabled=False` (дефолт) не вызывает сеть (проверить через `monkeypatch` на `urllib.request.urlopen`), отклонение `file://`, корректная отправка и обработка сетевой ошибки через mock `urlopen`.
    - `scripts.watch_agent.main`: прогон с `--once --state-output ... --audit-log ...` на временном лог-файле, проверка валидности JSON-снимка и exit 0.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены/созданы только файлы из `ALLOWED_FILES`.
  - `requirements.txt` не изменён (никакой Kafka/Redis/requests).
  - Air-Gapped сохранён: `WebhookNotifier` выключен по умолчанию, `SafeResponder` строго в `dry_run=True`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest`, `[PASS] smoke-import` включая `core.stream`, `core.responder`).

---

### STEP_ID: M2-04 — Интеграция в UI/Docker, сквозные E2E-тесты и документация v2.0
- **STATUS:** PENDING (стартует только после `VERDICT: APPROVED` по M2-03)
- **ALLOWED_FILES:**
  - `app.py`
  - `Dockerfile`
  - `.dockerignore`
  - `tests/test_e2e_v2.py`
  - `.ai/ARCHITECTURE.md`
  - `README.md`
- **SPEC:**
  - **UI-интеграция в `app.py`:**
    - В **Tab 1 (Detected Anomaly Feed)** добавить отображение `Template ID` (`feed["template_id"]`) и расширить текстовый поиск на `template_id` и `log_template`.
    - Добавить компактную панель **Log Templates (Drain)** (в Tab 1 или Tab 3/новой секции): сводная таблица топ-шаблонов (`Template ID`, `Log Template`, `Hits`, `Anomalies`) с сортировкой по `Hits DESC`.
    - В **Tab 3 (SRE Runbooks)** добавить блок **Safe Responder (Dry-Run Preview) & Watch Agent Status**:
      - Генерация превью защитных действий через `SafeResponder(dry_run=True).plan_actions(...)` прямо по текущим аномалиям с явными бейджами `DRY-RUN ONLY` и `WEBHOOK: DISABLED (AIR-GAPPED)`.
      - Опциональное поле пути к JSON-снимку `watch_agent.py` (`--state-output`): если файл существует на локальном диске — показать статус агента (processed lines, total alerts, last poll, recent actions); если не задан/не найден — показать инструкцию запуска CLI `python scripts/watch_agent.py --file <path> --state-output watch_status.json`.
    - Весь динамический HTML экранировать через `html.escape`; ноль внешних URL/CDN; соблюдать правила `ruff` (включая `C408`).
  - **Docker (`Dockerfile`, `.dockerignore`):**
    - Убедиться, что `Dockerfile` включает весь новый код `core/` и `scripts/watch_agent.py` / `scripts/benchmark.py` (если нужно запускать CLI внутри контейнера — скорректировать `.dockerignore`, сохранив исключение `.ai/`, `.agent/`, `tests/`, `.git/`).
    - Проверить сборку `docker build -t logsentry:v2-check .` если Docker daemon запущен на машине; если Docker недоступен — зафиксировать это в `.ai/EXECUTION_LOG.md` и выполнить статическую проверку `Dockerfile`/`.dockerignore`.
  - **Сквозной тест (`tests/test_e2e_v2.py`):**
    - Полный E2E-проход v2.0 без моков ядра: сырой неструктурированный лог (смесь Nginx + app + freeform с brute-force и 5xx) → `parse_logs()` (Drain шаблоны + 6 канонических колонок) → `AnomalyDetector.detect()` (оптимизированный ML + MITRE ATT&CK) → `LogDatabase` (все 5 `PRESET_QUERIES`, включая `Top Log Templates (Drain)`) → `FileTailer` + `StreamWindowProcessor` → `SafeResponder(dry_run=True)` + `WebhookNotifier(enabled=False)`.
  - **Документация (`.ai/ARCHITECTURE.md`, `README.md`):**
    - Актуализировать `.ai/ARCHITECTURE.md`: карта модулей v2.0 (`core/mitre.py`, `core/drain.py`, `core/stream.py`, `core/responder.py`, `scripts/benchmark.py`, `scripts/watch_agent.py`), обновлённый пайплайн и инварианты (Drain Schema, `dry_run=True`, Air-Gapped webhook off by default).
    - Обновить `README.md`: добавить разделы о Drain Log Template Mining, Real-Time Watch Agent & Safe Responder (`dry-run`), таблицу сравнения бенчмарка **v1.0 vs v2.0** на 100 000 строк (`seed=42`, реальные цифры ускорения и ОЗУ из `M2-01`/`M2-02` прогона!), обновить `Project Structure` и `Table of Contents`.
- **GATE_CMD:** `python scripts/check_gate.py`
- **DONE_CRITERIA:**
  - Изменены/созданы только файлы из `ALLOWED_FILES`.
  - `python scripts/check_gate.py` → код возврата 0 (`[PASS] ruff`, `[PASS] pytest` включая `tests/test_e2e_v2.py`, `[PASS] smoke-import`).
  - В `README.md` и `.ai/ARCHITECTURE.md` отражены все модули v2.0 и реальные цифры сравнения бенчмарков v1 vs v2.
