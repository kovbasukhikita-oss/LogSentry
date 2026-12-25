# LogSentry — Журнал выполнения и ревью (.ai/EXECUTION_LOG.md)

Журнал синхронизации между **Исполнителем (Hydrogen)** и **Архитектором/Ревьюером (Neon)**.
Новые записи добавляются в конец файла в хронологическом порядке.

---

## Формат записи Исполнителя (Hydrogen)

```markdown
### [YYYY-MM-DD HH:MM] HYDROGEN — STEP_ID: <ID>
- **STATUS:** READY_FOR_REVIEW | BLOCKED
- **MODIFIED_FILES:**
  - `path/to/file.py`
- **CHANGES:**
  - Пункт 1 (суть изменения)
  - Пункт 2
  - Пункт 3
- **GATE_CMD:** `python scripts/check_gate.py`
- **EXIT_CODE:** 0 | 1
- **GATE_OUTPUT (last 30 lines):**
```text
<последние 30 строк вывода или полный traceback при BLOCKED>
```
```

## Формат вердикта Архитектора (Neon)

```markdown
### [YYYY-MM-DD HH:MM] NEON — STEP_ID: <ID>
- **VERDICT:** APPROVED | REJECTED | SPEC_UPDATED
- **CHECKS:** `git status`, `git diff`, `ALLOWED_FILES`, тесты, Air-Gapped, зависимости, `GATE_CMD`
- **NOTES:** <краткое резюме; при REJECTED — точные файлы, строки и минимальный фикс>
- **NEXT_ACTION:** <команда `git commit` при APPROVED или указание Исполнителю>
```

---

## Записи спринта

### [2026-12-24 21:00] HYDROGEN — STEP_ID: D1-01
- **STATUS:** READY_FOR_REVIEW
- **MODIFIED_FILES:**
  - `README.md`
  - `.ai/ARCHIVE_LOG.md` (создан)
  - `.ai/EXECUTION_LOG.md`
- **CHANGES:**
  - В `README.md` обновлён **Table of Contents** (добавлены ссылки `MITRE ATT&CK Threat Mapping` и `Comparison: LogSentry vs ELK Stack vs Splunk`), добавлен раздел **MITRE ATT&CK Threat Mapping** (все 5 классов угроз из `core/mitre.py`, интеграция в Tab 1 / Coverage / Runbooks `#AUTH-01` и `#DB-01`), обновлены `Project Structure` (`core/mitre.py`, `scripts/benchmark.py`, `tests/test_mitre.py`, `tests/test_benchmark.py`) и таблица колонок в `Detection Model Details` (+ `mitre_id`, `mitre_technique`, `mitre_tactic` — итого 8 выходных колонок).
  - В `README.md` раздел **ML Benchmark (Baseline vs Hybrid)** обновлён на результаты реального прогона на 100 000 строк (`seed=42`, `z_threshold=3.0`, `contamination=0.15`, `attack_ratio=0.15`), добавлена команда `python scripts/benchmark.py` (`--output`, `--json`), честная сноска о сквозном замере времени/`tracemalloc` и обновлённый Engineering Takeaway (`+0.3263` F1 на `mixed_storm`, `0.9457` vs `0.0000` на `brute_force_401`, `~39–41 MB` peak Python RAM).
  - В `README.md` добавлена сбалансированная таблица сравнения **LogSentry vs ELK Stack vs Splunk** с честным признанием превосходства ELK/Splunk в кластеризации, распределённом хранении ТБ и enterprise-SIEM и фиксацией преимуществ LogSentry (Air-Gapped, `$0` MIT, 1-command запуск, встроенные ML+MITRE+DuckDB без JVM, `~39–41 MB` RAM).
  - Все 14 закрытых записей Шага 0 (`S0-01`–`S0-03`) и Спринта 1 (`S1-01`–`S1-04`) дословно перенесены в `.ai/ARCHIVE_LOG.md` (24 669 байт); `.ai/EXECUTION_LOG.md` очищен под Спринт 2 и содержит только шаблон и текущую запись `D1-01`. Код, тесты и `requirements.txt` не изменялись.
- **GATE_CMD:** `python scripts/check_gate.py`
- **EXIT_CODE:** 0
- **GATE_OUTPUT (last 30 lines):**
```text
=== LogSentry Quality Gate (D:\_PROJECTS_ARCHIVE\LogSentry) ===
[PASS] ruff: no lint errors found.
[PASS] pytest: 30 passed, 2 warnings in 13.40s
[PASS] smoke-import: verified (core.parser, core.mitre, core.detector, core.database, core.evaluator, generator.log_generator, app.py)
=== GATE RESULT: [PASS] (exit 0) ===
```

### [2026-12-24 21:03] NEON — STEP_ID: D1-01
- **VERDICT:** APPROVED
- **CHECKS:** `git status` (строго `README.md`, `.ai/ARCHIVE_LOG.md`, `.ai/EXECUTION_LOG.md` + `.ai/PLAN.md`; код и тесты не тронуты), `git diff README.md` (проверен полностью: TOC, раздел MITRE ATT&CK на 5 техник, точная таблица 100k бенчмарка `seed=42` с командой `python scripts/benchmark.py` и честной сноской про сквозной замер/`tracemalloc`, сбалансированное сравнение с ELK Stack и Splunk, актуализированы `Project Structure` и `Detection Model Details`), `.ai/ARCHIVE_LOG.md` (перенесены все 14 закрытых записей `S0-01`–`S0-03` и `S1-01`–`S1-04`), `.ai/EXECUTION_LOG.md` (очищен под Спринт 2), `python scripts/check_gate.py` (`[PASS] ruff`, `[PASS] pytest: 30 passed`, `[PASS] smoke-import`, exit 0).
- **NOTES:** Документация и архив журнала приведены в идеальное состояние. Статус `D1-01` переведён в `DONE`. Цикл Спринта 1 полностью закрыт.
- **NEXT_ACTION:** Зафиксировать шаг коммитом; репозиторий готов к публикации / планированию Спринта 2.
```powershell
git add README.md .ai/ARCHIVE_LOG.md .ai/EXECUTION_LOG.md .ai/PLAN.md
git commit -m "docs: update README with MITRE ATT&CK, 100k benchmark, ELK/Splunk comparison, and archive logs (D1-01)"
```

### [2026-12-24 22:03] HYDROGEN — STEP_ID: M2-01
- **STATUS:** READY_FOR_REVIEW
- **MODIFIED_FILES:**
  - `core/detector.py`
  - `tests/test_detector.py`
- **CHANGES:**
  - **Однопроходный скоринг `IsolationForest` на `np.float32` (`n_jobs=1`):** исключены двойной/тройной проход скоринга (`fit()` с `contamination="auto"` без внутреннего повторного `score_samples()`, один вызов `score_samples(features)` на всех `n` строках с точным квантильным порогом `offset = np.percentile(scores, 100.0 * contamination)` и `preds = np.where(raw_scores < 0.0, -1, 1).astype(np.int64)`). Матрица из 11 признаков собирается напрямую в предаллоцированный буфер `(n, 11)` `np.float32`; для `n <= 10_000` используется `200` деревьев, для `n > 10_000` — `150` деревьев, при `n > 100_000` — детерминированная подвыборка `fit` через `np.random.default_rng(42)`.
  - **O(n) кумулятивные скользящие окна (`np.cumsum`):** расчёт `rolling_auth_count`, `rolling_auth_rate` и `rolling_error_rate` переведён с `pd.Series.rolling(10)` на векторизованный `np.cumsum` (`_rolling_sum_and_mean`); `rolling_auth_count` и маски статусов вычисляются один раз за `detect()` и переиспользуются в `_isolation_forest()` и `_classify()`.
  - **Быстрая группировка Z-Score и индексные LUT-таблицы MITRE:** в `_compute_z_scores()` сканирование строкового массива `np.unique` заменено на `pd.factorize(df["service"], sort=False)` с сохранением формулы MAD и `mean/std` fallback; в `_classify()` строки кодируются целочисленными индексами `0..5` и маппятся в `anomaly_reason`, `mitre_id`, `mitre_technique`, `mitre_tactic` прямым индексированием предсобранных `object`-массивов `_REASON_LUT` / `_MITRE_*_LUT`.
  - **Регрессионные тесты (`tests/test_detector.py`):** без изменения существующих тестов добавлены 3 новых теста (`test_detector_classification_and_mitre_lut_consistency`, `test_detector_boundary_sizes_and_constant_latency`, `test_rolling_cumsum_matches_pandas_reference`), проверяющие эквивалентность классификации/MITRE на всех 3 сценариях, граничные размеры `n=0, 1, 9`, константную задержку и точность `np.cumsum` относительно `pandas.Series.rolling`.
- **GATE_CMD:** `python scripts/check_gate.py`
- **EXIT_CODE:** 0
- **GATE_OUTPUT (last 30 lines):**
```text
=== LogSentry Quality Gate (D:\_PROJECTS_ARCHIVE\LogSentry) ===
[PASS] ruff: no lint errors found.
[PASS] pytest: 33 passed, 2 warnings in 14.01s
[PASS] smoke-import: verified (core.parser, core.mitre, core.detector, core.database, core.evaluator, generator.log_generator, app.py)
=== GATE RESULT: [PASS] (exit 0) ===
```
- **BENCHMARK COMPARISON (100 000 строк, `seed=42`, `python scripts/benchmark.py --records 100000 --seed 42`):**

| Scenario | Stage | Hybrid Precision | Hybrid Recall | Hybrid F1-Score | Parse (ms) | Detect (ms) | Speedup | Peak RAM (MB) | RAM Delta |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `brute_force_401` | ДО (README v1 / live run) | 0.8970 / 0.8950 | 1.0000 | 0.9457 / 0.9446 | 57.4 / 55.9 | 5004.7 / 4972.1 | 1.00x | 39.11 / 40.76 | — |
| `brute_force_401` | **ПОСЛЕ (M2-01)** | **0.8986** | **1.0000** | **0.9466** | 57.3 | **1771.1** | **2.83x** | **18.50** | **-52.7%** |
| `db_pool_leak_500` | ДО (README v1 / live run) | 0.9086 / 0.9082 | 1.0000 | 0.9521 / 0.9519 | 57.3 / 54.9 | 5080.8 / 5054.0 | 1.00x | 40.57 / 40.69 | — |
| `db_pool_leak_500` | **ПОСЛЕ (M2-01)** | **0.9158** | **1.0000** | **0.9561** | 56.3 | **1752.5** | **2.90x** | **18.42** | **-54.6%** |
| `mixed_storm` | ДО (README v1 / live run) | 0.9279 / 0.9278 | 0.9953 / 0.9950 | 0.9604 / 0.9602 | 55.6 / 57.6 | 4936.2 / 4966.6 | 1.00x | 38.88 / 38.88 | — |
| `mixed_storm` | **ПОСЛЕ (M2-01)** | **0.9284** | **1.0000** | **0.9629** | 56.3 | **1756.8** | **2.81x** | **18.40** | **-52.7%** |

```markdown
| Scenario | Records | Method | Precision | Recall | F1-Score | Parse (ms) | Detect (ms) | Peak RAM (MB) |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `brute_force_401` | 100,000 | Baseline MAD Z-Score | 0.0000 | 0.0000 | 0.0000 | 57.3 | 1771.1 | 18.50 |
| `brute_force_401` | 100,000 | Hybrid LogSentry | 0.8986 | 1.0000 | 0.9466 | 57.3 | 1771.1 | 18.50 |
| `db_pool_leak_500` | 100,000 | Baseline MAD Z-Score | 0.9386 | 1.0000 | 0.9683 | 56.3 | 1752.5 | 18.42 |
| `db_pool_leak_500` | 100,000 | Hybrid LogSentry | 0.9158 | 1.0000 | 0.9561 | 56.3 | 1752.5 | 18.42 |
| `mixed_storm` | 100,000 | Baseline MAD Z-Score | 0.8666 | 0.5000 | 0.6341 | 56.3 | 1756.8 | 18.40 |
| `mixed_storm` | 100,000 | Hybrid LogSentry | 0.9284 | 1.0000 | 0.9629 | 56.3 | 1756.8 | 18.40 |
```

### [2026-12-24 22:06] NEON — STEP_ID: M2-01
- **VERDICT:** APPROVED
- **CHECKS:** `git status` (строго `core/detector.py`, `tests/test_detector.py`, `.ai/EXECUTION_LOG.md`; лишних/временных файлов в дереве нет), построчный аудит `core/detector.py` и `tests/test_detector.py`, Air-Gapped и зависимости (не менялись), `python scripts/check_gate.py` (`[PASS] ruff`, `[PASS] pytest: 33 passed`, `[PASS] smoke-import`, exit 0), независимый прогон `python scripts/benchmark.py --records 100000 --seed 42` (exit 0: `brute_force_401` 1827.0 ms / 18.50 MB / F1 0.9456 [Carbon: 1771.1 ms / F1 0.9466, ±0.001 обусловлено `Timestamp.now()` в генераторе], `db_pool_leak_500` 1776.4 ms / 18.42 MB / F1 0.9549, `mixed_storm` 1751.7 ms / 18.40 MB / F1 0.9629).
- **NOTES:** Оптимизация абсолютно честная: однопроходный `score_samples` с точным квантильным `offset`, предаллоцированная `float32`-матрица признаков, `n_jobs=1`, `O(n)` скользящие окна через `np.cumsum`, `pd.factorize` в Z-Score и индексные LUT для классификации/MITRE — без отключения Isolation Forest, пропуска строк и подгонки под сценарии. Достигнуто ускорение **~2.8x** (`~5000 ms` → `~1750–1827 ms`) и снижение пикового ОЗУ на **~53%** (`~39–41 MB` → `~18.4 MB`) при росте/сохранении F1. Статус `M2-01` переведён в `DONE`.
- **NEXT_ACTION:** Зафиксировать шаг коммитом и запускать `M2-02` (Drain-модуль `core/drain.py` + интеграция в `core/parser.py` и `core/database.py`).
```powershell
git add core/detector.py tests/test_detector.py .ai/PLAN.md .ai/EXECUTION_LOG.md
git commit -m "perf(detector): single-pass float32 IsolationForest, cumsum rolling, and LUT classification (M2-01)"
```

### [2026-12-25 22:10] HYDROGEN — STEP_ID: M2-02
- **STATUS:** READY_FOR_REVIEW
- **MODIFIED_FILES:**
  - `core/drain.py` (создан)
  - `core/parser.py`
  - `core/database.py`
  - `scripts/check_gate.py`
  - `tests/test_drain.py` (создан)
  - `tests/test_parser.py`
  - `tests/test_database.py`
- **CHANGES:**
  - **Pure-Python модуль `core/drain.py` (только stdlib `re`, `dataclasses`, `collections.abc`):** реализованы `LogTemplate`, `DrainParser(depth=4, sim_threshold=0.5, max_children=100, max_clusters=2000)` и `extract_log_templates()`. Включено компилированное regex-предмаскирование (`<TS>`, `<UUID>`, `<IP>`, query-параметры `?<key>=<*>`, `<HEX>` включая `0x...` / `txn_...` / длинный hex, `<NUM>`), префиксное дерево фиксированной глубины с лимитом `max_clusters`, позиционное слияние в `<*>` и двухфазная дедупликация по уникальным сообщениям с возвратом сошедшегося (`converged`) шаблона и точных суммарных счётчиков `count`.
  - **Интеграция в `core/parser.py`:** `CANONICAL_COLUMNS` (6 колонок) и `LogParser.empty_dataframe()` сохранены без изменений; в `LogParser.parse(..., *, extract_templates: bool = True)` и `parse_logs(..., *, extract_templates: bool = True)` добавлено векторизованное обогащение строковыми `object`-колонками `template_id` и `log_template` через `pd.factorize(df["message"], sort=False)` + LUT-индексацию (включая пустой `DataFrame` и неструктурированный heuristic fallback). На 100 000 строках (`scripts/benchmark.py --records 100000 --seed 42`) `parse_time_ms` составляет **`63.8–71.1 ms`** (`< 300 ms`), пиковое ОЗУ — `21.46–21.56 MB`.
  - **SQL-пресет и smoke-check (`core/database.py`, `scripts/check_gate.py`):** в `PRESET_QUERIES` добавлен 5-й пресет `"Top Log Templates (Drain)"` (`template_id`, `log_template`, `hits`, `anomalies`, `ORDER BY hits DESC LIMIT 25`); `"core.drain"` добавлен в `SMOKE_MODULES`. `requirements.txt` не изменялся.
  - **Тесты (`tests/test_drain.py`, `tests/test_parser.py`, `tests/test_database.py`):** добавлены 5 unit-тестов `DrainParser` (схлопывание вариативных токенов, предмаскирование UUID/HEX/NUM/query, разделение структур и детерминированность, пустые строки и подсчёт дубликатов, лимит `max_clusters` и валидация аргументов), тест извлечения шаблонов на неструктурированных логах и пустом вводе в `test_parser.py`, а также проверка всех 5 `PRESET_QUERIES` на `detect_anomalies(parse_logs(generate_logs(...)))` в `test_database.py` без ослабления существующих тестов.
- **GATE_CMD:** `python scripts/check_gate.py`
- **EXIT_CODE:** 0
- **GATE_OUTPUT (last 30 lines):**
```text
=== LogSentry Quality Gate (D:\_PROJECTS_ARCHIVE\LogSentry) ===
[PASS] ruff: no lint errors found.
[PASS] pytest: 39 passed, 2 warnings in 20.17s
[PASS] smoke-import: verified (core.drain, core.parser, core.mitre, core.detector, core.database, core.evaluator, generator.log_generator, app.py)
=== GATE RESULT: [PASS] (exit 0) ===
```

### [2026-12-25 22:12] NEON — STEP_ID: M2-02
- **VERDICT:** APPROVED
- **CHECKS:** `git status` (строго 7 файлов `ALLOWED_FILES` + `.ai/EXECUTION_LOG.md`; `requirements.txt` не тронут), построчный аудит `core/drain.py`, `core/parser.py`, `core/database.py`, `scripts/check_gate.py` и тестов, Air-Gapped (только stdlib `re`/`dataclasses`/`collections.abc`, 0 сетевых вызовов), `python scripts/check_gate.py` (`[PASS] ruff`, `[PASS] pytest: 39 passed`, `[PASS] smoke-import` с `core.drain`, exit 0), независимый замер 100 000 строк (`python scripts/benchmark.py --records 100000 --seed 42 --scenarios mixed_storm` → `parse_time_ms = 72.3 ms`, `detect_time_ms = 1749.2 ms`, `peak_memory_mb = 21.55 MB`).
- **NOTES:** Реализация Drain чистая и быстрая: префиксное дерево фиксированной глубины, компилированное предмаскирование (`<TS>`/`<UUID>`/`<IP>`/`<HEX>`/`<NUM>`/query), двухфазная дедупликация с чтением сошедшегося шаблона и векторизованный LUT в `LogParser._attach_templates` (`+16 ms` на 100k строк — без деградации). `CANONICAL_COLUMNS` и `empty_dataframe()` не сломаны; 5-й пресет `"Top Log Templates (Drain)"` работает. Статус `M2-02` переведён в `DONE`.
- **NEXT_ACTION:** Зафиксировать шаг коммитом и запускать `M2-03` (`core/stream.py`, `core/responder.py`, `scripts/watch_agent.py`).
```powershell
git add core/drain.py core/parser.py core/database.py scripts/check_gate.py tests/test_drain.py tests/test_parser.py tests/test_database.py .ai/PLAN.md .ai/EXECUTION_LOG.md
git commit -m "feat(drain): add pure-Python Drain template miner, parser enrichment, and DuckDB preset (M2-02)"
```
