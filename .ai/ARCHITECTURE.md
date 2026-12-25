# LogSentry v2.0 — Архитектура системы (Actual State)

## 1. Актуальный стек
- **Язык и рантайм:** Python 3.11+ (базовый образ Docker `python:3.11-slim`, CI в `.github/workflows/ci.yml` на `ubuntu-latest` / Python 3.11; локально проверено на Python 3.14).
- **Зависимости (`requirements.txt` — строго 6 пакетов, 0 платных/облачных SDK):**
  - `streamlit>=1.32.0` — веб-интерфейс SOC/SRE-консоли
  - `plotly>=5.19.0` — интерактивные графики и тепловые/временные визуализации
  - `pandas>=2.1.0` — табличная обработка и нормализация логов
  - `numpy>=1.26.0` — векторизованные расчёты (медиана, MAD, `np.cumsum`, LUT-индексация, `float32`-признаки)
  - `scikit-learn>=1.4.0` — однопроходный `IsolationForest` и метрики (`precision_score`, `recall_score`, `f1_score`, `confusion_matrix`)
  - `duckdb>=0.10.0` — in-memory SQL-движок аналитики (`:memory:`)
- **Тестирование и качество:** `pytest` (`python -m pytest -q`, 45 unit/CLI/E2E-тестов) + зафиксированный профиль `ruff` в `pyproject.toml` (единый шлюз `python scripts/check_gate.py`).
- **Контейнеризация:** `Dockerfile`, `.dockerignore`, `docker-compose.yml` (порт `8501`, `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`, включены CLI-утилиты `scripts/benchmark.py` и `scripts/watch_agent.py`).

---

## 2. Карта директорий и ключевых модулей

```text
LogSentry/
├── app.py                      # Streamlit SOC/SRE-дашборд v2.0 (Drain, MITRE ATT&CK, SafeResponder, SQL)
├── requirements.txt            # 6 runtime-зависимостей без внешних сервисов
├── pyproject.toml              # Зафиксированный профиль правил линтера ruff (py311)
├── Dockerfile                  # Контейнер python:3.11-slim, порт 8501, Air-Gapped ENV
├── .dockerignore               # Исключение .ai/.agent/tests/.git с сохранением runtime CLI-скриптов
├── docker-compose.yml          # Оркестрация контейнера logsentry
├── START_LOGSENTRY.bat         # Windows one-click лаунчер с offline_packages fallback
├── .streamlit/config.toml      # Тёмная тема Dark-Slate (#0B0F19) + Cyan (#06B6D4)
├── .github/workflows/ci.yml    # GitHub Actions CI: установка зависимостей и pytest -v
├── core/
│   ├── __init__.py
│   ├── drain.py                # DrainParser, LogTemplate, extract_log_templates() — pure-Python Drain
│   ├── parser.py               # LogParser, parse_logs(), CANONICAL_COLUMNS + template_id / log_template
│   ├── mitre.py                # MitreTechnique, MITRE_ATTACK_MAPPING (5 классов угроз + ранбуки)
│   ├── detector.py             # AnomalyDetector, detect_anomalies() — оптимизированный Z-Score + float32 IF + MITRE LUT
│   ├── database.py             # LogDatabase (DuckDB :memory:), PRESET_QUERIES (5 SRE-запросов, включая Drain)
│   ├── evaluator.py            # evaluate_detector(), run_benchmark(), format_benchmark_markdown() + tracemalloc
│   ├── stream.py               # FileTailer (инкрементальное чтение + ротация), StreamWindowProcessor, StreamAlert
│   └── responder.py            # SafeResponder (строгий dry_run=True + JSONL аудит), WebhookNotifier (enabled=False)
├── generator/
│   ├── __init__.py
│   └── log_generator.py        # LogGenerator, generate_logs(), generate_logs_with_ground_truth() (4 сценария)
├── scripts/
│   ├── benchmark.py            # Воспроизводимый CLI-бенчмарк на 100 000 строк (Markdown / JSON / --output)
│   ├── watch_agent.py          # Фоновый CLI-агент потокового мониторинга с атомарным --state-output
│   └── check_gate.py           # Кроссплатформенный шлюз качества (ruff, pytest, smoke-импорты)
├── tests/
│   ├── conftest.py             # Добавление корня репозитория в sys.path
│   ├── test_drain.py           # Тесты префиксного дерева Drain, предмаскирования, дедупликации и max_clusters
│   ├── test_parser.py          # Тесты Nginx, Syslog RFC-3164/5424, JSON/NDJSON, Schema Lock и Drain-колонок
│   ├── test_mitre.py           # Тесты маппинга 5 техник MITRE ATT&CK и ранбуков #AUTH-01 / #DB-01
│   ├── test_detector.py        # Тесты анти-утечки, Z-Score/IF/MITRE LUT, граничных размеров и np.cumsum
│   ├── test_database.py        # Тесты DuckDB register/load_dataframe и всех 5 PRESET_QUERIES
│   ├── test_benchmark.py       # Тесты профилирования времени/tracemalloc и CLI scripts/benchmark.py
│   ├── test_stream_responder.py# Тесты FileTailer, StreamWindowProcessor, SafeResponder, WebhookNotifier, watch_agent
│   └── test_e2e_v2.py          # Сквозной E2E-тест всего пайплайна v2.0 без моков ядра
├── .agent/                     # Правила и инструкции мультиагентной разработки (исключены из Docker)
└── .ai/                        # Архитектура, план спринта и архив/журнал выполнения (исключены из Docker)
```

---

## 3. Этапы пайплайна обработки логов (v2.0)

1. **Приём, нормализация и Drain-шаблонизация (`core/parser.py`, `core/drain.py`):**
   - Вход: `pd.DataFrame`, `list[dict]`, `UploadedFile`, `bytes`, `str` или IO-поток.
   - Каскадный Format Sniffer: JSON/NDJSON → CSV/TSV → текстовый Regex-каскад (`_RE_NGINX`, `_RE_APP`, `_RE_SYSLOG3164`, `_RE_SYSLOG5424`, эвристический fallback).
   - **Schema Lock (6 базовых колонок `CANONICAL_COLUMNS`):** `timestamp` (`datetime64[us, UTC]`), `service` (`str`), `level` (`str`), `status_code` (`int64`), `response_time_ms` (`float64`), `message` (`str`).
   - **Drain Log Template Mining (`extract_templates=True` по умолчанию):** компилированное предмаскирование (`<TS>`, `<UUID>`, `<IP>`, query `?<k>=<*>`, `<HEX>`, `<NUM>`), префиксное дерево фиксированной глубины и двухфазная дедупликация через `pd.factorize` добавляют 2 `object`-колонки (`template_id`, `log_template`) за ~10–20 мс на 100 000 строк (`parse_time_ms ~ 67–79 ms`).
2. **Оптимизированная двухуровневая ML-детекция и MITRE ATT&CK (`core/detector.py`, `core/mitre.py`):**
   - **Level 1 — Grouped Robust Z-Score:** группировка сервисов через `pd.factorize`, медиана / MAD с классическим `mean/std` fallback и односторонним порогом `max(0.0, z)`.
   - **Level 2 — Single-Pass `float32` Isolation Forest (`n_jobs=1`):** предаллоцированная матрица `(n, 11)` `np.float32`, `O(n)` скользящие окна на `np.cumsum`, обучение с `contamination="auto"` и ровно один проход `score_samples()` с точным квантильным порогом `offset = np.percentile(scores, 100 * contamination)` (~2.5x–2.8x быстрее v1, пик памяти снижен почти вдвое — `~21.5 MB` вместе с Drain-колонками против `~39–41 MB` в v1).
   - **LUT-классификатор + MITRE ATT&CK:** векторное кодирование причин `0..5` и прямое индексирование таблиц добавляют 8 колонок (`z_score`, `iforest_pred`, `anomaly_score`, `is_anomaly`, `anomaly_reason`, `mitre_id`, `mitre_technique`, `mitre_tactic` — `T1110`, `T1499.003`, `T1499.004`, `T1499`, `T1190`). Итого в обогащённой таблице `logs` — **16 колонок**.
3. **In-Memory SQL-аналитика (`core/database.py`):**
   - Zero-copy регистрация `DataFrame` в DuckDB `:memory:` и 5 готовых SRE-пресетов (`PRESET_QUERIES`), включая `"Top Log Templates (Drain)"`.
4. **Потоковый мониторинг и безопасное реагирование (`core/stream.py`, `core/responder.py`, `scripts/watch_agent.py`):**
   - `FileTailer` инкрементально читает растущий лог с обработкой ротации (`file_size < offset`) и неполных строк без `\n`.
   - `StreamWindowProcessor` удерживает ограниченное окно `window_size` событий (`O(window)` RAM) и генерирует `StreamAlert` строго по новым строкам батча.
   - `SafeResponder(dry_run=True)` формирует дедуплицированные рекомендации (`#AUTH-01`, `#DB-01`, `#APP-01`) с защитой от command injection и записью JSONL-аудита без вызова `subprocess`.
   - `WebhookNotifier(enabled=False)` гарантирует нулевой сетевой трафик по умолчанию; `watch_agent.py` атомарно обновляет снимок состояния (`tempfile` + `os.replace`) для чтения из `app.py`.

---

## 4. Точки входа
- **Веб-интерфейс (Streamlit):** `streamlit run app.py --server.port=8501`
- **Потоковый агент мониторинга (CLI):** `python scripts/watch_agent.py --file <path> --state-output watch_status.json`
- **Слепой бенчмарк 100k строк (CLI):** `python scripts/benchmark.py --records 100000 --seed 42` (`--output`, `--json`)
- **Тесты и шлюз качества (CLI):** `python scripts/check_gate.py` / `python -m pytest -q`
- **Windows One-Click / Docker:** `START_LOGSENTRY.bat` / `docker-compose up --build`

---

## 5. Архитектурные инварианты (нельзя ломать)
1. **Строгий Air-Gapped по умолчанию:** ноль сетевых запросов и внешних URL/CDN в `core/`, `generator/`, `app.py`; `WebhookNotifier` всегда `enabled=False` без явного `--enable-webhook` и разрешает только `http://` и `https://`.
2. **Безопасность реагирования (`dry_run=True`):** `SafeResponder` никогда не исполняет shell/OS-команды, валидирует идентификаторы сервисов по `^[A-Za-z0-9_.-]+$` и блокирует `dry_run=False` без явного `allow_live_execution=True` (`PermissionError`).
3. **Контракт Schema Lock + Drain:** `CANONICAL_COLUMNS` содержит ровно 6 базовых колонок; `LogParser.empty_dataframe()` возвращает 6 канонических колонок, а `parse_logs(..., extract_templates=True)` добавляет `template_id` и `log_template` (`object`).
4. **Контракт детектора:** `AnomalyDetector.detect()` не мутирует входной `DataFrame`, корректно обрабатывает `n=0, 1, 9` и гарантирует 8 выходных колонок (`z_score`, `iforest_pred`, `anomaly_score`, `is_anomaly`, `anomaly_reason`, `mitre_id`, `mitre_technique`, `mitre_tactic`).
5. **Нулевая утечка разметки (Anti-Leakage):** метки `is_attack` / `_is_attack` никогда не попадают на вход парсера или ML-модели.
6. **Ограниченная память потока:** `StreamWindowProcessor` хранит не более `window_size` строк и никогда не дублирует алерты из прошлых батчей.
