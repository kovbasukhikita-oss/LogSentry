# LogSentry — Архитектура системы (Actual State)

## 1. Актуальный стек
- **Язык и рантайм:** Python 3.11+ (базовый образ Docker `python:3.11-slim`, CI в `.github/workflows/ci.yml` на `ubuntu-latest` / Python 3.11; локально проверено на Python 3.14.7).
- **Зависимости (`requirements.txt`):**
  - `streamlit>=1.32.0` — веб-интерфейс SOC/SRE-консоли
  - `plotly>=5.19.0` — интерактивные графики и тепловые/временные визуализации
  - `pandas>=2.1.0` — табличная обработка и нормализация логов
  - `numpy>=1.26.0` — векторизованные расчёты (медиана, MAD, перцентили, признаки)
  - `scikit-learn>=1.4.0` — `IsolationForest` и метрики (`precision_score`, `recall_score`, `f1_score`, `confusion_matrix`)
  - `duckdb>=0.10.0` — in-memory SQL-движок аналитики
- **Тестирование и качество:** `pytest` (`python -m pytest -q`, 12 unit-тестов); опциональный линтер `ruff` (через `scripts/check_gate.py`).
- **Контейнеризация:** `Dockerfile`, `docker-compose.yml` (порт `8501`, `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`).

---

## 2. Карта директорий и ключевых модулей

```text
LogSentry/
├── app.py                      # Streamlit SOC/SRE-дашборд, KPI, Plotly-графики, Runbooks, SQL Workbench
├── requirements.txt            # 6 runtime-зависимостей без внешних сервисов
├── Dockerfile                  # Контейнер python:3.11-slim, порт 8501
├── docker-compose.yml          # Оркестрация контейнера logsentry
├── START_LOGSENTRY.bat         # Windows one-click лаунчер с offline_packages fallback
├── .streamlit/config.toml      # Тёмная тема Dark-Slate (#0B0F19) + Cyan (#06B6D4)
├── .github/workflows/ci.yml    # GitHub Actions CI: установка зависимостей и pytest -v
├── core/
│   ├── __init__.py
│   ├── parser.py               # LogParser, parse_logs(), CANONICAL_COLUMNS, Format Sniffer & Regex Cascade
│   ├── detector.py             # AnomalyDetector, detect_anomalies() — MAD Z-Score + 11-feature IsolationForest
│   ├── database.py             # LogDatabase (DuckDB :memory:), PRESET_QUERIES (4 SRE-запроса)
│   └── evaluator.py            # evaluate_detector(), run_benchmark() — слепая оценка Precision/Recall/F1
├── generator/
│   ├── __init__.py
│   └── log_generator.py        # LogGenerator, generate_logs(), generate_logs_with_ground_truth() (4 сценария)
├── tests/
│   ├── conftest.py             # Добавление корня репозитория в sys.path
│   ├── test_parser.py          # Проверка Nginx, Syslog RFC-3164/5424, JSON/NDJSON и Schema Lock
│   ├── test_detector.py        # Проверка анти-утечки ground_truth, детекции 401/403, 5xx и F1-метрик
│   └── test_database.py        # Проверка DuckDB register/load_dataframe, PRESET_QUERIES и обработки ошибок SQL
├── scripts/
│   └── check_gate.py           # Кроссплатформенный шлюз качества (ruff, pytest, smoke-импорты)
├── .agent/                     # Правила и инструкции мультиагентной разработки (исключены из Docker)
└── .ai/                        # Архитектура, план спринта и журнал выполнения (исключены из Docker)
```

---

## 3. Этапы пайплайна обработки логов

1. **Приём и определение формата (`core/parser.py`):**
   - Вход: `pd.DataFrame`, `dict`, `UploadedFile`, `bytes`, `str` или IO-поток.
   - Каскадный Format Sniffer: JSON/NDJSON → CSV/TSV → текстовый Regex-каскад (`_RE_NGINX`, `_RE_APP`, `_RE_SYSLOG3164`, `_RE_SYSLOG5424`, эвристический fallback).
   - Нормализация имён колонок по карте алиасов (`_COLUMN_ALIASES`), перевод единиц времени (секунды → миллисекунды), взаимный вывод `level` ↔ `status_code`.
2. **Schema Lock (каноническая схема из 6 колонок):**
   - `timestamp` (`datetime64[us/ns, UTC]`, отсортировано по возрастанию, без `NaT`)
   - `service` (`str`)
   - `level` (`str`: `DEBUG` / `INFO` / `WARN` / `ERROR` / `CRITICAL`)
   - `status_code` (`int64`)
   - `response_time_ms` (`float64`, без `NaN`/`Inf`)
   - `message` (`str`)
3. **Двухуровневая детекция аномалий (`core/detector.py`):**
   - **Level 1 — Grouped Robust Z-Score:** расчёт отклонения `response_time_ms` по каждому сервису через медиану и MAD (с классическим mean/std fallback при нулевом MAD); односторонняя детекция всплесков задержки.
   - **Level 2 — Multivariate Isolation Forest:** ансамбль на 11 признаках (`response_time_ms`, `z_score`, `is_5xx`, `is_auth_err`, `is_401`, `is_403`, `rolling_auth_count`, `rolling_auth_rate`, `level_weight`, `rolling_error_rate`, `log1p(msg_length)`).
   - **Классификатор:** добавляет 5 колонок (`z_score`, `iforest_pred`, `anomaly_score` [0–100], `is_anomaly`, `anomaly_reason` из 6 категорий).
4. **Аналитика и визуализация (`core/database.py`, `app.py`):**
   - Zero-copy регистрация обогащённого `DataFrame` в DuckDB `:memory:` как виртуальной таблицы `logs`.
   - Выполнение 4 предустановленных SRE-запросов (`PRESET_QUERIES`) и произвольного ANSI SQL с замером времени.
   - Автоматический Root-Cause Analysis (Runbooks `#AUTH-01`, `#DB-01`) и отображение в Streamlit-консоли.
5. **Слепой бенчмарк (`generator/log_generator.py`, `core/evaluator.py`):**
   - Генерация 4 сценариев (`normal`, `brute_force_401`, `db_pool_leak_500`, `mixed_storm`) с изолированным вектором `y_true` (`is_attack`).
   - Жёсткий барьер анти-утечки в `evaluate_detector()`: в `parse_logs()` и `AnomalyDetector` передаются исключительно 6 канонических колонок.

---

## 4. Точки входа
- **Веб-интерфейс (Streamlit):** `streamlit run app.py --server.port=8501`
- **Windows One-Click:** `START_LOGSENTRY.bat` (создаёт venv в `%TEMP%\LogSentry_venv`, ставит пакеты из `offline_packages` с fallback на PyPI и запускает Streamlit)
- **Docker:** `docker-compose up --build` (или `docker build` + `docker run -p 8501:8501`)
- **Тесты и шлюз качества (CLI):** `python -m pytest -q` / `python scripts/check_gate.py`
- **Программный API:** `core.parser.parse_logs`, `core.detector.AnomalyDetector` / `detect_anomalies`, `core.database.LogDatabase`, `core.evaluator.evaluate_detector` / `run_benchmark`, `generator.log_generator.generate_logs_with_ground_truth`.

---

## 5. Архитектурные инварианты (нельзя ломать)
1. **Air-Gapped режим:** полное отсутствие сетевых запросов и телеметрии в коде пайплайна и UI (`STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`, системные/локальные шрифты в CSS).
2. **Контракт Schema Lock:** `parse_logs()` всегда возвращает `DataFrame` с 6 каноническими колонками `CANONICAL_COLUMNS`, UTC-таймстампами по возрастанию, без `NaT`/`NaN`/`Inf` в числовых и временных полях.
3. **Контракт детектора:** `AnomalyDetector.detect()` возвращает копию `DataFrame` (не мутирует входной объект), корректно обрабатывает пустой `DataFrame` и гарантирует 5 выходных колонок (`z_score`, `iforest_pred`, `anomaly_score`, `is_anomaly`, `anomaly_reason`).
4. **Нулевая утечка разметки (Anti-Leakage):** метки `is_attack` / `_is_attack` никогда не должны попадать в `DataFrame`, передаваемый в `parse_logs()` или `AnomalyDetector`.
5. **Безопасность SQL-слоя:** `LogDatabase` работает исключительно в памяти (`:memory:`), корректно перерегистрирует таблицу `logs` и при невалидном SQL возвращает пустой `DataFrame` и текст ошибки, не роняя приложение.
6. **Воспроизводимость:** генератор и оценщик при фиксированном `seed` должны давать воспроизводимые результаты в тестах и бенчмарках.
