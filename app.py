"""
LogSentry — SRE Monitoring Dashboard
Dark green + black cyber theme.
Primary view: Anomaly Detection feed.
Secondary tab: Analytics (telemetry, runbooks, SQL workbench).
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core.database import PRESET_QUERIES, LogDatabase
from core.detector import AnomalyDetector
from core.parser import parse_logs
from generator.log_generator import generate_logs

# ====================================================================
# Page config
# ====================================================================

st.set_page_config(
    page_title="LogSentry",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ====================================================================
# CSS — Dark Green + Black Cyber Theme
# ====================================================================

_CSS = """
<style>
/* ── Root ── */
:root {
    --bg-black:   #060d08;
    --bg-panel:   #0a1a0f;
    --bg-card:    #0f2318;
    --border:     #1a4027;
    --accent:     #00e676;
    --accent-dim: #00a152;
    --accent-faint: #1b5e20;
    --text:       #e0ffe8;
    --text-muted: #66bb6a;
    --danger:     #ff5252;
    --warn:       #ffab40;
    --info:       #40c4ff;
}

/* ── App background ── */
.stApp, .stApp > div {
    background-color: var(--bg-black) !important;
    color: var(--text) !important;
}

/* ── Sidebar ── */
section[data-testid="stSidebar"] {
    background-color: var(--bg-panel) !important;
    border-right: 1px solid var(--border) !important;
}
section[data-testid="stSidebar"] * {
    color: var(--text) !important;
}

/* ── Metric cards ── */
div[data-testid="stMetric"] {
    background: linear-gradient(135deg, var(--bg-card) 0%, var(--bg-panel) 100%);
    border: 1px solid var(--accent-faint);
    border-left: 3px solid var(--accent);
    border-radius: 8px;
    padding: 14px 18px;
}
div[data-testid="stMetric"] label {
    color: var(--text-muted) !important;
    font-size: 0.75rem !important;
    text-transform: uppercase;
    letter-spacing: 0.08em;
}
div[data-testid="stMetric"] div[data-testid="stMetricValue"] {
    color: var(--accent) !important;
    font-size: 1.6rem !important;
    font-weight: 700;
    font-family: 'Courier New', monospace;
}
div[data-testid="stMetric"] div[data-testid="stMetricDelta"] {
    color: var(--text-muted) !important;
}

/* ── Tabs ── */
div[data-testid="stTabs"] > div:first-child {
    border-bottom: 1px solid var(--border) !important;
}
button[data-baseweb="tab"] {
    color: var(--text-muted) !important;
    background: transparent !important;
    font-size: 0.9rem;
    letter-spacing: 0.04em;
}
button[data-baseweb="tab"]:hover {
    color: var(--accent) !important;
}
button[data-baseweb="tab"][aria-selected="true"] {
    color: var(--accent) !important;
    border-bottom: 2px solid var(--accent) !important;
    font-weight: 600;
}

/* ── Inputs ── */
textarea, input,
.stTextArea textarea,
.stTextInput input {
    background-color: var(--bg-card) !important;
    color: var(--text) !important;
    border: 1px solid var(--border) !important;
    border-radius: 6px !important;
}
textarea:focus, input:focus {
    border-color: var(--accent) !important;
    box-shadow: 0 0 6px rgba(0,230,118,0.25) !important;
}

/* ── Selects / multiselects ── */
div[data-baseweb="select"] > div {
    background-color: var(--bg-card) !important;
    border-color: var(--border) !important;
    color: var(--text) !important;
}

/* ── Buttons ── */
.stButton > button {
    background-color: var(--bg-card);
    color: var(--accent);
    border: 1px solid var(--accent-dim);
    border-radius: 6px;
    font-weight: 600;
    letter-spacing: 0.05em;
    transition: all 0.2s;
}
.stButton > button:hover {
    background-color: var(--accent-faint);
    border-color: var(--accent);
    box-shadow: 0 0 12px rgba(0,230,118,0.3);
}
.stDownloadButton > button {
    background-color: var(--bg-card);
    color: var(--accent);
    border: 1px solid var(--accent-dim);
    border-radius: 6px;
}

/* ── DataFrames ── */
.stDataFrame, .stDataFrame > div {
    background-color: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px;
}

/* ── Expanders ── */
details {
    background-color: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px;
}
details summary {
    color: var(--accent) !important;
    font-weight: 600;
}

/* ── Sliders ── */
div[data-testid="stSlider"] div[data-baseweb="slider"] > div:first-child {
    background: var(--accent-faint) !important;
}
div[data-testid="stSlider"] div[role="slider"] {
    background: var(--accent) !important;
    border-color: var(--accent) !important;
}
.stSlider label, .stRadio label, .stCheckbox label {
    color: var(--text) !important;
}

/* ── Anomaly table rows highlight ── */
.anomaly-critical { color: #ff5252 !important; font-weight: 700; }
.anomaly-high     { color: #ffab40 !important; }
.anomaly-medium   { color: #fff176 !important; }

/* ── Section headings ── */
.section-title {
    font-size: 1.05rem;
    font-weight: 700;
    color: var(--accent);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    border-left: 3px solid var(--accent);
    padding-left: 10px;
    margin: 16px 0 10px 0;
}

/* ── Status badge ── */
.badge-anomaly {
    display: inline-block;
    background: rgba(255,82,82,0.15);
    border: 1px solid #ff5252;
    color: #ff5252;
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 0.78rem;
    font-weight: 700;
    letter-spacing: 0.05em;
}
.badge-normal {
    display: inline-block;
    background: rgba(0,230,118,0.1);
    border: 1px solid var(--accent-dim);
    color: var(--accent);
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 0.78rem;
}

/* ── Hero empty state ── */
.hero-empty {
    text-align: center;
    padding: 100px 20px;
}
.hero-empty h1 {
    font-size: 3rem;
    color: var(--accent);
    font-family: 'Courier New', monospace;
    text-shadow: 0 0 20px rgba(0,230,118,0.4);
    margin-bottom: 12px;
}
.hero-empty p {
    color: var(--text-muted);
    font-size: 1.05rem;
    max-width: 480px;
    margin: 0 auto;
}

/* ── Hide Streamlit chrome ── */
#MainMenu {visibility: hidden;}
footer    {visibility: hidden;}
header    {visibility: hidden;}
</style>
"""
st.markdown(_CSS, unsafe_allow_html=True)


# ====================================================================
# Plotly theme helper — dark green / black
# ====================================================================

def _fig_theme(fig: go.Figure, title: str = "") -> go.Figure:
    fig.update_layout(
        paper_bgcolor="#0a1a0f",
        plot_bgcolor="#060d08",
        font_color="#e0ffe8",
        title_text=title,
        title_font=dict(color="#00e676", size=14),
        legend=dict(
            bgcolor="#0f2318",
            bordercolor="#1a4027",
            borderwidth=1,
            font=dict(color="#e0ffe8"),
        ),
        xaxis=dict(gridcolor="#1a4027", zerolinecolor="#1a4027", color="#66bb6a"),
        yaxis=dict(gridcolor="#1a4027", zerolinecolor="#1a4027", color="#66bb6a"),
        margin=dict(l=48, r=20, t=44, b=40),
    )
    return fig


# ====================================================================
# Session state
# ====================================================================

_DEFAULTS: dict[str, Any] = {
    "df_raw": None,
    "df_enriched": None,
    "source_name": "",
}
for _k, _v in _DEFAULTS.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v


# ====================================================================
# Sidebar
# ====================================================================

with st.sidebar:
    st.markdown(
        "<div style='text-align:center; padding:8px 0;'>"
        "<span style='font-size:2rem;'>🛡️</span>"
        "<h2 style='color:#00e676; font-family:Courier New; letter-spacing:0.12em; margin:4px 0;'>LOG SENTRY</h2>"
        "<small style='color:#66bb6a; letter-spacing:0.08em;'>SRE ANOMALY MONITOR</small>"
        "</div>",
        unsafe_allow_html=True,
    )
    st.markdown("<hr style='border-color:#1a4027; margin:12px 0;'>", unsafe_allow_html=True)

    # ── Data source ──
    source = st.radio(
        "Источник данных",
        ["🧪 Синтетика", "📂 Файл"],
        horizontal=True,
    )

    if "Синтетика" in source:
        scenario_map = {
            "Штатный режим": "normal",
            "🔐 Brute-Force 401": "brute_force_401",
            "💥 DB Pool Leak 500": "db_pool_leak_500",
            "⚡ Смешанный шторм": "mixed_storm",
        }
        scenario_label = st.selectbox("Сценарий атаки", list(scenario_map.keys()))
        num_records = st.slider("Количество записей", 200, 5000, 1000, step=100)

        if st.button("▶  СГЕНЕРИРОВАТЬ", use_container_width=True):
            with st.spinner("Генерация логов..."):
                raw = generate_logs(
                    num_records=num_records,
                    scenario=scenario_map[scenario_label],
                )
            st.session_state["df_raw"] = raw
            st.session_state["df_enriched"] = None
            st.session_state["source_name"] = scenario_label
            st.rerun()
    else:
        uploaded = st.file_uploader(
            "Загрузите лог-файл",
            type=["log", "txt", "json", "ndjson", "csv"],
        )
        if uploaded is not None:
            with st.spinner("Парсинг..."):
                raw = parse_logs(uploaded)
            st.session_state["df_raw"] = raw
            st.session_state["df_enriched"] = None
            st.session_state["source_name"] = uploaded.name
            if not raw.empty:
                ts_min = raw["timestamp"].min().strftime("%Y-%m-%d %H:%M")
                ts_max = raw["timestamp"].max().strftime("%Y-%m-%d %H:%M")
                st.caption(f"📄 `{uploaded.name}` · {len(raw):,} строк")
                st.caption(f"⏱ {ts_min} → {ts_max}")
            st.rerun()

    st.markdown("<hr style='border-color:#1a4027; margin:12px 0;'>", unsafe_allow_html=True)

    # ── ML settings ──
    st.markdown("**⚙️ ML-детектор**")
    z_threshold = st.slider("Z-Score порог", 2.0, 5.0, 3.0, step=0.1)
    contamination = st.slider("Contamination (IF)", 0.01, 0.20, 0.05, step=0.01)

    st.markdown("<hr style='border-color:#1a4027; margin:12px 0;'>", unsafe_allow_html=True)

    # ── Filters ──
    st.markdown("**🔍 Фильтры**")
    filter_services: list[str] = []
    filter_levels: list[str] = []
    if st.session_state["df_raw"] is not None and not st.session_state["df_raw"].empty:
        all_services = sorted(st.session_state["df_raw"]["service"].unique().tolist())
        filter_services = st.multiselect("Сервис", all_services, default=all_services)
        all_levels = sorted(st.session_state["df_raw"]["level"].unique().tolist())
        filter_levels = st.multiselect("Level", all_levels, default=all_levels)


# ====================================================================
# Empty state
# ====================================================================

if st.session_state["df_raw"] is None or st.session_state["df_raw"].empty:
    st.markdown(
        """
        <div class="hero-empty">
          <h1>[ LOG SENTRY ]</h1>
          <p>Выберите источник данных в боковой панели:<br>
          сгенерируйте синтетический поток или загрузите файл логов.</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.stop()


# ====================================================================
# Data pipeline: filter → detect → register
# ====================================================================

df_raw: pd.DataFrame = st.session_state["df_raw"].copy()

if filter_services:
    df_raw = df_raw[df_raw["service"].isin(filter_services)]
if filter_levels:
    df_raw = df_raw[df_raw["level"].isin(filter_levels)]

if df_raw.empty:
    st.warning("⚠️ Все записи отфильтрованы. Ослабьте фильтры в боковой панели.")
    st.stop()

detector = AnomalyDetector(z_threshold=z_threshold, contamination=contamination)
df: pd.DataFrame = detector.detect(df_raw)
st.session_state["df_enriched"] = df

db = LogDatabase()
db.register(df)

# Compute metrics using our actual get_summary_metrics() keys
metrics = detector.get_summary_metrics(df)

total_records   = metrics["total_records"]
anomaly_count   = metrics["anomaly_count"]
anomaly_rate    = metrics["anomaly_rate_pct"]
avg_latency     = metrics["avg_latency_ms"]
p95_latency     = metrics["p95_latency_ms"]
error_rate      = metrics["error_rate_pct"]

# Extra metrics computed directly from df
auth_failures   = int((df["status_code"].isin([401, 403])).sum())
errors_5xx      = int((df["status_code"] >= 500).sum())
p99_latency     = round(float(df["response_time_ms"].quantile(0.99)), 1)


# ====================================================================
# Header bar
# ====================================================================

src_name = st.session_state["source_name"]
st.markdown(
    f"<div style='display:flex; align-items:center; gap:12px; margin-bottom:4px;'>"
    f"<span style='font-size:1.5rem;'>🛡️</span>"
    f"<span style='font-size:1.2rem; font-weight:700; color:#00e676; font-family:Courier New;'>"
    f"LOG SENTRY</span>"
    f"<span style='color:#66bb6a; font-size:0.9rem;'>│</span>"
    f"<span style='color:#e0ffe8; font-size:0.95rem;'>{src_name}</span>"
    f"</div>",
    unsafe_allow_html=True,
)

# ── KPI Row ──
k1, k2, k3, k4, k5, k6 = st.columns(6)
k1.metric("📦 Всего записей",        f"{total_records:,}")
k2.metric("🚨 Аномалий",             f"{anomaly_count:,}", f"{anomaly_rate:.1f}%")
k3.metric("❌ Ошибки 5xx",           f"{errors_5xx:,}",   f"{error_rate:.1f}%")
k4.metric("🔐 Auth failures 401/403", f"{auth_failures:,}")
k5.metric("⏱ avg / p95 латентность", f"{avg_latency:.0f} / {p95_latency:.0f} ms")
k6.metric("📊 p99 латентность",      f"{p99_latency:.0f} ms")

st.markdown("<hr style='border-color:#1a4027; margin:6px 0 14px 0;'>", unsafe_allow_html=True)


# ====================================================================
# Main tabs: [АНОМАЛИИ (primary)] [АНАЛИТИКА (secondary)]
# ====================================================================

tab_anomalies, tab_analytics = st.tabs([
    "🚨  АНОМАЛИИ — Главный экран",
    "📊  АНАЛИТИКА — Телеметрия · Runbooks · SQL",
])


# ====================================================================
# TAB 1 — ANOMALIES (PRIMARY WINDOW)
# ====================================================================

with tab_anomalies:

    df_anom = df[df["is_anomaly"]].copy()

    # ── Top summary ──
    col_stat, col_score = st.columns([3, 2])

    with col_stat:
        # Reason breakdown bar
        if not df_anom.empty:
            reason_counts = df_anom["anomaly_reason"].value_counts().reset_index()
            reason_counts.columns = ["reason", "count"]
            fig_reasons = px.bar(
                reason_counts,
                x="count", y="reason",
                orientation="h",
                color="count",
                color_continuous_scale=["#1b5e20", "#00a152", "#00e676"],
                labels={"count": "Количество", "reason": ""},
            )
            fig_reasons.update_coloraxes(showscale=False)
            _fig_theme(fig_reasons, "Классификация аномалий")
            st.plotly_chart(fig_reasons, use_container_width=True)
        else:
            st.success("✅ Аномалий не обнаружено в текущем датасете.")

    with col_score:
        # Anomaly score distribution
        if not df_anom.empty:
            fig_score = px.histogram(
                df_anom,
                x="anomaly_score",
                nbins=20,
                color_discrete_sequence=["#00e676"],
                labels={"anomaly_score": "Anomaly Score", "count": ""},
            )
            _fig_theme(fig_score, "Распределение Anomaly Score")
            st.plotly_chart(fig_score, use_container_width=True)

    st.markdown(
        "<div class='section-title'>ЛЕНТА АНОМАЛИЙ (реального времени)</div>",
        unsafe_allow_html=True,
    )

    if df_anom.empty:
        st.info("В текущем датасете аномалий не найдено. Попробуйте сценарий «Смешанный шторм».")
    else:
        # ── Filters for anomaly feed ──
        fa_col1, fa_col2, fa_col3 = st.columns([2, 2, 1])
        with fa_col1:
            anom_services = sorted(df_anom["service"].unique().tolist())
            sel_svc = st.multiselect(
                "Сервис", anom_services, default=anom_services, key="anom_svc"
            )
        with fa_col2:
            anom_reasons = sorted(df_anom["anomaly_reason"].unique().tolist())
            sel_reason = st.multiselect(
                "Тип аномалии", anom_reasons, default=anom_reasons, key="anom_reason"
            )
        with fa_col3:
            min_score = st.slider("Мин. Score", 0, 100, 0, key="anom_score_min")

        # Apply feed filters
        feed = df_anom.copy()
        if sel_svc:
            feed = feed[feed["service"].isin(sel_svc)]
        if sel_reason:
            feed = feed[feed["anomaly_reason"].isin(sel_reason)]
        feed = feed[feed["anomaly_score"] >= min_score]
        feed = feed.sort_values("anomaly_score", ascending=False)

        st.caption(f"Показано **{len(feed):,}** аномалий из {len(df_anom):,}")

        # ── Anomaly timeline chart ──
        df_ts_a = feed.copy()
        df_ts_a["minute"] = df_ts_a["timestamp"].dt.floor("min")
        ts_agg_a = df_ts_a.groupby(["minute", "anomaly_reason"]).size().reset_index(name="count")

        if not ts_agg_a.empty:
            fig_tl = px.bar(
                ts_agg_a,
                x="minute",
                y="count",
                color="anomaly_reason",
                color_discrete_map={
                    "HTTP 5xx + Latency Spike":           "#ff5252",
                    "Server Error (HTTP 5xx)":            "#ff7043",
                    "Auth / Brute-Force Pattern (401/403)": "#ffab40",
                    "High Latency Spike (Z-Score)":       "#fff176",
                    "Multivariate Anomaly (Isolation Forest)": "#40c4ff",
                    "Normal": "#00e676",
                },
                labels={"minute": "", "count": "Аномалии", "anomaly_reason": ""},
                barmode="stack",
            )
            _fig_theme(fig_tl, "Хронология аномалий (по минутам)")
            st.plotly_chart(fig_tl, use_container_width=True)

        # ── Anomaly scatter: latency vs z_score ──
        if len(feed) >= 5:
            fig_sc = px.scatter(
                feed,
                x="response_time_ms",
                y="z_score",
                color="anomaly_reason",
                size="anomaly_score",
                hover_data=["service", "status_code", "message"],
                color_discrete_map={
                    "HTTP 5xx + Latency Spike":           "#ff5252",
                    "Server Error (HTTP 5xx)":            "#ff7043",
                    "Auth / Brute-Force Pattern (401/403)": "#ffab40",
                    "High Latency Spike (Z-Score)":       "#fff176",
                    "Multivariate Anomaly (Isolation Forest)": "#40c4ff",
                },
                labels={"response_time_ms": "Latency (ms)", "z_score": "Z-Score"},
                size_max=30,
            )
            _fig_theme(fig_sc, "Пространство аномалий: Latency × Z-Score")
            st.plotly_chart(fig_sc, use_container_width=True)

        # ── Anomaly feed table ──
        st.markdown(
            "<div class='section-title'>ДЕТАЛЬНАЯ ТАБЛИЦА АНОМАЛИЙ</div>",
            unsafe_allow_html=True,
        )

        display_cols = [
            "timestamp", "service", "level", "status_code",
            "response_time_ms", "z_score", "anomaly_score",
            "anomaly_reason", "message",
        ]
        feed_display = feed[display_cols].copy()
        feed_display["timestamp"] = feed_display["timestamp"].dt.strftime("%H:%M:%S.%f").str[:-3]
        feed_display["anomaly_score"] = feed_display["anomaly_score"].round(1)
        feed_display["z_score"] = feed_display["z_score"].round(2)
        feed_display["response_time_ms"] = feed_display["response_time_ms"].round(1)
        feed_display["message"] = feed_display["message"].str[:80]

        st.dataframe(
            feed_display,
            use_container_width=True,
            height=420,
            column_config={
                "timestamp":        st.column_config.TextColumn("Time", width=90),
                "service":          st.column_config.TextColumn("Service", width=140),
                "level":            st.column_config.TextColumn("Level", width=75),
                "status_code":      st.column_config.NumberColumn("Code", width=60, format="%d"),
                "response_time_ms": st.column_config.NumberColumn("Latency ms", width=90, format="%.1f"),
                "z_score":          st.column_config.NumberColumn("Z-Score", width=80, format="%.2f"),
                "anomaly_score":    st.column_config.ProgressColumn(
                    "Score", min_value=0, max_value=100, format="%.1f", width=120
                ),
                "anomaly_reason":   st.column_config.TextColumn("Reason", width=240),
                "message":          st.column_config.TextColumn("Message", width=320),
            },
        )

        # ── Download ──
        csv_bytes = feed.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇  Скачать аномалии (CSV)",
            data=csv_bytes,
            file_name="logsentry_anomalies.csv",
            mime="text/csv",
            use_container_width=False,
        )

        # ── Per-service anomaly heatmap ──
        st.markdown(
            "<div class='section-title'>АНОМАЛИИ ПО СЕРВИСАМ</div>",
            unsafe_allow_html=True,
        )
        svc_reason = (
            feed.groupby(["service", "anomaly_reason"])
            .size()
            .reset_index(name="count")
        )
        if not svc_reason.empty:
            fig_heat = px.bar(
                svc_reason,
                x="service",
                y="count",
                color="anomaly_reason",
                color_discrete_map={
                    "HTTP 5xx + Latency Spike":           "#ff5252",
                    "Server Error (HTTP 5xx)":            "#ff7043",
                    "Auth / Brute-Force Pattern (401/403)": "#ffab40",
                    "High Latency Spike (Z-Score)":       "#fff176",
                    "Multivariate Anomaly (Isolation Forest)": "#40c4ff",
                },
                barmode="stack",
                labels={"service": "Сервис", "count": "Аномалии", "anomaly_reason": ""},
            )
            _fig_theme(fig_heat, "Аномалии по сервисам")
            st.plotly_chart(fig_heat, use_container_width=True)


# ====================================================================
# TAB 2 — ANALYTICS (TELEMETRY + RUNBOOKS + SQL)
# ====================================================================

with tab_analytics:

    inner_tab1, inner_tab2, inner_tab3 = st.tabs([
        "📈 Телеметрия",
        "🚨 SRE Runbooks",
        "🗄️ SQL Workbench",
    ])

    # ──────────────────────────────────────────────────────────────────
    # INNER TAB 1 — Telemetry
    # ──────────────────────────────────────────────────────────────────
    with inner_tab1:

        # Time-series overview
        df_ts = df.copy()
        df_ts["minute"] = df_ts["timestamp"].dt.floor("min")
        ts_agg = df_ts.groupby("minute").agg(
            total=("timestamp", "size"),
            errors_5xx=("status_code", lambda s: (s >= 500).sum()),
            auth_err=("status_code", lambda s: s.isin([401, 403]).sum()),
            anomalies=("is_anomaly", "sum"),
        ).reset_index()

        fig_ts = go.Figure()
        fig_ts.add_trace(go.Scatter(
            x=ts_agg["minute"], y=ts_agg["total"],
            mode="lines", name="Всего",
            line=dict(color="#00e676", width=2),
        ))
        fig_ts.add_trace(go.Scatter(
            x=ts_agg["minute"], y=ts_agg["errors_5xx"],
            mode="lines", name="5xx Ошибки",
            line=dict(color="#ff5252", width=2, dash="dot"),
        ))
        fig_ts.add_trace(go.Scatter(
            x=ts_agg["minute"], y=ts_agg["auth_err"],
            mode="lines", name="401/403",
            line=dict(color="#ffab40", width=1.5, dash="dash"),
        ))
        fig_ts.add_trace(go.Scatter(
            x=ts_agg["minute"], y=ts_agg["anomalies"],
            mode="lines+markers", name="Аномалии",
            line=dict(color="#ff5252", width=2),
            marker=dict(size=5, color="#ff5252"),
        ))
        _fig_theme(fig_ts, "Поток событий (по минутам)")
        st.plotly_chart(fig_ts, use_container_width=True)

        col_lat, col_dist = st.columns(2)

        with col_lat:
            # Latency per service box
            fig_box = px.box(
                df,
                x="service",
                y="response_time_ms",
                color="service",
                color_discrete_sequence=["#00e676", "#00a152", "#40c4ff", "#ffab40", "#ff5252"],
                labels={"response_time_ms": "Latency (ms)", "service": ""},
            )
            fig_box.update_traces(boxmean=True)
            _fig_theme(fig_box, "Распределение задержек по сервисам")
            st.plotly_chart(fig_box, use_container_width=True)

        with col_dist:
            # Status code distribution
            sc_counts = df["status_code"].value_counts().reset_index()
            sc_counts.columns = ["code", "count"]
            sc_counts["code"] = sc_counts["code"].astype(str)
            color_map = {
                "200": "#00e676", "201": "#00c853",
                "400": "#ffab40", "401": "#ff6d00", "403": "#ff6d00", "404": "#ffd740",
                "500": "#ff5252", "502": "#ff1744", "503": "#ff1744", "504": "#d50000",
            }
            fig_sc = px.pie(
                sc_counts,
                names="code",
                values="count",
                color="code",
                color_discrete_map=color_map,
                hole=0.45,
            )
            _fig_theme(fig_sc, "Распределение HTTP-кодов")
            fig_sc.update_traces(textfont=dict(color="#e0ffe8"))
            st.plotly_chart(fig_sc, use_container_width=True)

        # Latency heatmap over time
        df_hm = df.copy()
        df_hm["minute"] = df_hm["timestamp"].dt.floor("min")
        hm_data = df_hm.groupby(["minute", "service"])["response_time_ms"].mean().reset_index()
        if not hm_data.empty:
            hm_pivot = hm_data.pivot(index="service", columns="minute", values="response_time_ms")
            fig_hm = px.imshow(
                hm_pivot,
                color_continuous_scale="Greens",
                aspect="auto",
                labels={"x": "Время", "y": "Сервис", "color": "Avg Latency ms"},
            )
            _fig_theme(fig_hm, "Тепловая карта задержек (сервис × время)")
            fig_hm.update_layout(
                coloraxis_colorbar=dict(tickfont=dict(color="#e0ffe8"), title=dict(font=dict(color="#e0ffe8")))
            )
            st.plotly_chart(fig_hm, use_container_width=True)

        # SLA table
        st.markdown("<div class='section-title'>SLA ОТЧЁТ ПО СЕРВИСАМ</div>", unsafe_allow_html=True)
        sla_df, _, _ = db.execute_query(PRESET_QUERIES["SLA Latency Percentiles by Service"])
        if sla_df is not None and not sla_df.empty:
            st.dataframe(sla_df, use_container_width=True, height=200)

    # ──────────────────────────────────────────────────────────────────
    # INNER TAB 2 — SRE Runbooks
    # ──────────────────────────────────────────────────────────────────
    with inner_tab2:

        df_anom_rb = df[df["is_anomaly"]].copy()
        has_brute = df_anom_rb["anomaly_reason"].str.contains("Auth|Brute", case=False, na=False).any()
        has_db    = df_anom_rb["anomaly_reason"].str.contains("5xx|Server|Latency", case=False, na=False).any()

        if df_anom_rb.empty:
            st.success("✅ Система в норме — аномалий не обнаружено.")
        else:
            st.markdown(
                f"<div style='padding:10px 16px; background:rgba(255,82,82,0.08); border:1px solid #ff5252; "
                f"border-radius:8px; margin-bottom:16px;'>"
                f"<span style='color:#ff5252; font-weight:700; font-size:1rem;'>⚠ ИНЦИДЕНТ АКТИВЕН</span>"
                f"<span style='color:#e0ffe8; margin-left:12px;'>Обнаружено {len(df_anom_rb):,} аномалий</span>"
                f"</div>",
                unsafe_allow_html=True,
            )

        # ── Brute Force Runbook ──
        with st.expander("🔐 Runbook: Auth Brute-Force / Credential Stuffing", expanded=has_brute):
            if has_brute:
                auth_df = df_anom_rb[df_anom_rb["status_code"].isin([401, 403])].copy()
                st.markdown(
                    f"**Статус:** <span class='badge-anomaly'>КРИТИЧНО — {len(auth_df):,} атакующих запросов</span>",
                    unsafe_allow_html=True,
                )
                # Extract suspicious IPs
                ip_series = auth_df["message"].str.extract(
                    r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
                )[0].dropna()
                if not ip_series.empty:
                    top_ips = ip_series.value_counts().head(10)
                    st.markdown("**🚩 Подозрительные IP-адреса:**")
                    ip_df = top_ips.reset_index()
                    ip_df.columns = ["IP-адрес", "Запросов"]
                    st.dataframe(ip_df, use_container_width=True, height=220)

                st.markdown("""
**📋 Порядок реагирования (SRE Runbook #AUTH-01):**

1. **Немедленно** заблокировать топ IP-адреса через WAF/nginx deny:
   ```nginx
   deny 185.220.101.42;
   deny 45.155.205.233;
   ```
2. Включить **rate-limiting** на `/api/v1/auth/login` (≤ 5 req/min/IP).
3. Проверить, не скомпрометированы ли аккаунты:
   ```sql
   SELECT user_id, COUNT(*) AS fails, MAX(ts) AS last_attempt
   FROM auth_events WHERE status=401 AND ts > NOW() - INTERVAL '1h'
   GROUP BY user_id HAVING COUNT(*) > 10 ORDER BY fails DESC;
   ```
4. Включить **MFA-принудительно** для аккаунтов с более чем 3 неудачными входами за час.
5. Уведомить Security-команду через PagerDuty escalation policy **SEV-2**.
6. Создать Jira-тикет с тегом `security/brute-force`.
""")
            else:
                st.success("✅ Auth аномалий не обнаружено.")

        # ── DB Pool Leak Runbook ──
        with st.expander("💾 Runbook: DB Connection Pool Exhaustion / 5xx Degradation", expanded=has_db):
            if has_db:
                db_df = df_anom_rb[df_anom_rb["status_code"] >= 500].copy()
                affected = db_df["service"].unique().tolist()
                max_lat  = df_anom_rb["response_time_ms"].max()
                st.markdown(
                    f"**Статус:** <span class='badge-anomaly'>КРИТИЧНО — p(max)={max_lat:.0f}мс, "
                    f"затронуты: {', '.join(affected)}</span>",
                    unsafe_allow_html=True,
                )
                # Degradation timeline
                db_df["minute"] = db_df["timestamp"].dt.floor("min")
                deg_ts = db_df.groupby("minute")["response_time_ms"].mean().reset_index()
                if len(deg_ts) >= 2:
                    fig_deg = go.Figure(go.Scatter(
                        x=deg_ts["minute"],
                        y=deg_ts["response_time_ms"],
                        mode="lines+markers",
                        line=dict(color="#ff5252", width=2),
                        marker=dict(size=6, color="#ff5252"),
                        fill="tozeroy",
                        fillcolor="rgba(255,82,82,0.1)",
                    ))
                    _fig_theme(fig_deg, "Деградация задержек (затронутые сервисы)")
                    st.plotly_chart(fig_deg, use_container_width=True)

                st.markdown("""
**📋 Порядок реагирования (SRE Runbook #DB-01):**

1. **Диагностика пула соединений** (HikariCP / pgBouncer):
   ```bash
   # PostgreSQL — текущие соединения
   psql -c "SELECT count(*), state FROM pg_stat_activity GROUP BY state;"
   # HikariCP — через JMX или actuator
   curl http://app-host:8080/actuator/metrics/hikaricp.connections.active
   ```
2. Проверить **idle-in-transaction** сессии и прибить зависшие:
   ```sql
   SELECT pg_terminate_backend(pid)
   FROM pg_stat_activity
   WHERE state = 'idle in transaction'
     AND state_change < NOW() - INTERVAL '5 min';
   ```
3. Временно **увеличить пул** в `application.yml`:
   ```yaml
   spring.datasource.hikari.maximum-pool-size: 50
   spring.datasource.hikari.connection-timeout: 10000
   ```
4. Если pool исчерпан — **рестарт app-pods** (rolling, без downtime):
   ```bash
   kubectl rollout restart deployment/payment-gateway -n production
   ```
5. Проверить и оптимизировать медленные запросы через `pg_stat_statements`.
6. Escalation: **SEV-1** если деградация > 30 минут.
""")
            else:
                st.success("✅ DB/5xx аномалий не обнаружено.")

        # ── All Clear ──
        if not has_brute and not has_db and df_anom_rb.empty:
            st.markdown(
                "<div style='text-align:center; padding:40px;'>"
                "<span style='font-size:3rem;'>✅</span>"
                "<h3 style='color:#00e676; font-family:Courier New;'>СИСТЕМА В НОРМЕ</h3>"
                "<p style='color:#66bb6a;'>Все сервисы работают в штатном режиме. Аномалий не обнаружено.</p>"
                "</div>",
                unsafe_allow_html=True,
            )

    # ──────────────────────────────────────────────────────────────────
    # INNER TAB 3 — SQL Workbench
    # ──────────────────────────────────────────────────────────────────
    with inner_tab3:
        st.markdown(
            "<div class='section-title'>DuckDB SQL WORKBENCH</div>",
            unsafe_allow_html=True,
        )
        st.caption("Таблица `logs` содержит все 11 полей (6 базовых + 5 детектора). DuckDB в памяти.")

        # Preset buttons
        preset_cols = st.columns(len(PRESET_QUERIES))
        selected_preset_sql = ""
        for idx, (preset_name, preset_sql) in enumerate(PRESET_QUERIES.items()):
            if preset_cols[idx].button(f"📌 {preset_name}", use_container_width=True):
                selected_preset_sql = preset_sql

        sql_query = st.text_area(
            "SQL-запрос",
            value=selected_preset_sql or "SELECT service, COUNT(*) AS total,\n  ROUND(AVG(response_time_ms), 1) AS avg_ms,\n  SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END) AS anomalies\nFROM logs\nGROUP BY service\nORDER BY anomalies DESC;",
            height=160,
            key="sql_input",
            placeholder="SELECT * FROM logs WHERE is_anomaly = true LIMIT 20;",
        )

        run_col, clear_col = st.columns([1, 6])
        run_sql = run_col.button("▶  RUN", use_container_width=True)
        clear_col.markdown("")

        if run_sql and sql_query.strip():
            result_df, elapsed_ms, error = db.execute_query(sql_query)
            if error:
                st.error(f"❌ DuckDB error: {error}")
            else:
                st.success(f"✅ Выполнено за **{elapsed_ms:.1f} мс** · {len(result_df):,} строк")
                st.dataframe(result_df, use_container_width=True, height=360)
                if not result_df.empty:
                    csv_sql = result_df.to_csv(index=False).encode("utf-8")
                    st.download_button(
                        "⬇  Скачать результат (CSV)",
                        data=csv_sql,
                        file_name="logsentry_query_result.csv",
                        mime="text/csv",
                    )

        # ── Schema reference ──
        with st.expander("📋 Схема таблицы `logs`"):
            schema_data = {
                "Колонка":  ["timestamp", "service", "level", "status_code",
                             "response_time_ms", "message",
                             "z_score", "iforest_pred", "anomaly_score",
                             "is_anomaly", "anomaly_reason"],
                "Тип":      ["datetime64[us, UTC]", "VARCHAR", "VARCHAR", "BIGINT",
                             "DOUBLE", "VARCHAR",
                             "DOUBLE", "BIGINT", "DOUBLE", "BOOLEAN", "VARCHAR"],
                "Описание": [
                    "UTC-метка события",
                    "Имя микросервиса / хост / IP",
                    "INFO / WARN / ERROR / CRITICAL / DEBUG",
                    "HTTP-код ответа",
                    "Задержка в миллисекундах",
                    "Текст сообщения / URI / стектрейс",
                    "Robust Z-Score задержки (сервисный контекст)",
                    "1=норма, -1=аномалия (Isolation Forest)",
                    "Нормализованный балл 0.0–100.0",
                    "Итоговый флаг аномалии",
                    "Классификация причины аномалии",
                ],
            }
            st.dataframe(pd.DataFrame(schema_data), use_container_width=True, height=340)
