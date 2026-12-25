"""LogSentry — Enterprise SOC & Grafana Dark-Slate SRE Console.

Offline-first Streamlit + Plotly dashboard implementing:
- Matched .streamlit/config.toml Dark-Slate (#0B0F19) + Cyan (#06B6D4) theme
- Branded sidebar with AIR-GAPPED status pill and compact selectbox filters
- SOC header bar with CI & zero-egress badges + 4 custom HTML/CSS KPI cards
- Overlap-free Plotly charts with HTML headers, top horizontal legends, and thresholds
- Compact single-row Detected Anomaly Feed with full-width non-truncated table
- Blind ML Benchmark, SRE Runbooks, and DuckDB SQL Workbench
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sklearn.metrics import f1_score

from core.database import PRESET_QUERIES, LogDatabase
from core.detector import AnomalyDetector
from core.evaluator import run_benchmark
from core.mitre import MITRE_NONE_PLACEHOLDER, get_runbook_mitre_techniques
from core.parser import LogParser, parse_logs
from core.reporter import export_html, export_json, export_sarif
from core.responder import SafeResponder
from core.stream import StreamAlert
from generator.log_generator import generate_logs_with_ground_truth

# ====================================================================
# Page Configuration
# ====================================================================

st.set_page_config(
    page_title="LogSentry // SOC Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ====================================================================
# Design Tokens & Offline-First CSS
# ====================================================================

PALETTE = {
    "bg": "#0B0F19",
    "card": "#111827",
    "border": "#1F2937",
    "text": "#F8FAFC",
    "muted": "#9CA3AF",
    "cyan": "#06B6D4",
    "amber": "#F59E0B",
    "red": "#EF4444",
    "emerald": "#10B981",
}

SEVERITY_COLORS: dict[str, str] = {
    "Normal": "#10B981",
    "Warning": "#F59E0B",
    "Critical": "#EF4444",
}

THREAT_COLORS: dict[str, str] = {
    "HTTP 5xx + Latency Spike": "#EF4444",
    "Server Error (HTTP 5xx)": "#F87171",
    "Auth / Brute-Force Pattern (401/403)": "#F59E0B",
    "High Latency Spike (Z-Score)": "#FBBF24",
    "Multivariate Anomaly (Isolation Forest)": "#06B6D4",
    "Normal": "#10B981",
}

_FONT_SANS = "'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif"
_FONT_MONO = "'JetBrains Mono', 'Consolas', 'Courier New', monospace"

_SOC_CSS = f"""
<style>
/* ---- Canvas & Typography ---- */
.stApp, .stApp > div, [data-testid="stAppViewContainer"] {{
    background-color: {PALETTE["bg"]} !important;
    color: {PALETTE["text"]} !important;
    font-family: {_FONT_SANS};
}}

.block-container {{
    padding-top: 1.0rem !important;
    padding-bottom: 1.5rem !important;
    max-width: 100% !important;
}}

/* ---- Sidebar ---- */
section[data-testid="stSidebar"] {{
    background-color: {PALETTE["card"]} !important;
    border-right: 1px solid {PALETTE["border"]} !important;
}}
section[data-testid="stSidebar"] .stMarkdown,
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] span,
section[data-testid="stSidebar"] p {{
    color: {PALETTE["text"]} !important;
    font-family: {_FONT_SANS};
}}

/* ---- Sidebar Brand Card ---- */
.sb-brand-card {{
    background: linear-gradient(180deg, #0F172A 0%, {PALETTE["card"]} 100%);
    border: 1px solid {PALETTE["border"]};
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 12px;
}}
.sb-brand-top {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 8px;
}}
.sb-brand-left {{
    display: flex;
    align-items: center;
    gap: 8px;
}}
.sb-brand-name {{
    font-family: {_FONT_MONO};
    font-size: 1.08rem;
    font-weight: 700;
    color: {PALETTE["text"]};
    letter-spacing: 0.04em;
}}
.sb-brand-ver {{
    font-family: {_FONT_MONO};
    font-size: 0.68rem;
    color: {PALETTE["cyan"]};
    background: rgba(6, 182, 212, 0.10);
    border: 1px solid rgba(6, 182, 212, 0.35);
    border-radius: 4px;
    padding: 1px 6px;
}}
.sb-airgap-pill {{
    display: block;
    text-align: center;
    font-family: {_FONT_MONO};
    font-size: 0.70rem;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: {PALETTE["emerald"]};
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid {PALETTE["emerald"]};
    border-radius: 5px;
    padding: 4px 8px;
}}

/* ---- Hide Default Streamlit Chrome ---- */
#MainMenu, footer, header {{
    visibility: hidden;
    height: 0;
}}

/* ---- Top Main Header ---- */
.soc-header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background-color: {PALETTE["card"]};
    border: 1px solid {PALETTE["border"]};
    border-radius: 8px;
    padding: 12px 18px;
    margin-bottom: 14px;
}}
.soc-header-title {{
    font-family: {_FONT_MONO};
    font-size: 1.12rem;
    font-weight: 700;
    color: {PALETTE["text"]};
    letter-spacing: 0.02em;
    line-height: 1.25;
}}
.soc-header-sub {{
    font-family: {_FONT_SANS};
    font-size: 0.80rem;
    color: {PALETTE["muted"]};
    margin-top: 2px;
}}
.soc-header-badges {{
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
}}
.pill-pytest {{
    font-family: {_FONT_MONO};
    font-size: 0.73rem;
    font-weight: 700;
    color: {PALETTE["emerald"]};
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid {PALETTE["emerald"]};
    border-radius: 5px;
    padding: 4px 10px;
}}
.pill-egress {{
    font-family: {_FONT_MONO};
    font-size: 0.73rem;
    font-weight: 600;
    color: #CBD5E1;
    background: #1E293B;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 4px 10px;
}}

/* ---- KPI Card Grid ---- */
.kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 14px;
}}
@media (max-width: 900px) {{
    .kpi-grid {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}
.kpi-card {{
    background-color: {PALETTE["card"]};
    border: 1px solid {PALETTE["border"]};
    border-radius: 8px;
    padding: 12px 16px;
    display: flex;
    flex-direction: column;
    gap: 4px;
}}
.kpi-label {{
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: {PALETTE["muted"]};
}}
.kpi-value {{
    font-family: {_FONT_MONO};
    font-size: 1.55rem;
    font-weight: 700;
    line-height: 1.2;
}}
.kpi-sub {{
    font-family: {_FONT_MONO};
    font-size: 0.74rem;
    color: {PALETTE["muted"]};
}}

/* ---- Chart Header Card (above Plotly figures) ---- */
.chart-hdr {{
    border-left: 3px solid {PALETTE["cyan"]};
    padding: 2px 0 2px 10px;
    margin: 4px 0 2px 0;
}}
.chart-hdr-title {{
    font-size: 0.92rem;
    font-weight: 700;
    color: {PALETTE["text"]};
    line-height: 1.25;
}}
.chart-hdr-sub {{
    font-family: {_FONT_MONO};
    font-size: 0.73rem;
    color: {PALETTE["muted"]};
    margin-top: 2px;
}}

/* ---- Section Headings ---- */
.soc-section {{
    font-size: 0.80rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: {PALETTE["cyan"]};
    border-left: 3px solid {PALETTE["cyan"]};
    padding-left: 10px;
    margin: 14px 0 8px 0;
}}

/* ---- Incident Cards & Badges ---- */
.incident-card {{
    background-color: {PALETTE["card"]};
    border: 1px solid {PALETTE["border"]};
    border-radius: 8px;
    padding: 14px 16px;
    margin-bottom: 12px;
}}
.badge {{
    display: inline-block;
    font-family: {_FONT_MONO};
    font-size: 0.72rem;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 4px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
}}
.badge-critical {{
    background: rgba(239, 68, 68, 0.14);
    border: 1px solid {PALETTE["red"]};
    color: {PALETTE["red"]};
}}
.badge-high {{
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid {PALETTE["amber"]};
    color: {PALETTE["amber"]};
}}
.badge-ok {{
    background: rgba(16, 185, 129, 0.14);
    border: 1px solid {PALETTE["emerald"]};
    color: {PALETTE["emerald"]};
}}

/* ---- Tabs (Grafana style) ---- */
div[data-testid="stTabs"] > div:first-child {{
    border-bottom: 1px solid {PALETTE["border"]} !important;
    gap: 6px;
}}
button[data-baseweb="tab"] {{
    background-color: transparent !important;
    color: {PALETTE["muted"]} !important;
    font-family: {_FONT_SANS};
    font-size: 0.88rem !important;
    font-weight: 600 !important;
    padding: 8px 14px !important;
    border-bottom: 2px solid transparent !important;
}}
button[data-baseweb="tab"]:hover {{
    color: {PALETTE["text"]} !important;
}}
button[data-baseweb="tab"][aria-selected="true"] {{
    color: {PALETTE["cyan"]} !important;
    border-bottom: 2px solid {PALETTE["cyan"]} !important;
}}

/* ---- Inputs, Selects, DataFrames, Expanders ---- */
textarea, input,
.stTextArea textarea,
.stTextInput input {{
    background-color: {PALETTE["card"]} !important;
    color: {PALETTE["text"]} !important;
    border: 1px solid {PALETTE["border"]} !important;
    border-radius: 6px !important;
    font-family: {_FONT_MONO} !important;
    font-size: 0.84rem !important;
}}
textarea:focus, input:focus {{
    border-color: {PALETTE["cyan"]} !important;
    box-shadow: 0 0 0 1px {PALETTE["cyan"]} !important;
}}
div[data-baseweb="select"] > div {{
    background-color: {PALETTE["bg"]} !important;
    border: 1px solid {PALETTE["border"]} !important;
    color: {PALETTE["text"]} !important;
    border-radius: 6px !important;
}}
.stDataFrame, [data-testid="stDataFrame"] {{
    background-color: {PALETTE["card"]} !important;
    border: 1px solid {PALETTE["border"]} !important;
    border-radius: 8px !important;
}}
details {{
    background-color: {PALETTE["card"]} !important;
    border: 1px solid {PALETTE["border"]} !important;
    border-radius: 8px !important;
}}
details summary {{
    color: {PALETTE["text"]} !important;
    font-weight: 600 !important;
}}
pre, code {{
    font-family: {_FONT_MONO} !important;
}}

/* ---- Primary Cyan Launch Button ---- */
button[kind="primary"],
[data-testid="stBaseButton-primary"] {{
    background: {PALETTE["cyan"]} !important;
    background-color: {PALETTE["cyan"]} !important;
    color: {PALETTE["bg"]} !important;
    border: 1px solid {PALETTE["cyan"]} !important;
    border-radius: 6px !important;
    font-weight: 700 !important;
    font-size: 0.86rem !important;
    letter-spacing: 0.03em;
}}
button[kind="primary"] p,
[data-testid="stBaseButton-primary"] p {{
    color: {PALETTE["bg"]} !important;
    font-weight: 700 !important;
}}
button[kind="primary"]:hover,
[data-testid="stBaseButton-primary"]:hover {{
    background: #22D3EE !important;
    border-color: #22D3EE !important;
}}

/* ---- Secondary Buttons ---- */
button[kind="secondary"],
[data-testid="stBaseButton-secondary"],
.stDownloadButton > button {{
    background-color: {PALETTE["card"]} !important;
    color: {PALETTE["cyan"]} !important;
    border: 1px solid {PALETTE["border"]} !important;
    border-radius: 6px !important;
    font-weight: 600 !important;
    font-size: 0.84rem !important;
}}
button[kind="secondary"]:hover,
[data-testid="stBaseButton-secondary"]:hover,
.stDownloadButton > button:hover {{
    border-color: {PALETTE["cyan"]} !important;
    background-color: #162032 !important;
}}

/* ---- File Uploader ---- */
[data-testid="stFileUploader"] section {{
    background-color: {PALETTE["bg"]} !important;
    border: 1px dashed {PALETTE["border"]} !important;
    border-radius: 6px !important;
}}

/* ---- Empty State ---- */
.soc-empty {{
    background-color: {PALETTE["card"]};
    border: 1px solid {PALETTE["border"]};
    border-top: 3px solid {PALETTE["cyan"]};
    border-radius: 8px;
    padding: 48px 28px;
    text-align: center;
    margin: 28px auto;
    max-width: 640px;
}}
.soc-empty h2 {{
    font-family: {_FONT_MONO};
    color: {PALETTE["cyan"]};
    font-size: 1.45rem;
    margin-bottom: 10px;
}}
.soc-empty p {{
    color: {PALETTE["muted"]};
    font-size: 0.94rem;
    line-height: 1.55;
}}
</style>
"""
st.markdown(_SOC_CSS, unsafe_allow_html=True)


# ====================================================================
# UI & Plotly Theme Helpers
# ====================================================================

def _render_chart_header(title: str, subtitle: str = "") -> None:
    """Render an overlap-free HTML title + subtitle directly above a chart."""
    t_esc = html.escape(title)
    s_esc = html.escape(subtitle)
    sub_html = f'<div class="chart-hdr-sub">{s_esc}</div>' if s_esc else ""
    st.markdown(
        f'<div class="chart-hdr">'
        f'  <div class="chart-hdr-title">{t_esc}</div>'
        f"  {sub_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def _apply_soc_theme(fig: go.Figure, height: int = 330) -> go.Figure:
    """Apply transparent Dark-Slate layout with top horizontal legend and safe margins."""
    fig.update_layout(
        title=None,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=height,
        font={"family": _FONT_SANS, "color": PALETTE["text"], "size": 12},
        legend={
            "orientation": "h",
            "y": 1.12,
            "x": 0,
            "yanchor": "bottom",
            "xanchor": "left",
            "bgcolor": "rgba(0,0,0,0)",
            "borderwidth": 0,
            "font": {"color": PALETTE["text"], "size": 11},
        },
        xaxis={
            "gridcolor": PALETTE["border"],
            "zerolinecolor": PALETTE["border"],
            "automargin": True,
            "tickfont": {"color": PALETTE["muted"], "family": _FONT_MONO, "size": 10},
        },
        yaxis={
            "gridcolor": PALETTE["border"],
            "zerolinecolor": PALETTE["border"],
            "automargin": True,
            "tickfont": {"color": PALETTE["muted"], "family": _FONT_MONO, "size": 10},
        },
        margin={"t": 45, "l": 10, "r": 10, "b": 10},
    )
    return fig


def _render_kpi_cards(cards: list[dict[str, str]]) -> None:
    """Render compact HTML/CSS KPI cards with semantic border accents."""
    card_html = ['<div class="kpi-grid">']
    for card in cards:
        accent = card["accent"]
        label = html.escape(card["label"])
        value = html.escape(card["value"])
        sub = html.escape(card["sub"])
        card_html.append(
            f'<div class="kpi-card" style="border-left: 3px solid {accent};">'
            f'  <span class="kpi-label">{label}</span>'
            f'  <span class="kpi-value" style="color:{accent};">{value}</span>'
            f'  <span class="kpi-sub">{sub}</span>'
            f"</div>"
        )
    card_html.append("</div>")
    st.markdown("".join(card_html), unsafe_allow_html=True)


def _classify_feed_severity(df: pd.DataFrame, z_threshold: float) -> pd.Series:
    """Map rows into Normal / Warning / Critical buckets for timeline and filtering."""
    is_critical = (
        (df["is_anomaly"] & (df["status_code"] >= 500))
        | (df["level"] == "CRITICAL")
        | (df["is_anomaly"] & (df["z_score"] >= z_threshold))
    )
    is_warning = (~is_critical) & (
        df["is_anomaly"]
        | (df["level"] == "WARN")
        | df["status_code"].isin([400, 401, 403, 404])
    )
    return pd.Series(
        np.where(is_critical, "Critical", np.where(is_warning, "Warning", "Normal")),
        index=df.index,
    )


# ====================================================================
# Session State Defaults
# ====================================================================

_DEFAULTS: dict[str, Any] = {
    "df_raw": None,
    "df_enriched": None,
    "y_true": None,
    "source_name": "",
    "uploaded_file_id": None,
    "benchmark_results": None,
    "sql_input": (
        "SELECT service, COUNT(*) AS total,\n"
        "  ROUND(AVG(response_time_ms), 1) AS avg_ms,\n"
        "  SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END) AS anomalies\n"
        "FROM logs\n"
        "GROUP BY service\n"
        "ORDER BY anomalies DESC;"
    ),
}
for _k, _v in _DEFAULTS.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v


# ====================================================================
# Compact Sidebar Control Panel
# ====================================================================

with st.sidebar:
    st.markdown(
        """
        <div class="sb-brand-card">
          <div class="sb-brand-top">
            <div class="sb-brand-left">
              <span style="font-size:1.25rem;">🛡️</span>
              <span class="sb-brand-name">LogSentry</span>
            </div>
            <span class="sb-brand-ver">v2.1.0-airgap</span>
          </div>
          <span class="sb-airgap-pill">● AIR-GAPPED MODE (OFFLINE)</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    source = st.radio(
        "Источник телеметрии",
        ["Синтетический поток", "Загрузить файл"],
        horizontal=True,
    )

    if source == "Синтетический поток":
        scenario_map = {
            "Mixed Storm (401 + 5xx)": "mixed_storm",
            "Brute-Force (401/403)": "brute_force_401",
            "DB Pool Leak (5xx)": "db_pool_leak_500",
            "Normal Baseline": "normal",
        }
        scenario_label = st.selectbox("Сценарий угроз", list(scenario_map.keys()))
        num_records = st.slider("Объём потока", 200, 5000, 1000, step=100)
        attack_ratio = st.slider("Доля атак", 0.05, 0.40, 0.15, step=0.05)

        if st.button("▶ Запустить поток", type="primary", use_container_width=True):
            with st.spinner("Генерация потока..."):
                raw, y_true = generate_logs_with_ground_truth(
                    num_records=num_records,
                    scenario=scenario_map[scenario_label],
                    seed=42,
                    attack_ratio=attack_ratio,
                )
                raw = LogParser._attach_templates(raw)
            st.session_state["df_raw"] = raw
            st.session_state["y_true"] = y_true
            st.session_state["df_enriched"] = None
            st.session_state["source_name"] = f"Synthetic // {scenario_label}"
            st.session_state["uploaded_file_id"] = None
            st.rerun()
    else:
        uploaded = st.file_uploader(
            "Загрузить лог (.log, .json, .csv)",
            type=["log", "txt", "json", "ndjson", "csv"],
        )
        if uploaded is not None:
            file_id = f"{uploaded.name}:{uploaded.size}"
            if st.session_state["uploaded_file_id"] != file_id:
                with st.spinner("Парсинг и нормализация..."):
                    raw = parse_logs(uploaded)
                st.session_state["df_raw"] = raw
                st.session_state["y_true"] = None
                st.session_state["df_enriched"] = None
                st.session_state["source_name"] = uploaded.name
                st.session_state["uploaded_file_id"] = file_id
                st.rerun()
            if st.session_state["df_raw"] is not None and not st.session_state["df_raw"].empty:
                r_df = st.session_state["df_raw"]
                ts_min = r_df["timestamp"].min().strftime("%Y-%m-%d %H:%M")
                ts_max = r_df["timestamp"].max().strftime("%Y-%m-%d %H:%M")
                st.caption(f"📄 `{uploaded.name}` · {len(r_df):,} строк")
                st.caption(f"⏱ {ts_min} → {ts_max}")

    st.markdown(f"<hr style='border-color:{PALETTE['border']}; margin:10px 0;'>", unsafe_allow_html=True)
    st.markdown("<div class='soc-section' style='margin-top:4px;'>Параметры ML</div>", unsafe_allow_html=True)
    z_threshold = st.slider("MAD Z-Score порог", 2.0, 5.0, 3.0, step=0.1)
    contamination = st.slider("Contamination (IF)", 0.01, 0.30, 0.15, step=0.01)

    st.markdown(f"<hr style='border-color:{PALETTE['border']}; margin:10px 0;'>", unsafe_allow_html=True)
    st.markdown("<div class='soc-section' style='margin-top:4px;'>Скоуп фильтрации</div>", unsafe_allow_html=True)

    selected_service = "Все сервисы"
    min_severity = "Все уровни"
    if st.session_state["df_raw"] is not None and not st.session_state["df_raw"].empty:
        all_services = sorted(st.session_state["df_raw"]["service"].unique().tolist())
        selected_service = st.selectbox("Сервис", ["Все сервисы"] + all_services)
        min_severity = st.selectbox(
            "Мин. критичность",
            ["Все уровни", "WARN+", "ERROR+", "CRITICAL"],
        )


# ====================================================================
# Top Main Header Bar (always visible)
# ====================================================================

st.markdown(
    """
    <div class="soc-header">
      <div>
        <div class="soc-header-title">LogSentry // Security Operations &amp; Telemetry</div>
        <div class="soc-header-sub">Hybrid MAD Z-Score, 11-Feature Isolation Forest, Drain Templates &amp; MITRE ATT&amp;CK</div>
      </div>
      <div class="soc-header-badges">
        <span class="pill-pytest">✓ CI &amp; Quality Gate</span>
        <span class="pill-egress">Zero Cloud Egress</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ====================================================================
# Empty Gate
# ====================================================================

if st.session_state["df_raw"] is None or st.session_state["df_raw"].empty:
    st.markdown(
        """
        <div class="soc-empty">
          <h2>[ AWAITING TELEMETRY STREAM ]</h2>
          <p>Выберите сценарий в левой панели и нажмите <strong>▶ Запустить поток</strong>,<br>
          либо загрузите собственный лог-файл (Nginx, Syslog, JSON, NDJSON, CSV).</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.stop()


# ====================================================================
# Pipeline: Filter → Detect → DuckDB Register
# ====================================================================

df_raw: pd.DataFrame = st.session_state["df_raw"].copy()
y_true_raw: list[bool] | None = st.session_state.get("y_true")

if selected_service != "Все сервисы":
    df_raw = df_raw[df_raw["service"] == selected_service]

severity_map: dict[str, set[str]] = {
    "Все уровни": {"DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"},
    "WARN+": {"WARN", "ERROR", "CRITICAL"},
    "ERROR+": {"ERROR", "CRITICAL"},
    "CRITICAL": {"CRITICAL"},
}
allowed_levels = severity_map.get(min_severity, severity_map["Все уровни"])
df_raw = df_raw[df_raw["level"].isin(allowed_levels)]

if df_raw.empty:
    st.warning("Нет событий для выбранного сервиса и уровня критичности. Ослабьте фильтр в левой панели.")
    st.stop()

y_true_filtered: np.ndarray | None = None
if y_true_raw is not None and len(y_true_raw) == len(st.session_state["df_raw"]):
    y_true_arr = np.asarray(y_true_raw, dtype=bool)
    y_true_filtered = y_true_arr[df_raw.index.to_numpy()]

df_raw_reset = df_raw.reset_index(drop=True)
if "template_id" not in df_raw_reset.columns or "log_template" not in df_raw_reset.columns:
    df_raw_reset = LogParser._attach_templates(df_raw_reset)
detector = AnomalyDetector(z_threshold=z_threshold, contamination=contamination)
df: pd.DataFrame = detector.detect(df_raw_reset)
st.session_state["df_enriched"] = df

db = LogDatabase()
db.register(df)

metrics = detector.get_summary_metrics(df)
total_records = metrics["total_records"]
anomaly_count = metrics["anomaly_count"]
threat_pct = metrics["anomaly_rate_pct"]
p95_ms = metrics["p95_latency_ms"]

if y_true_filtered is not None and y_true_filtered.any():
    live_f1 = float(f1_score(y_true_filtered, df["is_anomaly"].to_numpy(dtype=bool), zero_division=0))
    f1_display = f"{live_f1:.4f}"
    f1_sub = f"Ground truth: {int(y_true_filtered.sum())} attacks"
    f1_accent = PALETTE["emerald"] if live_f1 >= 0.85 else PALETTE["amber"]
else:
    f1_display = "N/A"
    f1_sub = "Unlabeled / Baseline stream"
    f1_accent = PALETTE["muted"]


# ====================================================================
# 4 Compact KPI Cards
# ====================================================================

_render_kpi_cards(
    [
        {
            "label": "Всего событий",
            "value": f"{total_records:,}",
            "sub": f"p95 latency: {p95_ms:.1f} ms",
            "accent": PALETTE["cyan"],
        },
        {
            "label": "Обнаружено аномалий",
            "value": f"{anomaly_count:,}",
            "sub": f"5xx: {int((df['status_code'] >= 500).sum()):,} | 401/403: {int(df['status_code'].isin([401, 403]).sum()):,}",
            "accent": PALETTE["red"] if anomaly_count > 0 else PALETTE["emerald"],
        },
        {
            "label": "Доля угроз %",
            "value": f"{threat_pct:.2f}%",
            "sub": f"4xx/5xx error rate: {metrics['error_rate_pct']:.1f}%",
            "accent": PALETTE["amber"] if threat_pct > 0 else PALETTE["emerald"],
        },
        {
            "label": "F1-Score модели",
            "value": f1_display,
            "sub": f1_sub,
            "accent": f1_accent,
        },
    ]
)


# ====================================================================
# Main SOC Tabs
# ====================================================================

tab_radar, tab_bench, tab_runbooks, tab_sql = st.tabs(
    [
        "🎯 Threat Radar & Telemetry",
        "📊 ML Benchmark",
        "🚨 SRE Runbooks",
        "🗄️ DuckDB SQL Workbench",
    ]
)


# ====================================================================
# TAB 1 — Threat Radar & Telemetry
# ====================================================================

with tab_radar:
    df_plot = df.copy()
    df_plot["severity_bucket"] = _classify_feed_severity(df_plot, z_threshold)

    # ── Two-Column Chart Grid (Timeline + 2D Anomaly Space) ──
    col_tl, col_sp = st.columns(2)

    with col_tl:
        _render_chart_header(
            "Event Timeline & Anomaly Burst",
            "Stacked per-minute volume by threat severity",
        )
        df_tl = df_plot.copy()
        df_tl["bucket"] = df_tl["timestamp"].dt.floor("min")
        tl_counts = (
            df_tl.groupby(["bucket", "severity_bucket"])
            .size()
            .unstack(fill_value=0)
            .reset_index()
        )
        fig_tl = go.Figure()
        for bucket_name in ("Normal", "Warning", "Critical"):
            y_vals = tl_counts[bucket_name] if bucket_name in tl_counts.columns else [0] * len(tl_counts)
            fig_tl.add_trace(
                go.Bar(
                    x=tl_counts["bucket"],
                    y=y_vals,
                    name=bucket_name,
                    marker_color=SEVERITY_COLORS[bucket_name],
                )
            )
        fig_tl.update_layout(barmode="stack", bargap=0.18)
        _apply_soc_theme(fig_tl, height=340)
        fig_tl.update_xaxes(title_text="Time (UTC)")
        fig_tl.update_yaxes(title_text="Events / min")
        st.plotly_chart(fig_tl, use_container_width=True)

    with col_sp:
        _render_chart_header(
            "2D Anomaly Space (Latency ms × MAD Z-Score)",
            "Decision boundaries for MAD Z-Score & backend latency SLA",
        )
        fig_sp = go.Figure()
        for bucket_name in ("Normal", "Warning", "Critical"):
            sub_df = df_plot[df_plot["severity_bucket"] == bucket_name]
            if sub_df.empty:
                continue
            custom = np.stack(
                [
                    sub_df["service"].astype(str),
                    sub_df["status_code"].astype(str),
                    sub_df["anomaly_reason"].astype(str),
                ],
                axis=-1,
            )
            fig_sp.add_trace(
                go.Scatter(
                    x=sub_df["response_time_ms"],
                    y=sub_df["z_score"],
                    mode="markers",
                    name=bucket_name,
                    customdata=custom,
                    hovertemplate=(
                        "<b>%{customdata[0]}</b> (HTTP %{customdata[1]})<br>"
                        "Latency: %{x:.1f} ms<br>"
                        "Z-Score: %{y:.2f}σ<br>"
                        "Class: %{customdata[2]}<extra></extra>"
                    ),
                    marker={
                        "size": 7,
                        "opacity": 0.85,
                        "color": SEVERITY_COLORS[bucket_name],
                        "line": {"width": 0.5, "color": PALETTE["bg"]},
                    },
                )
            )

        fig_sp.add_hline(
            y=z_threshold,
            line_dash="dash",
            line_color=PALETTE["cyan"],
            line_width=1.5,
            annotation_text=f"Z={z_threshold:.1f}σ threshold",
            annotation_position="top right",
            annotation_font={"color": PALETTE["cyan"], "family": _FONT_MONO, "size": 10},
        )
        fig_sp.add_vline(
            x=500.0,
            line_dash="dash",
            line_color=PALETTE["amber"],
            line_width=1.5,
            annotation_text="500ms latency threshold",
            annotation_position="top left",
            annotation_font={"color": PALETTE["amber"], "family": _FONT_MONO, "size": 10},
        )
        _apply_soc_theme(fig_sp, height=340)
        fig_sp.update_xaxes(title_text="Response Latency (ms)")
        fig_sp.update_yaxes(title_text="MAD Z-Score (σ)")
        st.plotly_chart(fig_sp, use_container_width=True)

    # ── Detected Anomaly Feed ──
    st.markdown("<div class='soc-section'>Detected Anomaly Feed</div>", unsafe_allow_html=True)

    df_anom = df_plot[df_plot["is_anomaly"]].copy()
    if df_anom.empty:
        st.markdown(
            "<div class='incident-card'>"
            "<span class='badge badge-ok'>ALL CLEAR</span>"
            "<span style='color:#9CA3AF; margin-left:10px;'>Аномальных событий не обнаружено.</span>"
            "</div>",
            unsafe_allow_html=True,
        )
    else:
        f_col1, f_col2 = st.columns([1.4, 2.6])
        with f_col1:
            sev_filter = st.radio(
                "Severity Filter",
                ["All", "Critical", "Warning"],
                horizontal=True,
                label_visibility="collapsed",
                key="feed_sev_radio",
            )
        with f_col2:
            search_query = st.text_input(
                "Search",
                placeholder="🔍 Поиск по IP, сервису, классификации, MITRE, шаблону Drain или сообщению...",
                label_visibility="collapsed",
                key="feed_search_input",
            )

        feed = df_anom.copy()
        if sev_filter in ("Critical", "Warning"):
            feed = feed[feed["severity_bucket"] == sev_filter]
        if search_query.strip():
            q = search_query.strip()
            mask_q = (
                feed["message"].str.contains(q, case=False, na=False)
                | feed["service"].str.contains(q, case=False, na=False)
                | feed["anomaly_reason"].str.contains(q, case=False, na=False)
                | feed["mitre_id"].astype(str).str.contains(q, case=False, na=False)
                | feed["mitre_technique"].astype(str).str.contains(q, case=False, na=False)
                | feed["mitre_tactic"].astype(str).str.contains(q, case=False, na=False)
                | feed["template_id"].astype(str).str.contains(q, case=False, na=False)
                | feed["log_template"].astype(str).str.contains(q, case=False, na=False)
            )
            feed = feed[mask_q]

        feed = feed.sort_values(["anomaly_score", "timestamp"], ascending=[False, False])
        st.caption(f"Показано **{len(feed):,}** из {len(df_anom):,} обнаруженных аномалий")

        feed_table = pd.DataFrame(
            {
                "Timestamp": feed["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S"),
                "Service": feed["service"].astype(str),
                "Status": feed["status_code"].astype("int64"),
                "Latency (ms)": feed["response_time_ms"].round(1),
                "Z-Score": feed["z_score"].round(2),
                "IForest Score": feed["anomaly_score"].round(1),
                "Template ID": feed["template_id"].astype(str),
                "Classification": feed["anomaly_reason"].astype(str),
                "MITRE ATT&CK": (
                    feed["mitre_id"].astype(str) + " · " + feed["mitre_technique"].astype(str)
                ),
                "MITRE Tactic": feed["mitre_tactic"].astype(str),
                "Raw Log Message": feed["message"].astype(str),
            }
        )

        st.dataframe(
            feed_table,
            use_container_width=True,
            hide_index=True,
            height=360,
            column_config={
                "Timestamp": st.column_config.TextColumn("Timestamp", width=145),
                "Service": st.column_config.TextColumn("Service", width=130),
                "Status": st.column_config.NumberColumn("Status", width=70, format="%d"),
                "Latency (ms)": st.column_config.NumberColumn("Latency (ms)", width=95, format="%.1f"),
                "Z-Score": st.column_config.NumberColumn("Z-Score", width=75, format="%.2f"),
                "IForest Score": st.column_config.ProgressColumn(
                    "IForest Score", min_value=0, max_value=100, format="%.1f", width=120
                ),
                "Template ID": st.column_config.TextColumn("Template ID", width=105),
                "Classification": st.column_config.TextColumn("Classification", width=260),
                "MITRE ATT&CK": st.column_config.TextColumn("MITRE ATT&CK", width=240),
                "MITRE Tactic": st.column_config.TextColumn("MITRE Tactic", width=145),
                "Raw Log Message": st.column_config.TextColumn("Raw Log Message", width=520),
            },
        )

        exp_c1, exp_c2, exp_c3, exp_c4 = st.columns(4)
        with exp_c1:
            st.download_button(
                "⬇ Экспорт аномалий (CSV)",
                data=feed.to_csv(index=False).encode("utf-8"),
                file_name="logsentry_anomalies.csv",
                mime="text/csv",
                use_container_width=True,
                key="dl_feed_csv",
            )
        with exp_c2:
            st.download_button(
                "⬇ Отчёт инцидента (JSON)",
                data=export_json(df_plot).encode("utf-8"),
                file_name="logsentry_incident_report.json",
                mime="application/json",
                use_container_width=True,
                key="dl_rep_json",
            )
        with exp_c3:
            st.download_button(
                "⬇ Отчёт инцидента (HTML)",
                data=export_html(df_plot).encode("utf-8"),
                file_name="logsentry_incident_report.html",
                mime="text/html",
                use_container_width=True,
                key="dl_rep_html",
            )
        with exp_c4:
            st.download_button(
                "⬇ Отчёт SecOps (SARIF 2.1)",
                data=export_sarif(df_plot).encode("utf-8"),
                file_name="logsentry_incident_report.sarif.json",
                mime="application/sarif+json",
                use_container_width=True,
                key="dl_rep_sarif",
            )

    # ── Log Templates (Drain) Summary ──
    if "template_id" in df_plot.columns and "log_template" in df_plot.columns:
        st.markdown("<div class='soc-section'>Log Templates (Drain)</div>", unsafe_allow_html=True)
        tpl_summary = (
            df_plot.groupby(["template_id", "log_template"], dropna=False)
            .agg(
                Hits=("is_anomaly", "size"),
                Anomalies=("is_anomaly", "sum"),
            )
            .reset_index()
            .rename(
                columns={
                    "template_id": "Template ID",
                    "log_template": "Log Template",
                }
            )
        )
        tpl_summary["Anomalies"] = tpl_summary["Anomalies"].astype("int64")
        tpl_summary = tpl_summary.sort_values(
            ["Hits", "Template ID"], ascending=[False, True]
        ).head(25)
        st.dataframe(
            tpl_summary,
            use_container_width=True,
            hide_index=True,
            height=min(280, 42 + 35 * len(tpl_summary)),
            column_config={
                "Template ID": st.column_config.TextColumn("Template ID", width=120),
                "Log Template": st.column_config.TextColumn("Log Template", width=580),
                "Hits": st.column_config.NumberColumn("Hits", width=95, format="%d"),
                "Anomalies": st.column_config.NumberColumn("Anomalies", width=110, format="%d"),
            },
        )


# ====================================================================
# TAB 2 — ML Benchmark (Baseline Z-Score vs Hybrid Isolation Forest)
# ====================================================================

with tab_bench:
    st.markdown(
        "<div class='soc-section'>Слепое сравнение: Baseline MAD Z-Score vs Hybrid LogSentry</div>",
        unsafe_allow_html=True,
    )
    st.caption(
        "Эталонная разметка `is_attack` полностью изолирована от парсера и ML-модели (zero data leakage)."
    )

    bc1, bc2, bc3, bc4 = st.columns([1.2, 1.2, 1.2, 1])
    with bc1:
        bench_records = st.slider("Объём выборки", 500, 3000, 1000, step=250, key="bench_n")
    with bc2:
        bench_ratio = st.slider("Доля атак", 0.05, 0.35, 0.15, step=0.05, key="bench_ratio")
    with bc3:
        bench_cont = st.slider("Contamination (IF)", 0.05, 0.30, 0.15, step=0.05, key="bench_cont")
    with bc4:
        st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
        run_bench_btn = st.button("▶ Запустить тест", use_container_width=True, key="run_bench_btn")

    if run_bench_btn or st.session_state["benchmark_results"] is None:
        with st.spinner("Выполнение слепого бенчмарка по 3 сценариям..."):
            st.session_state["benchmark_results"] = run_benchmark(
                num_records=bench_records,
                seed=42,
                z_threshold=z_threshold,
                contamination=bench_cont,
                attack_ratio=bench_ratio,
            )

    bench_results = st.session_state["benchmark_results"]

    rows_chart: list[dict[str, Any]] = []
    rows_table: list[dict[str, Any]] = []
    for res in bench_results:
        scen_name = res["scenario"]
        base = res["baseline_zscore"]
        hyb = res["hybrid_logsentry"]

        for metric_key, metric_label in [
            ("precision", "Precision"),
            ("recall", "Recall"),
            ("f1_score", "F1-Score"),
        ]:
            rows_chart.append(
                {
                    "Scenario": scen_name,
                    "Metric": metric_label,
                    "Method": "Baseline MAD Z-Score",
                    "Score": base[metric_key],
                }
            )
            rows_chart.append(
                {
                    "Scenario": scen_name,
                    "Metric": metric_label,
                    "Method": "Hybrid LogSentry (Z-Score + IF)",
                    "Score": hyb[metric_key],
                }
            )

        rows_table.append(
            {
                "Scenario": scen_name,
                "Method": "Baseline MAD Z-Score",
                "Precision": base["precision"],
                "Recall": base["recall"],
                "F1-Score": base["f1_score"],
                "TP": base["tp"],
                "FP": base["fp"],
                "FN": base["fn"],
            }
        )
        rows_table.append(
            {
                "Scenario": scen_name,
                "Method": "Hybrid LogSentry",
                "Precision": hyb["precision"],
                "Recall": hyb["recall"],
                "F1-Score": hyb["f1_score"],
                "TP": hyb["tp"],
                "FP": hyb["fp"],
                "FN": hyb["fn"],
            }
        )

    df_chart = pd.DataFrame(rows_chart)

    _render_chart_header(
        "F1-Score Comparison Across Attack Scenarios",
        "Baseline MAD Z-Score vs Hybrid Isolation Forest + Burst Guard",
    )
    fig_bench = px.bar(
        df_chart[df_chart["Metric"] == "F1-Score"],
        x="Scenario",
        y="Score",
        color="Method",
        barmode="group",
        text_auto=".3f",
        color_discrete_map={
            "Baseline MAD Z-Score": PALETTE["muted"],
            "Hybrid LogSentry (Z-Score + IF)": PALETTE["cyan"],
        },
        labels={"Score": "F1-Score", "Scenario": "", "Method": ""},
    )
    fig_bench.update_yaxes(range=[0, 1.15])
    _apply_soc_theme(fig_bench, height=330)
    st.plotly_chart(fig_bench, use_container_width=True)

    col_p, col_r = st.columns(2)
    with col_p:
        _render_chart_header("Precision Comparison", "Share of flagged alerts that are true attacks")
        fig_prec = px.bar(
            df_chart[df_chart["Metric"] == "Precision"],
            x="Scenario",
            y="Score",
            color="Method",
            barmode="group",
            text_auto=".3f",
            color_discrete_map={
                "Baseline MAD Z-Score": PALETTE["amber"],
                "Hybrid LogSentry (Z-Score + IF)": PALETTE["emerald"],
            },
            labels={"Score": "Precision", "Scenario": "", "Method": ""},
        )
        fig_prec.update_yaxes(range=[0, 1.15])
        _apply_soc_theme(fig_prec, height=290)
        st.plotly_chart(fig_prec, use_container_width=True)

    with col_r:
        _render_chart_header("Recall Comparison", "Share of injected attacks successfully detected")
        fig_rec = px.bar(
            df_chart[df_chart["Metric"] == "Recall"],
            x="Scenario",
            y="Score",
            color="Method",
            barmode="group",
            text_auto=".3f",
            color_discrete_map={
                "Baseline MAD Z-Score": PALETTE["amber"],
                "Hybrid LogSentry (Z-Score + IF)": PALETTE["cyan"],
            },
            labels={"Score": "Recall", "Scenario": "", "Method": ""},
        )
        fig_rec.update_yaxes(range=[0, 1.15])
        _apply_soc_theme(fig_rec, height=290)
        st.plotly_chart(fig_rec, use_container_width=True)

    st.markdown("<div class='soc-section'>Детальная таблица метрик (Confusion Matrix)</div>", unsafe_allow_html=True)
    st.dataframe(pd.DataFrame(rows_table), use_container_width=True, hide_index=True, height=255)


# ====================================================================
# TAB 3 — SRE Runbooks
# ====================================================================

with tab_runbooks:
    df_anom_rb = df[df["is_anomaly"]].copy()
    has_brute = bool(df_anom_rb["anomaly_reason"].str.contains("Auth|Brute", case=False, na=False).any())
    has_db = bool(df_anom_rb["anomaly_reason"].str.contains("5xx|Server|Latency", case=False, na=False).any())

    if df_anom_rb.empty:
        st.markdown(
            "<div class='incident-card'>"
            "<span class='badge badge-ok'>SYSTEM NOMINAL</span>"
            "<h4 style='margin:10px 0 4px 0; color:#F8FAFC;'>Активных инцидентов не обнаружено</h4>"
            "<p style='color:#9CA3AF; margin:0;'>Все микросервисы работают в пределах базового SLA профиля.</p>"
            "</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"<div class='incident-card' style='border-left:3px solid {PALETTE['red']};'>"
            f"  <span class='badge badge-critical'>CRITICAL</span>"
            f"  <span style='font-family:{_FONT_MONO}; margin-left:10px; color:{PALETTE['text']}; font-weight:700;'>"
            f"    ACTIVE INCIDENT SUMMARY: {len(df_anom_rb):,} anomalies flagged"
            f"  </span>"
            f"</div>",
            unsafe_allow_html=True,
        )

        mitre_cov_src = df_anom_rb[
            (df_anom_rb["mitre_id"].astype(str) != MITRE_NONE_PLACEHOLDER)
            & (df_anom_rb["mitre_technique"].astype(str) != MITRE_NONE_PLACEHOLDER)
        ]
        if not mitre_cov_src.empty:
            mitre_cov = (
                mitre_cov_src.groupby(
                    ["mitre_id", "mitre_technique", "mitre_tactic"],
                    dropna=False,
                )
                .size()
                .reset_index(name="Events")
                .rename(
                    columns={
                        "mitre_id": "Technique ID",
                        "mitre_technique": "Technique",
                        "mitre_tactic": "Tactic",
                    }
                )
                .sort_values("Events", ascending=False)
            )
            st.markdown(
                "<div class='soc-section'>MITRE ATT&amp;CK Coverage</div>",
                unsafe_allow_html=True,
            )
            st.dataframe(
                mitre_cov,
                use_container_width=True,
                hide_index=True,
                height=min(240, 38 + 35 * len(mitre_cov)),
                column_config={
                    "Technique ID": st.column_config.TextColumn("Technique ID", width=130),
                    "Technique": st.column_config.TextColumn("Technique", width=280),
                    "Tactic": st.column_config.TextColumn("Tactic", width=170),
                    "Events": st.column_config.NumberColumn("Events", width=90, format="%d"),
                },
            )

    def _format_runbook_mitre_tags(runbook_key: str) -> str:
        techniques = get_runbook_mitre_techniques(runbook_key)
        if not techniques:
            return ""
        tags = []
        for tech in techniques:
            label = html.escape(
                f"{tech.technique_id} · {tech.technique_name} ({tech.tactic})"
            )
            tags.append(
                f"<span style='display:inline-block; font-family:{_FONT_MONO}; "
                f"font-size:0.72rem; color:{PALETTE['cyan']}; "
                f"border:1px solid {PALETTE['border']}; "
                f"background:{PALETTE['bg']}; border-radius:4px; "
                f"padding:2px 7px; margin:6px 6px 0 0;'>{label}</span>"
            )
        return f"<div style='margin-top:4px;'>{''.join(tags)}</div>"

    auth_badge = "<span class='badge badge-high'>HIGH</span>" if has_brute else "<span class='badge badge-ok'>CLEAR</span>"
    auth_count = int(df_anom_rb["status_code"].isin([401, 403]).sum())
    auth_mitre_html = _format_runbook_mitre_tags("AUTH-01")
    st.markdown(
        f"<div class='incident-card' style='border-left:3px solid {PALETTE['amber'] if has_brute else PALETTE['emerald']};'>"
        f"  <div style='display:flex; justify-content:space-between; align-items:center;'>"
        f"    <span style='font-weight:700; font-size:0.98rem;'>🔐 Runbook #AUTH-01 · Auth Brute-Force / Credential Stuffing</span>"
        f"    {auth_badge}"
        f"  </div>"
        f"  <div style='font-family:{_FONT_MONO}; font-size:0.78rem; color:{PALETTE['muted']}; margin-top:4px;'>"
        f"    Detected 401/403 events: {auth_count:,}"
        f"  </div>"
        f"  {auth_mitre_html}"
        f"</div>",
        unsafe_allow_html=True,
    )

    if has_brute:
        auth_df = df_anom_rb[df_anom_rb["status_code"].isin([401, 403])].copy()
        ip_series = auth_df["message"].str.extract(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")[0].dropna()
        c_ips, c_cmd = st.columns([1, 2])
        with c_ips:
            if not ip_series.empty:
                top_ips = ip_series.value_counts().head(8).reset_index()
                top_ips.columns = ["Source IP", "Hits"]
                st.dataframe(top_ips, use_container_width=True, hide_index=True, height=230)
                deny_rules = "\n".join(f"deny {ip};" for ip in top_ips["Source IP"].head(3).tolist())
            else:
                deny_rules = "deny 185.220.101.42;"
        with c_cmd:
            st.code(
                f"# 1. WAF / Nginx immediate block\n"
                f"{deny_rules}\n"
                f"nginx -s reload\n\n"
                f"# 2. Audit targeted accounts (DuckDB / Postgres)\n"
                f"SELECT message, COUNT(*) AS attempts\n"
                f"FROM logs\n"
                f"WHERE status_code IN (401, 403)\n"
                f"GROUP BY message\n"
                f"ORDER BY attempts DESC LIMIT 10;",
                language="bash",
            )

    db_badge = "<span class='badge badge-critical'>CRITICAL</span>" if has_db else "<span class='badge badge-ok'>CLEAR</span>"
    db_5xx_df = df_anom_rb[df_anom_rb["status_code"] >= 500].copy()
    affected_svcs = ", ".join(sorted(db_5xx_df["service"].unique().tolist())) if not db_5xx_df.empty else "none"
    max_lat = float(db_5xx_df["response_time_ms"].max()) if not db_5xx_df.empty else 0.0

    db_mitre_html = _format_runbook_mitre_tags("DB-01")
    st.markdown(
        f"<div class='incident-card' style='border-left:3px solid {PALETTE['red'] if has_db else PALETTE['emerald']};'>"
        f"  <div style='display:flex; justify-content:space-between; align-items:center;'>"
        f"    <span style='font-weight:700; font-size:0.98rem;'>💾 Runbook #DB-01 · DB Pool Exhaustion &amp; 5xx Cascade</span>"
        f"    {db_badge}"
        f"  </div>"
        f"  <div style='font-family:{_FONT_MONO}; font-size:0.78rem; color:{PALETTE['muted']}; margin-top:4px;'>"
        f"    Affected: {html.escape(affected_svcs)} · Max Latency: {max_lat:.1f} ms · 5xx Events: {len(db_5xx_df):,}"
        f"  </div>"
        f"  {db_mitre_html}"
        f"</div>",
        unsafe_allow_html=True,
    )

    if has_db:
        if not db_5xx_df.empty:
            db_5xx_df["minute"] = db_5xx_df["timestamp"].dt.floor("min")
            deg_ts = db_5xx_df.groupby("minute")["response_time_ms"].mean().reset_index()
            if len(deg_ts) >= 2:
                _render_chart_header(
                    "DB Pool Latency Degradation",
                    "Mean 5xx response time (ms) across affected backend services",
                )
                fig_deg = go.Figure(
                    go.Scatter(
                        x=deg_ts["minute"],
                        y=deg_ts["response_time_ms"],
                        mode="lines+markers",
                        name="Mean 5xx Latency (ms)",
                        line={"color": PALETTE["red"], "width": 2},
                        marker={"size": 6, "color": PALETTE["red"]},
                        fill="tozeroy",
                        fillcolor="rgba(239, 68, 68, 0.12)",
                    )
                )
                _apply_soc_theme(fig_deg, height=250)
                st.plotly_chart(fig_deg, use_container_width=True)

        st.code(
            "# 1. Inspect PostgreSQL pool state & terminate stuck idle transactions\n"
            "psql -c \"SELECT count(*), state FROM pg_stat_activity GROUP BY state;\"\n"
            "psql -c \"SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE state = 'idle in transaction' AND state_change < NOW() - INTERVAL '5 min';\"\n\n"
            "# 2. Check HikariCP active connections & trigger zero-downtime rolling restart\n"
            "curl -s http://app-host:8080/actuator/metrics/hikaricp.connections.active\n"
            "kubectl rollout restart deployment/payment-gateway -n production",
            language="bash",
        )

    # ── Safe Responder (Dry-Run Preview) & Watch Agent Status ──
    st.markdown(
        "<div class='soc-section'>Safe Responder (Dry-Run Preview) &amp; Watch Agent Status</div>",
        unsafe_allow_html=True,
    )
    st.markdown(
        f"<div class='incident-card' style='border-left:3px solid {PALETTE['cyan']};'>"
        f"  <span class='badge badge-ok'>DRY-RUN ONLY</span>"
        f"  <span class='badge badge-high' style='margin-left:6px;'>WEBHOOK: DISABLED (AIR-GAPPED)</span>"
        f"  <div style='font-family:{_FONT_MONO}; font-size:0.78rem; color:{PALETTE['muted']}; margin-top:6px;'>"
        f"    SafeResponder генерирует рекомендации без вызова subprocess и без сетевых запросов."
        f"  </div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    if not df_anom_rb.empty:
        preview_alerts: list[StreamAlert] = []
        for row in df_anom_rb.head(200).to_dict(orient="records"):
            ts_val = row["timestamp"]
            ts_str = ts_val.isoformat() if hasattr(ts_val, "isoformat") else str(ts_val)
            preview_alerts.append(
                StreamAlert(
                    timestamp=ts_str,
                    service=str(row["service"]),
                    status_code=int(row["status_code"]),
                    response_time_ms=float(row["response_time_ms"]),
                    anomaly_score=float(row["anomaly_score"]),
                    anomaly_reason=str(row["anomaly_reason"]),
                    mitre_id=str(row["mitre_id"]),
                    mitre_technique=str(row["mitre_technique"]),
                    mitre_tactic=str(row["mitre_tactic"]),
                    template_id=str(row.get("template_id", "TPL-0000")),
                    message=str(row["message"]),
                )
            )
        preview_actions = SafeResponder(dry_run=True).plan_actions(preview_alerts)
        if preview_actions:
            actions_df = pd.DataFrame(
                [
                    {
                        "Runbook": act.runbook_id,
                        "MITRE": act.mitre_id,
                        "Target": act.target,
                        "Status": act.status,
                        "Recommended Command (Dry-Run)": act.command,
                    }
                    for act in preview_actions
                ]
            )
            st.dataframe(
                actions_df,
                use_container_width=True,
                hide_index=True,
                height=min(250, 42 + 35 * len(actions_df)),
            )

    watch_state_input = st.text_input(
        "Путь к JSON-снимку Watch Agent (--state-output)",
        value="watch_status.json",
        placeholder="watch_status.json",
        key="watch_state_path_input",
    )
    watch_state_path = Path(watch_state_input.strip()) if watch_state_input.strip() else None

    if watch_state_path is not None and watch_state_path.is_file():
        try:
            snap = json.loads(watch_state_path.read_text(encoding="utf-8"))
            if not isinstance(snap, dict):
                raise ValueError("JSON state root must be an object")
            w_status = html.escape(str(snap.get("status", "unknown")).upper())
            w_file = html.escape(str(snap.get("watched_file", "—")))
            w_lines = int(snap.get("processed_lines", 0))
            w_alerts = int(snap.get("total_alerts", 0))
            w_actions = int(snap.get("total_actions", 0))
            w_poll = html.escape(str(snap.get("last_poll_utc", "—")))
            st.markdown(
                f"<div class='incident-card' style='border-left:3px solid {PALETTE['emerald']};'>"
                f"  <span class='badge badge-ok'>AGENT: {w_status}</span>"
                f"  <div style='font-family:{_FONT_MONO}; font-size:0.80rem; color:{PALETTE['text']}; margin-top:6px;'>"
                f"    File: {w_file} · Processed Lines: {w_lines:,} · Total Alerts: {w_alerts:,} "
                f"· Dry-Run Actions: {w_actions:,}"
                f"  </div>"
                f"  <div style='font-family:{_FONT_MONO}; font-size:0.74rem; color:{PALETTE['muted']}; margin-top:3px;'>"
                f"    Last Poll (UTC): {w_poll}"
                f"  </div>"
                f"</div>",
                unsafe_allow_html=True,
            )
            recent_acts = snap.get("recent_actions")
            if isinstance(recent_acts, list) and recent_acts:
                st.dataframe(
                    pd.DataFrame(recent_acts),
                    use_container_width=True,
                    hide_index=True,
                    height=min(220, 42 + 35 * len(recent_acts)),
                )
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            st.markdown(
                f"<div class='incident-card' style='border-left:3px solid {PALETTE['red']};'>"
                f"  <span class='badge badge-critical'>STATE READ ERROR</span>"
                f"  <div style='font-family:{_FONT_MONO}; font-size:0.78rem; color:#FCA5A5; margin-top:6px;'>"
                f"    {html.escape(str(exc))}"
                f"  </div>"
                f"</div>",
                unsafe_allow_html=True,
            )
    else:
        st.caption(
            "Локальный снимок агента не найден. Для фонового мониторинга растущего лог-файла запустите:"
        )
        st.code(
            "python scripts/watch_agent.py --file <path> --state-output watch_status.json",
            language="bash",
        )


# ====================================================================
# TAB 4 — DuckDB SQL Workbench
# ====================================================================

with tab_sql:
    st.markdown(
        "<div class='soc-section'>DuckDB In-Memory SQL Workbench</div>",
        unsafe_allow_html=True,
    )
    st.caption("Таблица `logs` зарегистрирована в памяти без копирования. Поддерживается полный ANSI SQL.")

    preset_cols = st.columns(len(PRESET_QUERIES))
    for idx, (preset_name, preset_sql) in enumerate(PRESET_QUERIES.items()):
        if preset_cols[idx].button(f"📌 {preset_name}", use_container_width=True, key=f"preset_{idx}"):
            st.session_state["sql_input"] = preset_sql.strip()
            st.rerun()

    sql_query = st.text_area(
        "SQL-запрос",
        height=155,
        key="sql_input",
        placeholder="SELECT * FROM logs WHERE is_anomaly = true LIMIT 20;",
    )

    run_col, _ = st.columns([1, 5])
    run_sql = run_col.button("▶ Выполнить SQL", use_container_width=True, key="run_sql_btn")

    if run_sql and sql_query.strip():
        result_df, elapsed_ms, error = db.execute_query(sql_query)
        if error:
            st.markdown(
                f"<div class='incident-card' style='border-left:3px solid {PALETTE['red']};'>"
                f"  <span class='badge badge-critical'>SQL ERROR</span>"
                f"  <pre style='color:#FCA5A5; margin:8px 0 0 0; white-space:pre-wrap;'>{html.escape(error)}</pre>"
                f"</div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f"<div style='margin:6px 0 10px 0;'>"
                f"  <span class='badge badge-ok'>OK</span>"
                f"  <span style='font-family:{_FONT_MONO}; font-size:0.82rem; color:{PALETTE['muted']}; margin-left:8px;'>"
                f"    Выполнено за {elapsed_ms:.2f} мс · {len(result_df):,} строк"
                f"  </span>"
                f"</div>",
                unsafe_allow_html=True,
            )
            st.dataframe(result_df, use_container_width=True, hide_index=True, height=330)
            if not result_df.empty:
                st.download_button(
                    "⬇ Скачать результат (CSV)",
                    data=result_df.to_csv(index=False).encode("utf-8"),
                    file_name="logsentry_sql_result.csv",
                    mime="text/csv",
                )

    with st.expander("📋 Схема виртуальной таблицы `logs` (16 колонок)"):
        schema_df = pd.DataFrame(
            {
                "Колонка": [
                    "timestamp",
                    "service",
                    "level",
                    "status_code",
                    "response_time_ms",
                    "message",
                    "template_id",
                    "log_template",
                    "z_score",
                    "iforest_pred",
                    "anomaly_score",
                    "is_anomaly",
                    "anomaly_reason",
                    "mitre_id",
                    "mitre_technique",
                    "mitre_tactic",
                ],
                "Тип DuckDB": [
                    "TIMESTAMPTZ",
                    "VARCHAR",
                    "VARCHAR",
                    "BIGINT",
                    "DOUBLE",
                    "VARCHAR",
                    "VARCHAR",
                    "VARCHAR",
                    "DOUBLE",
                    "BIGINT",
                    "DOUBLE",
                    "BOOLEAN",
                    "VARCHAR",
                    "VARCHAR",
                    "VARCHAR",
                    "VARCHAR",
                ],
                "Назначение": [
                    "UTC-метка события",
                    "Имя микросервиса, хоста или IP",
                    "DEBUG / INFO / WARN / ERROR / CRITICAL",
                    "HTTP-код ответа",
                    "Задержка ответа (мс)",
                    "Текст события, URI или стектрейс",
                    "Идентификатор шаблона Drain (TPL-XXXX)",
                    "Нормализованный шаблон сообщения Drain",
                    "Grouped Robust Z-Score (MAD)",
                    "1 = норма, -1 = аномалия (IF)",
                    "Нормализованный балл 0.0–100.0",
                    "Итоговый флаг аномалии",
                    "Категория инцидента",
                    "Код техники MITRE ATT&CK",
                    "Название техники MITRE ATT&CK",
                    "Тактика MITRE ATT&CK",
                ],
            }
        )
        st.dataframe(schema_df, use_container_width=True, hide_index=True, height=320)
