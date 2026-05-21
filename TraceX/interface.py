import streamlit as st
import requests
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime
import json

# ─── Page config ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="CyberAPI — Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ───────────────────────────────────────────────────────────────
st.markdown("""
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Syne:wght@700;800&display=swap');

  /* Global dark theme */
  .stApp { background-color: #080c10; }

  /* Hide Streamlit chrome */
  #MainMenu, footer, header { visibility: hidden; }

  /* Custom header */
  .cyber-header {
    font-family: 'Syne', sans-serif;
    font-size: 2.4rem;
    font-weight: 800;
    color: #ffffff;
    line-height: 1.1;
    margin-bottom: 4px;
  }
  .cyber-header span { color: #00ff88; text-shadow: 0 0 24px rgba(0,255,136,0.5); }

  .cyber-sub {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.75rem;
    color: #6e7681;
    letter-spacing: 2px;
    margin-bottom: 24px;
  }

  /* Metric cards */
  div[data-testid="metric-container"] {
    background: #0d1117;
    border: 1px solid #1e2d3d;
    border-radius: 6px;
    padding: 16px;
  }

  div[data-testid="metric-container"] label {
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 0.7rem !important;
    letter-spacing: 2px !important;
    color: #6e7681 !important;
    text-transform: uppercase;
  }

  div[data-testid="metric-container"] [data-testid="stMetricValue"] {
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 2rem !important;
  }

  /* LLM box */
  .llm-box {
    background: #0d1117;
    border: 1px solid #1e2d3d;
    border-left: 3px solid #00ff88;
    border-radius: 4px;
    padding: 20px 24px;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    line-height: 1.9;
    color: #c9d1d9;
    white-space: pre-wrap;
    box-shadow: inset 0 0 40px rgba(0,255,136,0.02);
  }

  /* Section labels */
  .section-tag {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.65rem;
    letter-spacing: 3px;
    text-transform: uppercase;
    color: #6e7681;
    border-bottom: 1px solid #1e2d3d;
    padding-bottom: 8px;
    margin-bottom: 16px;
  }

  /* Alert badge */
  .badge-critical { color: #ff4d6d; font-weight: bold; }
  .badge-warning  { color: #ffa500; }
  .badge-info     { color: #4da6ff; }

  /* Sidebar */
  section[data-testid="stSidebar"] {
    background: #0d1117;
    border-right: 1px solid #1e2d3d;
  }

  /* Buttons */
  .stButton > button {
    font-family: 'Share Tech Mono', monospace !important;
    letter-spacing: 2px;
    text-transform: uppercase;
    background: transparent !important;
    border: 1px solid #00ff88 !important;
    color: #00ff88 !important;
    border-radius: 3px !important;
    transition: all 0.2s;
  }
  .stButton > button:hover {
    background: #00ff88 !important;
    color: #080c10 !important;
  }

  /* File uploader */
  [data-testid="stFileUploader"] {
    background: #0d1117;
    border: 1px dashed #1e2d3d;
    border-radius: 6px;
    padding: 8px;
  }

  /* Tabs */
  .stTabs [data-baseweb="tab-list"] {
    background: #0d1117;
    border-bottom: 1px solid #1e2d3d;
    gap: 0;
  }
  .stTabs [data-baseweb="tab"] {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.72rem;
    letter-spacing: 2px;
    color: #6e7681;
    background: transparent;
    border: none;
    padding: 10px 20px;
  }
  .stTabs [aria-selected="true"] {
    color: #00ff88 !important;
    border-bottom: 2px solid #00ff88 !important;
    background: transparent !important;
  }

  /* Expander */
  .streamlit-expanderHeader {
    font-family: 'Share Tech Mono', monospace !important;
    font-size: 0.75rem !important;
    color: #4da6ff !important;
    background: #0d1117 !important;
    border: 1px solid #1e2d3d !important;
    border-radius: 4px !important;
  }
</style>
""", unsafe_allow_html=True)

# ─── Plotly dark theme helper ──────────────────────────────────────────────────
PLOTLY_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="#0d1117",
    font=dict(family="Share Tech Mono, monospace", color="#c9d1d9", size=11),
    margin=dict(l=20, r=20, t=40, b=20),
    xaxis=dict(gridcolor="#1e2d3d", zerolinecolor="#1e2d3d"),
    yaxis=dict(gridcolor="#1e2d3d", zerolinecolor="#1e2d3d"),
    colorway=["#00ff88", "#ff4d6d", "#4da6ff", "#ffa500", "#c678dd", "#56b6c2"],
)

# ─── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown('<div class="cyber-header" style="font-size:1.4rem">🛡️ CYBER<span>API</span></div>', unsafe_allow_html=True)
    st.markdown('<div class="cyber-sub">LOG ANALYSIS ENGINE</div>', unsafe_allow_html=True)
    st.divider()

    api_url = st.text_input(
        "API URL",
        value="http://localhost:8000/analyze",
        help="URL de l'endpoint FastAPI",
    )

    uploaded_file = st.file_uploader(
        "Charger un fichier .log",
        type=["log"],
        help="Fichier de logs Apache, Nginx, ou custom",
    )

    analyze_btn = st.button("▶ LANCER L'ANALYSE", use_container_width=True, disabled=uploaded_file is None)

    st.divider()
    st.markdown('<div style="font-family:\'Share Tech Mono\',monospace;font-size:0.65rem;color:#6e7681;">COUCHES ACTIVES</div>', unsafe_allow_html=True)
    st.markdown("🔴 **SOC** — Signatures (XSS, SQLi, LFI…)")
    st.markdown("🔵 **ML** — Isolation Forest")
    st.markdown("🟢 **LLM** — Interprétation")

# ─── Main header ───────────────────────────────────────────────────────────────
st.markdown('<div class="cyber-header">Analyse de logs <span>multi-couches</span></div>', unsafe_allow_html=True)
st.markdown('<div class="cyber-sub">SOC · MACHINE LEARNING · LLM INTERPRETATION</div>', unsafe_allow_html=True)

# ─── Session state ─────────────────────────────────────────────────────────────
if "result" not in st.session_state:
    st.session_state.result = None

# ─── Run analysis ──────────────────────────────────────────────────────────────
if analyze_btn and uploaded_file:
    with st.spinner("Analyse en cours…"):
        try:
            files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "text/plain")}
            resp = requests.post(api_url, files=files, timeout=300)
            resp.raise_for_status()
            st.session_state.result = resp.json()
        except requests.exceptions.ConnectionError:
            st.error(f"❌ Impossible de joindre l'API sur `{api_url}`. Lance d'abord `uvicorn main:app --reload`.")
            st.stop()
        except Exception as e:
            st.error(f"❌ Erreur : {e}")
            st.stop()

# ─── Display results ───────────────────────────────────────────────────────────
if st.session_state.result:
    data = st.session_state.result
    soc  = data.get("couche_soc", {})
    ml   = data.get("couche_ml",  {})
    llm  = data.get("interpretation_llm", "")

    soc_data = soc.get("data", [])
    ml_data  = ml.get("data",  [])

    # ── KPI row ──────────────────────────────────────────────────────────────
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Logs analysés",   ml.get("total_logs_analyses", 0))
    k2.metric("Alertes SOC",     soc.get("total_alertes", 0),    delta=None if soc.get("total_alertes",0)==0 else f"⚠️ {soc.get('total_alertes',0)}", delta_color="inverse")
    k3.metric("Anomalies ML",    ml.get("total_alertes",  0),    delta=None if ml.get("total_alertes",0)==0  else f"🔴 {ml.get('total_alertes',0)}",  delta_color="inverse")
    k4.metric("Statut SOC",      "✅ OK" if soc.get("status") == "no_alerts" else "🚨 ALERTE")

    st.divider()

    # ── Tabs ──────────────────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4 = st.tabs([
        "🔴  SOC — SIGNATURES",
        "🔵  ML — ANOMALIES",
        "🟡  TIMELINE",
        "🟢  LLM — INTERPRÉTATION",
    ])

    # ════════════════════════════════════════════════════════════════════════
    # TAB 1 — SOC
    # ════════════════════════════════════════════════════════════════════════
    with tab1:
        if not soc_data:
            st.info("Aucune alerte SOC détectée.")
        else:
            df_soc = pd.DataFrame(soc_data)

            col_a, col_b = st.columns([1, 1])

            # Bar chart: alertes par type
            with col_a:
                st.markdown('<div class="section-tag">Distribution par type d\'attaque</div>', unsafe_allow_html=True)
                if "type" in df_soc.columns:
                    counts = df_soc["type"].value_counts().reset_index()
                    counts.columns = ["type", "count"]
                else:
                    # fallback: cherche toute colonne qui ressemble à un type
                    type_col = next((c for c in df_soc.columns if "type" in c.lower() or "attack" in c.lower() or "category" in c.lower()), df_soc.columns[0])
                    counts = df_soc[type_col].value_counts().reset_index()
                    counts.columns = ["type", "count"]

                colors = ["#ff4d6d", "#ffa500", "#c678dd", "#4da6ff", "#00ff88", "#56b6c2"]
                fig_bar = go.Figure(go.Bar(
                    x=counts["count"],
                    y=counts["type"],
                    orientation="h",
                    marker=dict(
                        color=colors[:len(counts)],
                        line=dict(color="rgba(0,0,0,0)", width=0),
                    ),
                    text=counts["count"],
                    textposition="outside",
                    textfont=dict(family="Share Tech Mono", size=11, color="#c9d1d9"),
                ))
                fig_bar.update_layout(**PLOTLY_LAYOUT, title="Attaques détectées", height=320)
                fig_bar.update_yaxes(categoryorder="total ascending")
                st.plotly_chart(fig_bar, use_container_width=True)

            # Pie chart: sévérité
            with col_b:
                st.markdown('<div class="section-tag">Répartition par sévérité</div>', unsafe_allow_html=True)
                sev_col = next((c for c in df_soc.columns if "sev" in c.lower() or "level" in c.lower() or "risk" in c.lower() or "severity" in c.lower()), None)

                if sev_col:
                    sev_counts = df_soc[sev_col].value_counts()
                    fig_pie = go.Figure(go.Pie(
                        labels=sev_counts.index.tolist(),
                        values=sev_counts.values.tolist(),
                        hole=0.55,
                        marker=dict(colors=["#ff4d6d", "#ffa500", "#4da6ff", "#00ff88"], line=dict(color="#080c10", width=2)),
                        textfont=dict(family="Share Tech Mono", size=11),
                    ))
                    fig_pie.update_layout(**PLOTLY_LAYOUT, title="Sévérité", height=320)
                    st.plotly_chart(fig_pie, use_container_width=True)
                else:
                    # fallback: pie sur type
                    fig_pie = go.Figure(go.Pie(
                        labels=counts["type"].tolist(),
                        values=counts["count"].tolist(),
                        hole=0.55,
                        marker=dict(colors=colors, line=dict(color="#080c10", width=2)),
                        textfont=dict(family="Share Tech Mono", size=11),
                    ))
                    fig_pie.update_layout(**PLOTLY_LAYOUT, title="Types d'attaques", height=320)
                    st.plotly_chart(fig_pie, use_container_width=True)

            # Table détail
            st.markdown('<div class="section-tag">Détail des alertes SOC</div>', unsafe_allow_html=True)
            st.dataframe(
                df_soc,
                use_container_width=True,
                hide_index=True,
            )

    # ════════════════════════════════════════════════════════════════════════
    # TAB 2 — ML
    # ════════════════════════════════════════════════════════════════════════
    with tab2:
        if not ml_data:
            st.info("Aucune anomalie ML détectée.")
        else:
            df_ml = pd.DataFrame(ml_data)

            col_c, col_d = st.columns([1, 1])

            # Histogram: anomaly scores
            with col_c:
                st.markdown('<div class="section-tag">Distribution des scores d\'anomalie</div>', unsafe_allow_html=True)
                if "anomaly_score" in df_ml.columns:
                    fig_hist = go.Figure(go.Histogram(
                        x=df_ml["anomaly_score"],
                        nbinsx=20,
                        marker=dict(color="#4da6ff", line=dict(color="#080c10", width=1)),
                        opacity=0.85,
                    ))
                    fig_hist.add_vline(
                        x=df_ml["anomaly_score"].mean(),
                        line_dash="dash",
                        line_color="#00ff88",
                        annotation_text=f"μ = {df_ml['anomaly_score'].mean():.3f}",
                        annotation_font=dict(family="Share Tech Mono", color="#00ff88", size=10),
                    )
                    fig_hist.update_layout(**PLOTLY_LAYOUT, title="Scores Isolation Forest", height=320)
                    st.plotly_chart(fig_hist, use_container_width=True)

            # Scatter: score vs index
            with col_d:
                st.markdown('<div class="section-tag">Scatter — score vs index de log</div>', unsafe_allow_html=True)
                if "anomaly_score" in df_ml.columns:
                    fig_scatter = go.Figure(go.Scatter(
                        x=list(range(len(df_ml))),
                        y=df_ml["anomaly_score"],
                        mode="markers",
                        marker=dict(
                            color=df_ml["anomaly_score"],
                            colorscale=[[0, "#4da6ff"], [0.5, "#ffa500"], [1, "#ff4d6d"]],
                            size=7,
                            showscale=True,
                            colorbar=dict(
                                title="Score",
                                titlefont=dict(family="Share Tech Mono", size=10, color="#6e7681"),
                                tickfont=dict(family="Share Tech Mono", size=9, color="#6e7681"),
                            ),
                        ),
                    ))
                    fig_scatter.update_layout(**PLOTLY_LAYOUT, title="Anomalies par position", xaxis_title="Index log", yaxis_title="Score", height=320)
                    st.plotly_chart(fig_scatter, use_container_width=True)

            # Top features
            st.markdown('<div class="section-tag">Top features des logs anormaux</div>', unsafe_allow_html=True)
            exclude = {"anomaly_score", "prediction"}
            num_cols = [c for c in df_ml.select_dtypes(include="number").columns if c not in exclude]
            if num_cols:
                top_feats = df_ml[num_cols].mean().sort_values(ascending=False).head(10)
                fig_feat = go.Figure(go.Bar(
                    x=top_feats.index.tolist(),
                    y=top_feats.values.tolist(),
                    marker=dict(color="#4da6ff", opacity=0.8, line=dict(color="#080c10", width=1)),
                ))
                fig_feat.update_layout(**PLOTLY_LAYOUT, title="Moyenne des features (logs anormaux)", height=280)
                st.plotly_chart(fig_feat, use_container_width=True)

            # Table
            st.markdown('<div class="section-tag">Logs anormaux détectés</div>', unsafe_allow_html=True)
            st.dataframe(df_ml, use_container_width=True, hide_index=True)

    # ════════════════════════════════════════════════════════════════════════
    # TAB 3 — TIMELINE
    # ════════════════════════════════════════════════════════════════════════
    with tab3:
        st.markdown('<div class="section-tag">Timeline des événements suspects</div>', unsafe_allow_html=True)

        # Cherche colonne temporelle dans SOC ou ML
        all_events = []

        time_candidates = ["timestamp", "time", "date", "datetime", "ts"]

        for record in soc_data:
            t_col = next((k for k in record.keys() if any(c in k.lower() for c in time_candidates)), None)
            t_type = next((k for k in record.keys() if "type" in k.lower() or "attack" in k.lower()), None)
            if t_col:
                all_events.append({
                    "time": record[t_col],
                    "label": record.get(t_type, "SOC Alert"),
                    "source": "SOC",
                    "color": "#ff4d6d",
                })

        for record in ml_data:
            t_col = next((k for k in record.keys() if any(c in k.lower() for c in time_candidates)), None)
            if t_col:
                all_events.append({
                    "time": record[t_col],
                    "label": f"Anomalie (score: {record.get('anomaly_score', '?'):.3f})" if isinstance(record.get("anomaly_score"), float) else "Anomalie ML",
                    "source": "ML",
                    "color": "#4da6ff",
                })

        if all_events:
            df_ev = pd.DataFrame(all_events)
            try:
                df_ev["time"] = pd.to_datetime(df_ev["time"])
                df_ev = df_ev.sort_values("time")

                fig_tl = go.Figure()
                for src, grp in df_ev.groupby("source"):
                    color = "#ff4d6d" if src == "SOC" else "#4da6ff"
                    fig_tl.add_trace(go.Scatter(
                        x=grp["time"],
                        y=[src] * len(grp),
                        mode="markers+text",
                        name=src,
                        marker=dict(color=color, size=10, symbol="circle", line=dict(color="#080c10", width=1)),
                        text=grp["label"],
                        textposition="top center",
                        textfont=dict(size=9, family="Share Tech Mono"),
                    ))

                fig_tl.update_layout(
                    **PLOTLY_LAYOUT,
                    title="Timeline des événements",
                    height=350,
                    yaxis=dict(categoryorder="array", categoryarray=["ML", "SOC"]),
                    showlegend=True,
                    legend=dict(font=dict(family="Share Tech Mono", size=10)),
                )
                st.plotly_chart(fig_tl, use_container_width=True)

                # Bar par heure
                df_ev["hour"] = df_ev["time"].dt.floor("h")
                by_hour = df_ev.groupby(["hour", "source"]).size().reset_index(name="count")
                fig_hour = px.bar(
                    by_hour, x="hour", y="count", color="source",
                    color_discrete_map={"SOC": "#ff4d6d", "ML": "#4da6ff"},
                    barmode="group",
                    title="Événements par heure",
                )
                fig_hour.update_layout(**PLOTLY_LAYOUT, height=280)
                st.plotly_chart(fig_hour, use_container_width=True)

            except Exception:
                st.warning("⚠️ Colonne temporelle trouvée mais non parsable. Affichage brut :")
                st.dataframe(pd.DataFrame(all_events), use_container_width=True)
        else:
            st.info("Aucune colonne temporelle trouvée dans les données SOC/ML. La timeline nécessite un champ `timestamp`, `time` ou `date`.")

            # Fallback: bar chart combiné SOC + ML par index
            if soc_data or ml_data:
                combined = (
                    [{"index": i, "source": "SOC", "y": 1} for i in range(len(soc_data))] +
                    [{"index": i, "source": "ML",  "y": df_ml["anomaly_score"].iloc[i] if "anomaly_score" in df_ml.columns else 1} for i in range(len(ml_data))]
                ) if ml_data else [{"index": i, "source": "SOC", "y": 1} for i in range(len(soc_data))]

                df_comb = pd.DataFrame(combined)
                fig_comb = px.scatter(
                    df_comb, x="index", y="y", color="source",
                    color_discrete_map={"SOC": "#ff4d6d", "ML": "#4da6ff"},
                    title="Événements par index de log",
                )
                fig_comb.update_layout(**PLOTLY_LAYOUT, height=300)
                st.plotly_chart(fig_comb, use_container_width=True)

    # ════════════════════════════════════════════════════════════════════════
    # TAB 4 — LLM
    # ════════════════════════════════════════════════════════════════════════
    with tab4:
        st.markdown('<div class="section-tag">Interprétation générée par le LLM</div>', unsafe_allow_html=True)
        if llm:
            st.markdown(f'<div class="llm-box">{llm}</div>', unsafe_allow_html=True)
        else:
            st.info("Aucune interprétation LLM disponible.")

        # Raw JSON
        with st.expander("📦 Payload complet (JSON brut)"):
            st.json(data)

else:
    # ── Empty state ──────────────────────────────────────────────────────────
    st.markdown("""
    <div style="
      text-align:center;
      padding: 80px 20px;
      font-family: 'Share Tech Mono', monospace;
      color: #6e7681;
    ">
      <div style="font-size: 3rem; margin-bottom: 16px;">🛡️</div>
      <div style="font-size: 1rem; letter-spacing: 2px; margin-bottom: 8px;">EN ATTENTE D'UN FICHIER</div>
      <div style="font-size: 0.75rem;">Charge un fichier .log dans la sidebar pour lancer l'analyse</div>
    </div>
    """, unsafe_allow_html=True)