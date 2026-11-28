"""Style commun aux pages Streamlit (application principale et SOC Dashboard)."""

from __future__ import annotations

import html

import streamlit as st

# CSS statique uniquement : aucune donnée utilisateur n'y est injectée.
STATIC_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, .stApp, [class*="css"] { font-family: 'Space Grotesk', system-ui, sans-serif; }
code, pre, .mono { font-family: 'JetBrains Mono', ui-monospace, monospace !important; }

.stApp {
    background:
        radial-gradient(900px 500px at 8% -10%, rgba(34, 211, 238, .13), transparent 60%),
        radial-gradient(800px 500px at 100% 0%, rgba(167, 139, 250, .12), transparent 60%),
        #060a14;
    color: #e2e8f0;
}
header[data-testid="stHeader"] { background: transparent; }
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0b1222 0%, #080d1a 100%);
    border-right: 1px solid rgba(148, 163, 184, .12);
}
h1, h2, h3 { color: #f8fafc; letter-spacing: -0.015em; }
.block-container { padding-top: 1.6rem; max-width: 1280px; }

/* ---------- Bandeau ---------- */
.hero {
    position: relative; overflow: hidden;
    border: 1px solid rgba(148, 163, 184, .16); border-radius: 18px;
    padding: 26px 30px; margin-bottom: 18px;
    background: linear-gradient(120deg, rgba(34, 211, 238, .10), rgba(167, 139, 250, .08) 55%, rgba(15, 23, 42, .6));
}
.hero::after {
    content: ""; position: absolute; right: -60px; top: -60px; width: 220px; height: 220px;
    border-radius: 50%; background: radial-gradient(circle, rgba(34, 211, 238, .25), transparent 70%);
}
.hero-badge {
    display: inline-block; font-size: .72rem; letter-spacing: .12em; text-transform: uppercase;
    color: #67e8f9; border: 1px solid rgba(103, 232, 249, .35); border-radius: 999px;
    padding: 3px 12px; margin-bottom: 10px; font-family: 'JetBrains Mono', monospace;
}
.hero h1 {
    margin: 0; font-size: 2.1rem; font-weight: 700;
    background: linear-gradient(90deg, #f8fafc, #67e8f9 60%, #c4b5fd);
    -webkit-background-clip: text; background-clip: text; color: transparent;
}
.hero p { margin: 6px 0 0; color: #94a3b8; }

/* ---------- Cartes ---------- */
div[data-testid="stMetric"] {
    background: rgba(15, 23, 42, .65); padding: 16px 18px; border-radius: 14px;
    border: 1px solid rgba(148, 163, 184, .14);
}
div[data-testid="stExpander"] {
    background: rgba(15, 23, 42, .5); border: 1px solid rgba(148, 163, 184, .14); border-radius: 12px;
}
div[data-testid="stPlotlyChart"] {
    background: rgba(15, 23, 42, .55); border: 1px solid rgba(148, 163, 184, .14);
    border-radius: 14px; padding: 6px;
}

/* ---------- Onglets ---------- */
div[data-baseweb="tab-list"] { gap: 6px; border-bottom: 1px solid rgba(148, 163, 184, .14); }
button[data-baseweb="tab"] {
    font-weight: 500; border-radius: 10px 10px 0 0; padding: 8px 16px;
}
button[data-baseweb="tab"][aria-selected="true"] { background: rgba(34, 211, 238, .10); color: #67e8f9; }

/* ---------- Carte de risque ---------- */
.risk-card {
    display: flex; align-items: center; gap: 28px;
    background: linear-gradient(120deg, rgba(15, 23, 42, .85), rgba(15, 23, 42, .55));
    border: 1px solid rgba(148, 163, 184, .16); border-left: 5px solid var(--accent);
    border-radius: 16px; padding: 22px 28px;
    box-shadow: 0 0 40px -18px var(--accent);
}
.gauge {
    --size: 132px;
    width: var(--size); height: var(--size); border-radius: 50%; flex: none;
    background: conic-gradient(var(--accent) calc(var(--pct) * 1%), #1e293b 0);
    display: grid; place-items: center; position: relative;
}
.gauge::before {
    content: ""; position: absolute; inset: 12px; border-radius: 50%; background: #0b1222;
}
.gauge > div { position: relative; text-align: center; }
.gauge span { font-size: 2.4rem; font-weight: 700; color: #f8fafc; line-height: 1; }
.gauge small { display: block; font-size: .7rem; color: #94a3b8; margin-top: 2px; }
.risk-level { font-size: 1.8rem; font-weight: 700; color: var(--accent); line-height: 1.1; }
.risk-note { color: #94a3b8; margin-top: 6px; max-width: 52ch; line-height: 1.5; }

/* ---------- Indicateurs clés ---------- */
.kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 16px 0 6px; }
.kpi {
    background: rgba(15, 23, 42, .65); border: 1px solid rgba(148, 163, 184, .14);
    border-top: 3px solid var(--accent); border-radius: 14px; padding: 14px 18px;
}
.kpi-label { color: #94a3b8; font-size: .78rem; text-transform: uppercase; letter-spacing: .08em; }
.kpi-value { color: #f8fafc; font-size: 1.9rem; font-weight: 700; margin-top: 2px; }

@media (max-width: 800px) {
    .kpi-grid { grid-template-columns: repeat(2, 1fr); }
    .risk-card { flex-direction: column; align-items: flex-start; }
}
@media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
</style>
"""


def apply_style() -> None:
    """À appeler juste après st.set_page_config() sur chaque page."""
    st.markdown(STATIC_CSS, unsafe_allow_html=True)


def build_hero_html(title: str, subtitle: str, badge: str) -> str:
    """Construit le bandeau d'en-tête ; tout le texte est échappé."""
    return f"""
        <div class="hero">
            <div class="hero-badge">{html.escape(badge)}</div>
            <h1>{html.escape(title)}</h1>
            <p>{html.escape(subtitle)}</p>
        </div>
        """


def render_hero(title: str, subtitle: str, badge: str = "SOC") -> None:
    st.markdown(build_hero_html(title, subtitle, badge), unsafe_allow_html=True)


def style_figure(fig, height: int = 340):
    """Applique le thème sombre commun aux graphes Plotly."""
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": "Space Grotesk, sans-serif", "color": "#cbd5e1"},
        margin={"l": 20, "r": 20, "t": 50, "b": 20},
        height=height,
        title_font={"size": 16, "color": "#f1f5f9"},
    )
    return fig