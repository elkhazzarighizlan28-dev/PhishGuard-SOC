import streamlit as st

from src.dashboard import render_dashboard
from src.ui_style import apply_style, render_hero

st.set_page_config(
    page_title="PhishGuard SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_style()
render_hero(
    "Incident Dashboard",
    "Suivi des incidents, audit d'intégrité et tendances",
    "SOC",
)

render_dashboard("user") 
import streamlit as st

from src.auth_ui import require_login
from src.dashboard import render_dashboard
from src.ui_style import apply_style, render_hero

st.set_page_config(
    page_title="PhishGuard SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_style()
user = require_login("view_incidents")

render_hero(
    "Incident Dashboard",
    "Suivi des incidents, audit d'intégrité et tendances",
    "SOC",
)

render_dashboard(user)