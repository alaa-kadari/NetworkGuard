"""Shared dashboard navigation and theme."""

import streamlit as st

GROUPS = {
    "Monitor": [
        ("Overview", "dashboard"),
        ("Live Monitoring", "sensors"),
        ("Network Topology", "hub"),
        ("Asset Inventory", "devices"),
        ("My Device", "computer"),
    ],
    "Analyze": [
        ("Network Analysis", "bar_chart"),
        ("PCAP Explorer", "table_view"),
        ("Behavioral Analysis", "query_stats"),
        ("ML Anomalies", "scatter_plot"),
    ],
    "Investigate": [
        ("Threat Detection", "radar"),
        ("Alert Investigation", "troubleshoot"),
        ("Threat Intelligence", "policy"),
        ("IP Reputation", "verified_user"),
        ("GeoIP Map", "public"),
    ],
    "Respond": [
        ("Response Center", "health_and_safety"),
        ("Incident History", "history"),
        ("Custom Rules", "tune"),
    ],
}

STYLE = """
<style>
[data-testid="stMainBlockContainer"].block-container {
  max-width:none; width:100%; padding:4.2rem clamp(1rem,3vw,4rem) 3rem;
}
[data-testid="stSidebar"] {background:#0f1829;border-right:1px solid #23344c}
[data-testid="stSidebarUserContent"] {padding:0 1rem 1.2rem}
[data-testid="stSidebarUserContent"] [data-testid="stVerticalBlock"] {gap:3px}
[data-testid="stSidebar"] [class*="st-key-nav_"] button > div {justify-content:flex-start;width:100%}
.ng-brand {display:flex;align-items:center;gap:9px;font-size:1.35rem;font-weight:750;
letter-spacing:-.04em;color:#f6faff;margin-bottom:.7rem}
.ng-brand i {width:23px;height:27px;background:linear-gradient(90deg,#64dcfa 50%,#3087f2 50%);
clip-path:polygon(50% 0,98% 18%,92% 63%,75% 84%,50% 100%,25% 84%,8% 63%,2% 18%)}
.ng-brand small {font-size:12px;color:#93a9bf;letter-spacing:0;margin-left:auto}
.ng-group {color:#91a8c5;font-weight:650;letter-spacing:.13em;text-transform:uppercase;
font-size:.71rem;margin:1rem 0 .26rem .7rem}
[data-testid="stSidebar"] [class*="st-key-nav_"] button {
 justify-content:flex-start; border:1px solid transparent; background:transparent;
 color:#c5d3e7;padding:.33rem .65rem;min-height:2.18rem;border-radius:8px;gap:.72rem;
}
[data-testid="stSidebar"] [class*="st-key-nav_"] button p {font-size:.95rem;font-weight:500}
[data-testid="stSidebar"] [class*="st-key-nav_"] button:hover {background:#1b2a41;color:white}
[data-testid="stSidebar"] [class*="st-key-nav_"] button[kind="primary"] {
 background:#163452;color:#77dcff;border-color:#245073;box-shadow:inset 3px 0 #38bdf8}
[data-testid="stMain"] h1 {font-size:clamp(1.85rem,2.6vw,2.5rem);letter-spacing:-.04em;padding:0 0 .25rem}
[data-testid="stMain"] h3 {font-size:1.4rem;letter-spacing:-.02em}
[data-testid="stMain"] h4 {font-size:1.15rem}
[data-testid="stMain"] [data-testid="stCaptionContainer"] p {color:#acbed4;font-size:.94rem}
[data-testid="stMain"] [data-testid="stWidgetLabel"] p {font-size:.94rem}
[data-testid="stMetric"] {background:#141f32;border:1px solid #293951;padding:1.08rem 1.2rem;border-radius:13px}
[data-testid="stMetricLabel"] p {font-size:.94rem;color:#b8cae0}
[data-testid="stMetricValue"] {font-weight:650;letter-spacing:-.035em;color:#f8fafc;font-variant-numeric:tabular-nums}
[data-testid="stMetricValue"] > div {white-space:normal;overflow-wrap:anywhere;font-size:clamp(1.48rem,2.2vw,2.15rem)}
[data-testid="stMain"] [data-testid="stVerticalBlockBorderWrapper"] {border-color:#293951}
[data-testid="stDataFrame"] {border-radius:9px;overflow:hidden}
[data-testid="stDownloadButton"] button {background:#1d4ed8;color:white;border:0}
[data-testid="stDownloadButton"] button:hover {background:#2563eb}
.ng-context {color:#aec0d6;font-size:.95rem;display:flex;align-items:center;gap:8px 20px;flex-wrap:wrap}
.ng-context strong {color:#62d4ff;overflow-wrap:anywhere}
.ng-kpis {display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.ng-card {padding:1.05rem 1.18rem;background:linear-gradient(115deg,#17253a,#121d30);
border:1px solid #2a3a52;border-radius:14px;min-width:0}
.ng-card header {display:flex;align-items:center;gap:9px;color:#c3d3e6;font-size:.96rem}
.ng-card header:before {content:"";width:9px;height:9px;border-radius:3px;background:var(--accent)}
.ng-card b {display:block;font-size:clamp(1.65rem,2.5vw,2.35rem);line-height:1.35;margin:.28rem 0;
font-variant-numeric:tabular-nums;letter-spacing:-.04em;color:#f5f9ff}
.ng-card small {color:#aabed5;font-size:.88rem}
@media(max-width:1050px){.ng-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:500px){.ng-card{padding:.75rem}.ng-kpis{gap:8px}.ng-card header{font-size:.85rem}}
</style>
"""


def _select(page):
    st.session_state.ng_page = page


def navigation():
    st.html(STYLE)
    selected = st.session_state.get("ng_page", "Overview")
    with st.sidebar:
        st.html('<div class="ng-brand"><i></i>NetworkGuard<small>v18.0</small></div>')
        dataset = st.empty()
        for group, pages in GROUPS.items():
            st.html(f'<div class="ng-group">{group}</div>')
            for page, icon in pages:
                st.button(
                    page,
                    icon=f":material/{icon}:",
                    key="nav_" + icon,
                    type="primary" if page == selected else "tertiary",
                    on_click=_select,
                    args=(page,),
                    width="stretch",
                )
    return selected, dataset
