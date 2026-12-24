import streamlit as st
import pandas as pd

from datetime import datetime, timedelta, timezone


# =====================================
# PAGE CONFIGURATION
# =====================================

st.set_page_config(
    page_title="SentinelX | Security Operations Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =====================================
# DARK CYBERSECURITY THEME
# =====================================

st.markdown("""
<style>

.stApp {
    background-color: #090b0d;
    color: #e8eaf0;
}

[data-testid="stSidebar"] {
    background-color: #0c0e11;
    border-right: 1px solid #25282d;
}

[data-testid="stAppViewContainer"] p,
[data-testid="stAppViewContainer"] h1,
[data-testid="stAppViewContainer"] h2,
[data-testid="stAppViewContainer"] h3,
[data-testid="stAppViewContainer"] label,
[data-testid="stAppViewContainer"] button,
[data-testid="stAppViewContainer"] input,
[data-testid="stAppViewContainer"] small,
[data-testid="stSidebar"] p,
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3 {
    font-family: system-ui, sans-serif !important;
}

h1, h2, h3 {
    color: #ffffff !important;
    font-weight: 850 !important;
    letter-spacing: -1px;
}

h1 {
    font-size: 48px !important;
    letter-spacing: -2px;
}

[data-testid="stMetric"] {
    background: #101316;
    border: 1px solid #262a30;
    border-radius: 12px;
    padding: 20px;
    border-top: 2px solid #00ff9c;
}

[data-testid="stMetricLabel"] {
    color: #a3a9b5;
    font-size: 14px;
}

[data-testid="stMetricValue"] {
    color: #ffffff;
    font-size: 42px;
    font-weight: 800;
}

.stButton > button {
    background: #111519;
    color: #00ff9c;
    border: 1px solid #00a86b;
    border-radius: 8px;
    padding: 10px 18px;
    font-weight: 700;
    transition: 0.2s ease;
}

.stButton > button:hover {
    background: #00ff9c;
    color: #090b0d;
    border: 1px solid #00ff9c;
    box-shadow: 0 0 15px #00ff9c44;
}

[data-testid="stDataFrame"] {
    border: 1px solid #262a30;
    border-radius: 10px;
    overflow: hidden;
}

[data-testid="stSidebar"] label {
    color: #d0d4dc;
}

hr {
    border-color: #262a30;
}

.sx-brand {
    font-size: 42px;
    font-weight: 900;
    letter-spacing: -3px;
    color: white;
    margin-bottom: 0px;
}

.sx-brand span {
    color: #00ff9c;
}

.sx-kicker {
    color: #00ff9c;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 3px;
    margin-top: 22px;
    margin-bottom: 8px;
}

.sx-muted {
    color: #9299a6;
    font-size: 14px;
}

.sx-terminal {
    background: #0d1210;
    border: 1px solid #26342d;
    border-radius: 12px;
    padding: 22px;
    margin-top: 12px;
    margin-bottom: 20px;
    overflow-wrap: anywhere;
}

.sx-terminal-title {
    color: #ffffff;
    font-weight: 800;
    font-size: 19px;
    margin-bottom: 15px;
}

.sx-terminal-line {
    font-size: 14px;
    margin-bottom: 10px;
}

.sx-green {
    color: #00ff9c;
}

.sx-orange {
    color: #ffb454;
}

.sx-red {
    color: #ff5c67;
}

.sx-secondary {
    color: #a3a9b5;
}

.sx-demo {
    color: #00ff9c;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 2px;
}

</style>
""", unsafe_allow_html=True)


# =====================================
# DEMONSTRATION DATA
# =====================================

def utc_now():
    return datetime.now(timezone.utc)


def create_initial_events():
    now = utc_now()

    return [
        {
            "event_id": 4624,
            "username": "demo_user",
            "ip_address": "198.51.100.20",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=12),
            "source": "Simulated Demo Data"
        },
        {
            "event_id": 4625,
            "username": "demo_user",
            "ip_address": "198.51.100.20",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=10),
            "source": "Simulated Demo Data"
        },
        {
            "event_id": 4624,
            "username": "demo_analyst",
            "ip_address": "198.51.100.21",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=8),
            "source": "Simulated Demo Data"
        },
        {
            "event_id": 4624,
            "username": "demo_user",
            "ip_address": "198.51.100.20",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=6),
            "source": "Simulated Demo Data"
        },
        {
            "event_id": 4625,
            "username": "demo_admin",
            "ip_address": "192.0.2.10",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=4),
            "source": "Simulated Demo Data"
        },
        {
            "event_id": 4624,
            "username": "demo_analyst",
            "ip_address": "198.51.100.21",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=2),
            "source": "Simulated Demo Data"
        }
    ]


# Each browser session receives its own demonstration data.

if "events" not in st.session_state:
    st.session_state.events = create_initial_events()

if "alerts" not in st.session_state:
    st.session_state.alerts = []

if "demo_runs" not in st.session_state:
    st.session_state.demo_runs = 0


# =====================================
# DEMONSTRATION DETECTION ENGINE
# =====================================

def detect_brute_force(events):
    """
    Demonstration rule:
    Five failed login attempts from the same username
    and IP address within ten minutes.
    """

    failed_events = [
        event for event in events
        if event["event_id"] == 4625
    ]

    grouped_events = {}

    for event in failed_events:
        key = (
            event["username"],
            event["ip_address"]
        )

        if key not in grouped_events:
            grouped_events[key] = []

        grouped_events[key].append(event)

    detected_alerts = []

    for key, group in grouped_events.items():

        group = sorted(
            group,
            key=lambda event: event["event_time"]
        )

        if len(group) < 5:
            continue

        for index in range(len(group) - 4):

            window = group[index:index + 5]

            time_difference = (
                window[-1]["event_time"]
                - window[0]["event_time"]
            )

            if time_difference <= timedelta(minutes=10):

                detected_alerts.append({
                    "alert_type": "Potential Brute-Force Activity",
                    "severity": "HIGH",
                    "username": key[0],
                    "ip_address": key[1],
                    "failed_attempts": len(window),
                    "alert_time": window[-1]["event_time"],
                    "description": (
                        "Five failed authentication attempts "
                        "within ten minutes."
                    ),
                    "source": "Simulated Detection Rule"
                })

                break

    return detected_alerts


def generate_demo_activity():
    now = utc_now()

    new_events = []

    for minute in range(5):

        event = {
            "event_id": 4625,
            "username": "demo_admin",
            "ip_address": "192.0.2.10",
            "computer": "SENTINELX-DEMO",
            "event_time": now - timedelta(minutes=4-minute),
            "source": "Simulated Demo Data"
        }

        new_events.append(event)

    st.session_state.events.extend(new_events)

    # Each click represents one independent demo scenario.

    new_alerts = detect_brute_force(new_events)

    st.session_state.alerts.extend(new_alerts)

    st.session_state.demo_runs += 1

    return len(new_events), len(new_alerts)


def prepare_dataframe(records):

    df = pd.DataFrame(records)

    if "event_time" in df.columns:
        df["event_time"] = df["event_time"].dt.strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

    if "alert_time" in df.columns:
        df["alert_time"] = df["alert_time"].dt.strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

    return df


# =====================================
# SIDEBAR
# =====================================

st.sidebar.markdown("""
<div class="sx-brand">
    sentinel<span>x.</span>
</div>
<div class="sx-demo">
    SECURITY OPERATIONS CENTER
</div>
""", unsafe_allow_html=True)

st.sidebar.divider()

st.sidebar.caption("COMMAND CENTER")

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Security Events",
        "Alerts",
        "About"
    ],
    label_visibility="collapsed"
)

st.sidebar.divider()

st.sidebar.caption("SENTINELX v2.1")
st.sidebar.caption("PUBLIC DEMONSTRATION")
st.sidebar.caption("SIMULATED DATA ONLY")

st.sidebar.divider()

if st.sidebar.button("Reset Demo Session"):
    st.session_state.events = create_initial_events()
    st.session_state.alerts = []
    st.session_state.demo_runs = 0
    st.rerun()


# =====================================
# MAIN HEADER
# =====================================

st.markdown("""
<div class="sx-kicker">
    SECURITY OPERATIONS CENTER
</div>
""", unsafe_allow_html=True)

st.title("SentinelX.")

st.caption(
    "Windows Security Monitoring & Threat Detection"
)

st.info(
    "PUBLIC DEMO — All events and IP addresses are simulated. "
    "This application is not connected to a Windows computer."
)


# =====================================
# OVERVIEW
# =====================================

if page == "Overview":

    st.markdown("""
    <div class="sx-kicker">
        01 / SECURITY OVERVIEW
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Security Monitoring Overview")

    st.caption(
        "Monitor authentication activity and explore "
        "rule-based threat detection."
    )

    col1, col2 = st.columns(2)

    with col1:

        st.markdown("**EVENT COLLECTION**")

        st.caption(
            "Live Windows event collection is disabled "
            "in this public version."
        )

        st.button(
            "Windows Collection Disabled",
            disabled=True,
            use_container_width=True
        )

    with col2:

        st.markdown("**DETECTION SIMULATION**")

        st.caption(
            "Generate five simulated failed authentication "
            "attempts to test the detection rule."
        )

        if st.button(
            "Generate Demo Brute-Force Activity",
            use_container_width=True
        ):

            count, alert_count = generate_demo_activity()

            st.success(
                f"Generated {count} simulated events "
                f"and {alert_count} security alert(s)."
            )

    events = st.session_state.events
    alerts = st.session_state.alerts

    total_events = len(events)

    failed_logins = sum(
        1 for event in events
        if event["event_id"] == 4625
    )

    successful_logins = sum(
        1 for event in events
        if event["event_id"] == 4624
    )

    high_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "HIGH"
    )

    st.divider()

    st.markdown("""
    <div class="sx-kicker">
        02 / SECURITY TELEMETRY
    </div>
    """, unsafe_allow_html=True)

    metric1, metric2, metric3, metric4 = st.columns(4)

    metric1.metric(
        "Total Events",
        total_events
    )

    metric2.metric(
        "Failed Logins",
        failed_logins
    )

    metric3.metric(
        "Successful Logins",
        successful_logins
    )

    metric4.metric(
        "High Severity Alerts",
        high_alerts
    )

    st.divider()

    # =================================
    # MONITORING CONSOLE
    # =================================

    st.markdown("""
    <div class="sx-kicker">
        03 / SYSTEM STATUS
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Monitoring Console")

    st.caption(
        "Current summary of simulated security activity."
    )

    console_html = (
        '<div class="sx-terminal">'
        '<div class="sx-terminal-title">'
        'Monitoring Console'
        '</div>'
        '<div class="sx-terminal-line sx-secondary">'
        'sentinelx@security-monitor:~$ status'
        '</div>'
        '<div class="sx-terminal-line sx-green">'
        '[+] Demo environment active.'
        '</div>'
        '<div class="sx-terminal-line sx-green">'
        '[+] Authentication detection rule available.'
        '</div>'
        '<div class="sx-terminal-line sx-secondary">'
        f'[*] Total simulated events: {total_events}'
        '</div>'
        '<div class="sx-terminal-line sx-orange">'
        f'[!] Failed authentication events: {failed_logins}'
        '</div>'
        '<div class="sx-terminal-line sx-red">'
        f'[!] High severity alerts: {high_alerts}'
        '</div>'
        '<div class="sx-terminal-line sx-secondary">'
        'sentinelx@security-monitor:~$ '
        '<span class="sx-green">█</span>'
        '</div>'
        '</div>'
    )

    st.markdown(
        console_html,
        unsafe_allow_html=True
    )

    # =================================
    # RECENT EVENTS
    # =================================

    st.markdown("""
    <div class="sx-kicker">
        04 / EVENT MONITOR
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Recent Security Events")

    if events:

        df = prepare_dataframe(events)

        st.dataframe(
            df.sort_values(
                "event_time",
                ascending=False
            ).head(20),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("No simulated events available.")

    # =================================
    # RECENT ALERTS
    # =================================

    st.markdown("""
    <div class="sx-kicker">
        05 / THREAT DETECTION
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Recent Security Alerts")

    if alerts:

        st.dataframe(
            prepare_dataframe(alerts).tail(20),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.success(
            "No alerts in this demonstration session. "
            "Generate demo activity to test detection."
        )


# =====================================
# SECURITY EVENT EXPLORER
# =====================================

elif page == "Security Events":

    st.markdown("""
    <div class="sx-kicker">
        01 / EVENT INVESTIGATION
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Security Event Explorer")

    st.caption(
        "Filter and investigate simulated "
        "authentication records."
    )

    events = st.session_state.events

    if events:

        df = prepare_dataframe(events)

        col1, col2 = st.columns(2)

        with col1:

            event_filter = st.selectbox(
                "Filter by Event Type",
                [
                    "All Events",
                    "Successful Login (4624)",
                    "Failed Login (4625)"
                ]
            )

        with col2:

            username_filter = st.text_input(
                "Search Username",
                placeholder="demo_admin"
            )

        if event_filter == "Successful Login (4624)":

            df = df[df["event_id"] == 4624]

        elif event_filter == "Failed Login (4625)":

            df = df[df["event_id"] == 4625]

        if username_filter:

            df = df[
                df["username"].str.contains(
                    username_filter,
                    case=False,
                    na=False,
                    regex=False
                )
            ]

        st.divider()

        st.metric(
            "Matching Events",
            len(df)
        )

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        csv_data = df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "Download Simulated Events CSV",
            data=csv_data,
            file_name="sentinelx_demo_events.csv",
            mime="text/csv"
        )

    else:

        st.info("No simulated events available.")


# =====================================
# ALERT CENTRE
# =====================================

elif page == "Alerts":

    st.markdown("""
    <div class="sx-kicker">
        01 / THREAT DETECTION
    </div>
    """, unsafe_allow_html=True)

    st.subheader("Security Alert Centre")

    st.caption(
        "Investigate alerts generated by the "
        "demonstration detection rule."
    )

    alerts = st.session_state.alerts

    if alerts:

        df = prepare_dataframe(alerts)

        high_alerts = sum(
            1 for alert in alerts
            if alert["severity"] == "HIGH"
        )

        col1, col2 = st.columns(2)

        col1.metric(
            "Total Alerts",
            len(alerts)
        )

        col2.metric(
            "High Severity",
            high_alerts
        )

        st.divider()

        st.error(
            "Potential brute-force activity detected."
        )

        st.dataframe(
            df.sort_values(
                "alert_time",
                ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.success(
            "No alerts recorded in this session."
        )

        st.info(
            "Return to Overview and generate "
            "demo brute-force activity."
        )


# =====================================
# ABOUT SENTINELX
# =====================================

elif page == "About":

    st.markdown("""
    <div class="sx-kicker">
        01 / ABOUT THE PROJECT
    </div>
    """, unsafe_allow_html=True)

    st.subheader("About SentinelX")

    st.markdown("""
    **SentinelX** is a Python-based cybersecurity
    learning project focused on Windows authentication
    monitoring and rule-based threat detection.

    The public demonstration provides a safe,
    simulated environment for exploring security
    monitoring concepts.

    ### Core capabilities

    - Authentication event monitoring.
    - Successful and failed login analysis.
    - Rule-based brute-force detection.
    - Security event investigation.
    - Security alert presentation.
    - Simulated event generation.
    - CSV event export.

    ### Windows Event IDs

    **4624 — Successful Logon**

    Represents a successful authentication event.

    **4625 — Failed Logon**

    Represents a failed authentication event.

    ### Detection rule

    A HIGH severity alert is generated when:

    - Five failed authentication attempts occur.
    - The username is the same.
    - The IP address is the same.
    - The attempts occur within ten minutes.

    Each generated demo scenario is evaluated
    independently.

    ### Technology stack

    - Python
    - Streamlit
    - Pandas
    - HTML
    - CSS

    ### Public demonstration limitations

    - No real Windows event collection.
    - No connection to personal computers.
    - No permanent database.
    - No remote command execution.
    - Session data resets when the session is lost.
    - Simulated data only.

    ### Disclaimer

    SentinelX is an educational cybersecurity
    demonstration and is not a production-ready
    SIEM or enterprise security platform.
    """)

    st.divider()

    st.caption(
        "SentinelX — Monitor. Detect. Respond."
    )