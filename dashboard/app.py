"""
Live, auto-refreshing dashboard over the classified_traffic table:
- Headline metrics (total connections, attack count, current attack rate)
- Alert banner when the recent attack rate spikes
- Live connection feed (most recent rows)
- Attack-type breakdown
- Rolling threat-level chart over time
- Top attacking source IPs

Run with:
    streamlit run dashboard/app.py
"""

import pandas as pd
import plotly.express as px
import psycopg2
import streamlit as st
from streamlit_autorefresh import st_autorefresh

PG_CONFIG = dict(
    host="localhost",
    port=5433,  # remapped port, see docker-compose.yml
    dbname="ids_db",
    user="ids_user",
    password="ids_password",
)

ATTACK_RATE_ALERT_THRESHOLD = 0.25  # fraction of recent connections flagged as attacks
RECENT_WINDOW = 50  # how many of the most recent rows count as "recent" for the alert

st.set_page_config(page_title="Network Intrusion Detection — Live", layout="wide")
st_autorefresh(interval=3000, key="refresh")  # refresh every 3 seconds

st.title("🛡️ Real-Time Network Intrusion Detection")


@st.cache_resource
def get_connection():
    return psycopg2.connect(**PG_CONFIG)


def load_data(limit: int = 2000) -> pd.DataFrame:
    conn = get_connection()
    query = f"""
        SELECT received_at, source_ip, destination_ip, destination_port,
               protocol, predicted_label, predicted_confidence, true_label, is_attack
        FROM classified_traffic
        ORDER BY id DESC
        LIMIT {limit};
    """
    try:
        df = pd.read_sql(query, conn)
    except Exception as e:
        st.error(f"Couldn't read from Postgres: {e}")
        return pd.DataFrame()
    return df.iloc[::-1].reset_index(drop=True)  # chronological order


df = load_data()

if df.empty:
    st.info(
        "No data yet. Make sure `docker compose up -d` is running, then start "
        "`consumer/classify_and_store.py` and `producer/stream_traffic.py`."
    )
    st.stop()

# --- Alert banner ---
recent = df.tail(RECENT_WINDOW)
recent_attack_rate = recent["is_attack"].mean() if len(recent) > 0 else 0

if recent_attack_rate >= ATTACK_RATE_ALERT_THRESHOLD:
    st.error(
        f"🚨 ELEVATED THREAT LEVEL — {recent_attack_rate:.0%} of the last "
        f"{len(recent)} connections were flagged as attacks."
    )
else:
    st.success(
        f"Threat level normal — {recent_attack_rate:.0%} of the last "
        f"{len(recent)} connections flagged as attacks."
    )

# --- Headline metrics ---
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total connections seen", len(df))
col2.metric("Total attacks flagged", int(df["is_attack"].sum()))
col3.metric("Overall attack rate", f"{df['is_attack'].mean():.1%}")
col4.metric("Recent attack rate", f"{recent_attack_rate:.1%}")

st.divider()

# --- Rolling threat-level chart ---
st.subheader("Attack rate over time")
window_size = min(30, max(5, len(df) // 20))
df["rolling_attack_rate"] = df["is_attack"].rolling(window=window_size, min_periods=1).mean()
fig_rolling = px.line(
    df, y="rolling_attack_rate",
    labels={"rolling_attack_rate": "Rolling attack rate", "index": "Connection #"},
)
fig_rolling.update_layout(height=300)
st.plotly_chart(fig_rolling, use_container_width=True)

col_left, col_right = st.columns(2)

with col_left:
    st.subheader("Attack type breakdown")
    attack_only = df[df["is_attack"]]
    if len(attack_only) > 0:
        counts = attack_only["predicted_label"].value_counts().reset_index()
        counts.columns = ["attack_type", "count"]
        fig_pie = px.pie(counts, names="attack_type", values="count")
        st.plotly_chart(fig_pie, use_container_width=True)
    else:
        st.write("No attacks detected yet.")

with col_right:
    st.subheader("Top attacking source IPs")
    if len(attack_only) > 0:
        top_ips = attack_only["source_ip"].value_counts().head(10).reset_index()
        top_ips.columns = ["source_ip", "attack_count"]
        fig_bar = px.bar(top_ips, x="source_ip", y="attack_count")
        st.plotly_chart(fig_bar, use_container_width=True)
    else:
        st.write("No attacks detected yet.")

st.divider()

# --- Live feed ---
st.subheader("Live connection feed (most recent 20)")


def highlight_attacks(row):
    color = "background-color: #4a1515" if row["is_attack"] else ""
    return [color] * len(row)


feed = df.tail(20).iloc[::-1]
st.dataframe(
    feed[["received_at", "source_ip", "destination_ip", "destination_port",
          "protocol", "predicted_label", "predicted_confidence", "is_attack"]]
    .style.apply(highlight_attacks, axis=1),
    use_container_width=True,
)
