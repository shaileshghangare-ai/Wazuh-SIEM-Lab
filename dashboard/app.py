import json
from pathlib import Path
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Wazuh SIEM Lab",
    page_icon="🛡️",
    layout="wide"
)

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "logs"

FILES = {
    "ssh_alerts.jsonl": "SSH Authentication",
    "fim_alerts.jsonl": "File Integrity Monitoring",
    "sudo_alerts.jsonl": "Sudo Activity",
    "custom_alerts.jsonl": "Custom Detection"
}

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
}
[data-testid="stSidebar"] {
    background-color: #111827;
}
h1, h2, h3 {
    color: #38bdf8;
}
[data-testid="stMetric"] {
    background-color: #111827;
    border: 1px solid #334155;
    padding: 18px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)


def severity(level):
    if level >= 12:
        return "Critical"
    if level >= 7:
        return "High"
    if level >= 4:
        return "Medium"
    return "Low"


records = []
errors = []

for filename, category in FILES.items():
    path = LOGS / filename

    if not path.exists():
        errors.append(f"Missing file: {filename}")
        continue

    with path.open(encoding="utf-8-sig") as file:
        for number, line in enumerate(file, 1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
                rule = event["rule"]
                level = int(rule["level"])
                data = event.get("data", {})
                mitre = rule.get("mitre", {})

                records.append({
                    "Timestamp": event["timestamp"],
                    "Category": category,
                    "Rule ID": str(rule["id"]),
                    "Level": level,
                    "Severity": severity(level),
                    "Description": rule["description"],
                    "Host": event.get("agent", {}).get("name", ""),
                    "Source IP": data.get("srcip", ""),
                    "MITRE ATT&CK": ", ".join(mitre.get("id", [])),
                    "File Path": event.get("syscheck", {}).get("path", ""),
                    "Event": event.get("full_log", "")
                })

            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                errors.append(f"{filename}:{number}: {exc}")

st.title("🛡️ Wazuh SIEM Security Monitoring")
st.caption("Security Operations Lab | Shailesh Ghangare")

for error in errors:
    st.warning(error)

if not records:
    st.error("No valid Wazuh alerts found.")
    st.stop()

df = pd.DataFrame(records)
df["Timestamp"] = pd.to_datetime(
    df["Timestamp"], utc=True, errors="coerce"
)

df = df.sort_values("Timestamp", ascending=False)

st.sidebar.title("SOC Analysis")

page = st.sidebar.radio(
    "Navigation",
    [
        "Security Overview",
        "SSH Authentication",
        "File Integrity Monitoring",
        "Sudo Activity",
        "Custom Detection",
        "MITRE ATT&CK",
        "Alert Investigation"
    ]
)

st.sidebar.divider()
st.sidebar.success("Evidence loaded")
st.sidebar.info("Local Wazuh Manager | Exported alerts")
st.sidebar.caption("Offline analysis dashboard")


def show_alerts(data):
    columns = [
        "Timestamp", "Rule ID", "Level",
        "Severity", "Description", "Source IP",
        "MITRE ATT&CK", "File Path"
    ]

    st.dataframe(data[columns], hide_index=True)

    st.download_button(
        "Download CSV Report",
        data=data[columns].to_csv(index=False),
        file_name="wazuh_security_report.csv",
        mime="text/csv"
    )


if page == "Security Overview":

    a, b, c, d = st.columns(4)

    a.metric("Total Alerts", len(df))
    b.metric("High Severity", int((df["Severity"] == "High").sum()))
    c.metric("Medium Severity", int((df["Severity"] == "Medium").sum()))
    d.metric("Unique Rules", df["Rule ID"].nunique())

    left, right = st.columns(2)

    with left:
        st.subheader("Alerts by Category")
        st.bar_chart(df["Category"].value_counts())

    with right:
        st.subheader("Severity Distribution")
        st.bar_chart(df["Severity"].value_counts())

    st.subheader("Recent Security Alerts")
    show_alerts(df)

elif page == "MITRE ATT&CK":

    st.subheader("MITRE ATT&CK Mapping")

    mapped = df[df["MITRE ATT&CK"] != ""].copy()

    techniques = mapped["MITRE ATT&CK"].str.split(", ").explode()

    if not techniques.empty:
        st.bar_chart(techniques.value_counts())
        show_alerts(mapped)
    else:
        st.info("No technique mappings available.")

    st.caption("Mappings describe Wazuh rule metadata, not confirmed attacks.")

elif page == "Alert Investigation":

    st.subheader("Security Alert Investigation")

    selected = st.multiselect(
        "Severity Filter",
        ["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"]
    )

    filtered = df[df["Severity"].isin(selected)]

    rule_filter = st.selectbox(
        "Rule ID",
        ["All"] + sorted(df["Rule ID"].unique().tolist())
    )

    if rule_filter != "All":
        filtered = filtered[filtered["Rule ID"] == rule_filter]

    st.metric("Matching Alerts", len(filtered))
    show_alerts(filtered)

    for _, alert in filtered.iterrows():
        with st.expander(
            f"Rule {alert['Rule ID']} | {alert['Description']}"
        ):
            st.code(alert["Event"], language="text")

else:

    st.subheader(page)

    subset = df[df["Category"] == page]

    st.metric("Detected Alerts", len(subset))
    st.bar_chart(subset["Rule ID"].value_counts())

    show_alerts(subset)


st.divider()
st.caption(
    "Wazuh SIEM Lab | Controlled security testing | "
    "Custom offline dashboard | Timestamps in UTC"
)