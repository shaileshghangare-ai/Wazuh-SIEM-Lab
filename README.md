# Wazuh SIEM Security Monitoring Lab

**Author:** Shailesh Ghangare

## Project Overview
A local cybersecurity monitoring lab using Wazuh Manager and a custom Python Streamlit dashboard for SOC alert investigation.

## Technologies
- Ubuntu Server 24.04 LTS
- Wazuh Manager 4.14.12
- VMware Workstation
- Python, Streamlit, Pandas and Altair
- SSH and SCP
- MITRE ATT&CK
- Git

## Verified Results

| Detection Category | Alerts |
|---|---:|
| SSH Authentication | 3 |
| File Integrity Monitoring | 3 |
| Sudo Activity | 4 |
| Custom Detection | 1 |
| Total | 11 |

## Features
- Security alert visualization
- Severity classification
- SSH authentication monitoring
- File modification, creation and deletion detection
- Custom Wazuh rule 100100
- MITRE ATT&CK mapping
- Alert investigation filters
- CSV report export
- SHA256 evidence integrity verification

## Architecture
Windows Host -> Ubuntu VM -> Wazuh Manager
-> JSONL Alert Export -> Streamlit Dashboard

## Run the Dashboard
Install Python dependencies:

    pip install -r requirements.txt

Provide your authorized Wazuh JSONL alert exports in
the logs directory using these filenames:

    ssh_alerts.jsonl
    fim_alerts.jsonl
    sudo_alerts.jsonl
    custom_alerts.jsonl

Start the dashboard:

    python -m streamlit run dashboard/app.py --server.address 127.0.0.1

## Project Limitations
- Local Wazuh Manager deployment.
- Custom offline dashboard, not the official Wazuh Dashboard.
- Indexer and vulnerability detection are disabled.
- Severity categories are project-defined.
- Alerts originate from controlled authorized training tests.
- MITRE mappings do not establish actual compromise.
- Private evidence and configurations are excluded from Git.

## Author
Shailesh Ghangare
Cybersecurity and SOC Analyst Portfolio
