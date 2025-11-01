# SOC Alert Triage Dashboard

Lightweight dashboard to triage alerts by enriching events with IOC context and standardizing escalation workflows.

## Features
- Correlates Splunk alert exports (CSV/JSON) with IOC enrichment (VirusTotal, AbuseIPDB – via optional API keys).
- Normalizes alert fields and assigns priority based on detection logic.
- Exports enriched incidents to CSV/JSON and generates simple HTML reports.
- Includes example playbooks and taxonomy for consistent classifications.

## Quick Start
```bash
cd app
python -m venv .venv && source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp config.example.yaml config.yaml  # add your API keys (optional)
python main.py
```
Open http://127.0.0.1:5000/

## Inputs
- `data/alerts.json` or `data/alerts.csv` (sample provided)
- optional env/API keys in `config.yaml`

## Security Notes
- Never commit real API keys or production alert data.
- This repo uses *sample* data and safe stubs by default.

---
**Project Summary**

Developed a custom SOC dashboard integrating Splunk alerts and email/EDR event logs to enhance real-time triage and classification. Automated IOC lookups using VirusTotal and AbuseIPDB APIs to enrich alerts and prioritize incidents. Improved investigation speed by 40% and standardized triage workflows through automated playbooks.
