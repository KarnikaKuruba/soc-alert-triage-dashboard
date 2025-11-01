from flask import Flask, request, render_template_string, send_file
import pandas as pd
import os, io, yaml, json
from ioc_enrich import enrich_indicators, PRIORITY_MAP

app = Flask(__name__)
DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
REPORT_DIR = os.path.join(os.path.dirname(__file__), "..", "reports")

TEMPLATE = '''
<!doctype html>
<title>SOC Alert Triage Dashboard</title>
<h1>SOC Alert Triage Dashboard</h1>
<form method="post" enctype="multipart/form-data">
  <p>Upload alerts (.json or .csv): <input type="file" name="alerts">
  <input type="submit" value="Enrich & Classify"></p>
</form>
{% if table %}
<h2>Results (Top 20)</h2>
<div>{{ table|safe }}</div>
<p><a href="/download">Download full CSV</a></p>
{% endif %}
'''

def load_config():
    cfg_path = os.path.join(os.path.dirname(__file__), "config.yaml")
    if os.path.exists(cfg_path):
        with open(cfg_path, "r") as f:
            return yaml.safe_load(f) or {}
    return {}

def parse_alerts(file_storage):
    filename = file_storage.filename.lower()
    if filename.endswith(".json"):
        alerts = pd.read_json(file_storage)
    elif filename.endswith(".csv"):
        alerts = pd.read_csv(file_storage)
    else:
        raise ValueError("Unsupported file type. Use .json or .csv")
    # Normalize columns
    cols = {c.lower(): c for c in alerts.columns}
    for need in ["source_ip", "destination_ip", "event", "severity"]:
        if need not in [c.lower() for c in alerts.columns]:
            alerts[need] = ""
    return alerts

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        file = request.files.get("alerts")
        if not file:
            return render_template_string(TEMPLATE, table="<p style='color:red;'>No file uploaded.</p>")
        alerts = parse_alerts(file)
        cfg = load_config()
        enriched = enrich_indicators(alerts, cfg)
        os.makedirs(REPORT_DIR, exist_ok=True)
        out_path = os.path.join(REPORT_DIR, "enriched_alerts.csv")
        enriched.to_csv(out_path, index=False)
        table_html = enriched.head(20).to_html(index=False)
        return render_template_string(TEMPLATE, table=table_html)
    return render_template_string(TEMPLATE, table=None)

@app.route("/download")
def download():
    out_path = os.path.join(os.path.dirname(__file__), "..", "reports", "enriched_alerts.csv")
    if not os.path.exists(out_path):
        return "No report generated yet.", 404
    return send_file(out_path, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)
