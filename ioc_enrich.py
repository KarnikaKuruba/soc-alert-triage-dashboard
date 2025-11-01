import pandas as pd
import requests
import os

PRIORITY_MAP = {"critical": 4, "high": 3, "medium": 2, "low": 1}

def vt_reputation(ip, api_key=None):
    # Safe stub: returns neutral unless API key provided
    if not api_key:
        return {"reputation": "unknown", "score": 0}
    try:
        # Minimal VT v3 IP lookup (placeholder)
        headers = {"x-apikey": api_key}
        resp = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers=headers, timeout=8)
        if resp.status_code == 200:
            data = resp.json()
            malicious = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("malicious", 0)
            return {"reputation": "malicious" if malicious > 0 else "clean", "score": int(malicious)}
    except Exception:
        pass
    return {"reputation": "unknown", "score": 0}

def abuseipdb_check(ip, api_key=None):
    if not api_key:
        return {"abuse_confidence_score": 0}
    try:
        resp = requests.get("https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": ip, "maxAgeInDays": 90},
                            headers={"Key": api_key, "Accept": "application/json"},
                            timeout=8)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {"abuse_confidence_score": int(data.get("abuseConfidenceScore", 0))}
    except Exception:
        pass
    return {"abuse_confidence_score": 0}

def compute_priority(row):
    sev = str(row.get("severity", "")).lower()
    vt_score = row.get("vt_score", 0)
    abuse = row.get("abuse_confidence_score", 0)
    base = PRIORITY_MAP.get(sev, 1)
    if vt_score > 0 or abuse >= 50:
        base += 1
    return min(base, 4)

def enrich_indicators(df, cfg):
    vt_key = cfg.get("virustotal_api_key")
    abuse_key = cfg.get("abuseipdb_api_key")
    # Ensure required columns
    for col in ["source_ip", "destination_ip", "severity", "event"]:
        if col not in df.columns:
            df[col] = ""
    # Enrich source_ip as an example
    vt_scores = []
    abuse_scores = []
    for ip in df["source_ip"].fillna("").astype(str):
        vt_res = vt_reputation(ip, vt_key) if ip else {"reputation": "unknown", "score": 0}
        ab_res = abuseipdb_check(ip, abuse_key) if ip else {"abuse_confidence_score": 0}
        vt_scores.append(vt_res["score"])
        abuse_scores.append(ab_res["abuse_confidence_score"])
    out = df.copy()
    out["vt_score"] = vt_scores
    out["abuse_confidence_score"] = abuse_scores
    out["priority"] = out.apply(compute_priority, axis=1)
    return out
