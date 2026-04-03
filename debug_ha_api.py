"""
Debug script to dump raw Hybrid Analysis API response for a given hash.
Run: python debug_ha_api.py
Uses hash from Kotlin image: c7c5b8a1f8bb648c54a559f6328c7e4c5d6f50c6527ba28bc4ac9f2e49824818
"""
import json
import requests

HASH = "c7c5b8a1f8bb648c54a559f6328c7e4c5d6f50c6527ba28bc4ac9f2e49824818"

def load_api_key():
    try:
        with open("api_keys.json") as f:
            cfg = json.load(f)
        return cfg.get("hybrid_analysis_api_key", "").strip()
    except Exception as e:
        print(f"Error loading API key: {e}")
        return ""

def main():
    key = load_api_key()
    if not key:
        print("No Hybrid Analysis API key in api_keys.json")
        return

    headers = {
        "api-key": key,
        "user-agent": "Falcon Sandbox",
        "accept": "application/json"
    }

    results = {}

    # 1. Overview
    for path in [f"/overview/{HASH}", f"/overview/{HASH}/summary"]:
        url = f"https://hybrid-analysis.com/api/v2{path}"
        try:
            r = requests.get(url, headers=headers, timeout=15)
            results[f"GET {path}"] = {"status": r.status_code, "body": r.json() if r.status_code == 200 else r.text[:500]}
        except Exception as e:
            results[f"GET {path}"] = {"error": str(e)}

    # 2. Search hash
    url = f"https://hybrid-analysis.com/api/v2/search/hash?hash={HASH}"
    try:
        r = requests.get(url, headers=headers, timeout=30)
        data = r.json() if r.status_code == 200 else None
        if isinstance(data, dict):
            results["search/hash"] = {"status": r.status_code, "keys": list(data.keys()), "body": data}
        elif isinstance(data, list):
            results["search/hash"] = {"status": r.status_code, "len": len(data), "first_item_keys": list(data[0].keys()) if data else [], "body": data}
        else:
            results["search/hash"] = {"status": r.status_code, "body": str(data)[:1000]}
    except Exception as e:
        results["search/hash"] = {"error": str(e)}

    # 3. If we have reports, fetch first report summary
    if "search/hash" in results and "body" in results["search/hash"]:
        body = results["search/hash"]["body"]
        reports = body.get("reports") if isinstance(body, dict) else (body if isinstance(body, list) else [])
        if reports and isinstance(reports, list):
            rid = reports[0].get("id") if isinstance(reports[0], dict) else None
            if rid:
                url = f"https://hybrid-analysis.com/api/v2/report/{rid}/summary"
                try:
                    r = requests.get(url, headers=headers, timeout=30)
                    results[f"report/{rid}/summary"] = {"status": r.status_code, "keys": list(r.json().keys()) if r.status_code == 200 else [], "body": r.json() if r.status_code == 200 else r.text[:500]}
                except Exception as e:
                    results[f"report/{rid}/summary"] = {"error": str(e)}

    out = "debug_ha_response.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"Raw HA API responses saved to {out}")
    print("Check for: av_detect, verdict, verdict_label, scanners_v2, threat_score")

if __name__ == "__main__":
    main()
