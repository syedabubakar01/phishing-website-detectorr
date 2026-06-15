import os
VT_API_KEY = os.environ.get("VT_API_KEY", "")
import base64
import requests

VT_API_KEY = os.environ.get("VT_API_KEY", "e9d62f8c531db443768a97b42d1354c207812374698cb7930fa714d260335fa4")

def get_vt_report(url):
    error_fallback = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 0, "suspicious": 0}}}}
    if not VT_API_KEY: return error_fallback

    url_id = base64.urlsafe_b64encode(url.encode('utf-8')).decode('utf-8').strip("=")
    headers = {"accept": "application/json", "x-apikey": VT_API_KEY}
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        response = requests.get(endpoint, headers=headers, timeout=6)
        if response.status_code == 404:
            requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}, timeout=6)
            return error_fallback
            
        if response.status_code != 200: return error_fallback
        
        try:
            requests.post(f"https://www.virustotal.com/api/v3/urls/{url_id}/analyse", headers=headers, timeout=4)
        except Exception: pass

        return response.json()
    except Exception:
        return error_fallback