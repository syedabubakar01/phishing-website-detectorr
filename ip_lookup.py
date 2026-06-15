import socket
import requests

def get_ip_info(domain):
    error_fallback = {"ip": "Unknown", "country": "Unknown", "city": "Unknown", "isp": "Unknown", "org": "Unknown", "as": "Unknown", "lat": 1.3521, "lon": 103.8198}
    try:
        clean_host = str(domain).strip().lower()
        if "://" in clean_host: clean_host = clean_host.split("://")[-1]
        clean_host = clean_host.split("/")[0].split(":")[0]

        ip = socket.gethostbyname(clean_host)
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if response.status_code != 200: return error_fallback

        data = response.json()
        return {
            "ip": ip, "country": data.get("country", "Unknown"), "city": data.get("city", "Unknown"),
            "isp": data.get("isp", "Unknown"), "org": data.get("org", "Unknown"), "as": data.get("as", "Unknown"),
            "lat": float(data.get("lat", 1.3521)), "lon": float(data.get("lon", 103.8198))
        }
    except Exception:
        return error_fallback