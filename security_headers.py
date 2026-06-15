import requests

def check_security_headers(url):
    """Parses response headers case-insensitively to prevent variable assignment dropouts."""
    fallback = {"hsts": "Missing", "csp": "Missing", "x_frame": "Missing", "x_content": "Missing"}
    try:
        response = requests.get(
            url, 
            timeout=4, 
            headers={"User-Agent": "CyberEye-Scanner/2.0"}, 
            allow_redirects=True,
            stream=True
        )
        # Normalize all header keys to lowercase string arrays
        h_low = {k.lower(): v.lower() for k, v in response.headers.items()}
        
        return {
            "hsts": "Present" if "strict-transport-security" in h_low else "Missing",
            "csp": "Present" if "content-security-policy" in h_low else "Missing",
            "x_frame": "Present" if "x-frame-options" in h_low else "Missing",
            "x_content": "Present" if "x-content-type-options" in h_low else "Missing",
            "referrer": "Present" if "referrer-policy" in h_low else "Missing",
            "permissions": "Present" if "permissions-policy" in h_low else "Missing"
        }
    except Exception:
        return fallback