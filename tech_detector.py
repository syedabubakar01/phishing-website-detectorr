import requests

def detect_technologies(url):
    """Fingerprints live applications by inspecting real-time response headers and script tokens."""
    technologies = []
    try:
        response = requests.get(
            url, 
            timeout=4, 
            headers={"User-Agent": "Mozilla/5.0 Threat-Scanner/1.0"},
            allow_redirects=True
        )
        headers = response.headers
        html_content = response.text.lower()

        # 1. Inspect Server Architecture
        server = headers.get("Server", "").lower()
        if "cloudflare" in server: technologies.append("Cloudflare CDN")
        elif "nginx" in server: technologies.append("Nginx Web Server")
        elif "apache" in server: technologies.append("Apache HTTPD")
        elif "litespeed" in server: technologies.append("LiteSpeed Web Server")

        # 2. Inspect Script Tokens and Framework Signatures
        if "wp-content" in html_content or "wp-includes" in html_content:
            technologies.append("WordPress CMS")
        if "next.js" in html_content or "_next/static" in html_content:
            technologies.append("Next.js")
        if "react" in html_content or "react-dom" in html_content:
            technologies.append("React Frontend")
        if "vue" in html_content or "vue.js" in html_content:
            technologies.append("Vue.js")
        if "bootstrap" in html_content or "bootstrap.min.css" in html_content:
            technologies.append("Bootstrap CSS")
        if "tailwindcss" in html_content or "tailwind.min.css" in html_content:
            technologies.append("Tailwind Utility CSS")

        # 3. Inspect Powered-by Header Attributes
        powered_by = headers.get("X-Powered-By", "").lower()
        if "php" in powered_by: technologies.append("PHP Backend")
        elif "express" in powered_by: technologies.append("Express.js Framework")

        return list(set(technologies)) if technologies else ["Standard HTML5 Stack"]
    except Exception:
        return ["Standard HTML5 Stack"]