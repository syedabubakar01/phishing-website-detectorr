from urllib.parse import urlparse
import tldextract
import re
import ipaddress

SUSPICIOUS_WORDS = {"login", "signin", "verify", "account", "secure", "update", "banking", "paypal", "confirm", "password"}
BRAND_KEYWORDS = {"google", "paypal", "amazon", "facebook", "apple", "microsoft", "netflix", "instagram", "whatsapp", "bank"}

def extract_features(url, external_metadata=None):
    external_metadata = external_metadata or {}
    parsed = urlparse(url)
    ext = tldextract.extract(url)

    hostname = (parsed.netloc or "").lower()
    path = (parsed.path or "").lower()
    subdomain = (ext.subdomain or "").lower()
    suffix = (ext.suffix or "").lower()
    url_lower = url.lower()

    features = {}
    features["url_length"] = len(url)
    features["length_hostname"] = len(hostname)

    for char in [".", "-", "@", "?", "&", "|", "=", "_", "~", "%", "/", "*", ":", ",", ";", "$"]:
        features[f"num_{char}"] = url.count(char)
        
    features["has_https"] = 1 if parsed.scheme == "https" else 0

    try:
        ipaddress.ip_address(hostname.split(":")[0])
        features["has_ip"] = 1
    except ValueError:
        features["has_ip"] = 0

    features["num_subdomains"] = len(subdomain.split(".")) if subdomain else 0
    features["prefix_suffix"] = 1 if "-" in hostname else 0
    features["nb_www"] = 1 if "www" in hostname else 0
    features["nb_com"] = url_lower.count(".com")
    features["http_in_path"] = 1 if "http" in path else 0
    features["https_token"] = 1 if "https" in hostname else 0
    
    digits_url = sum(c.isdigit() for c in url)
    digits_host = sum(c.isdigit() for c in hostname)
    features["ratio_digits_url"] = digits_url / len(url) if url else 0
    features["ratio_digits_host"] = digits_host / len(hostname) if hostname else 0

    features["abnormal_subdomain"] = 1 if subdomain.startswith("www") else 0
    features["tld_in_path"] = 1 if suffix and suffix in path else 0
    features["tld_in_subdomain"] = 1 if suffix and suffix in subdomain else 0
    features["path_extension"] = 1 if "." in path.split("/")[-1] else 0
    features["nb_redirection"] = max(0, url.count("//") - 1)

    words_in_url = re.split(r'[^a-zA-Z0-9]', url_lower)
    features["phish_hints"] = sum(1 for word in words_in_url if word in SUSPICIOUS_WORDS)
    features["domain_in_brand"] = sum(1 for b in BRAND_KEYWORDS if b in hostname)
    features["brand_in_subdomain"] = sum(1 for b in BRAND_KEYWORDS if b in subdomain)
    features["brand_in_path"] = sum(1 for b in BRAND_KEYWORDS if b in path)

    features["web_traffic"] = int(external_metadata.get("web_traffic", 0))
    features["google_index"] = int(external_metadata.get("google_index", 0))
    features["page_rank"] = int(external_metadata.get("page_rank", 0))
    features["dns_record"] = 1 if external_metadata.get("dns_present") else 0
    features["whois_registered_domain"] = 1 if external_metadata.get("whois_active") else 0
    features["domain_registration_length"] = int(external_metadata.get("registration_length_days", 0))
    features["domain_age"] = int(external_metadata.get("age_days", 0))

    return features