import whois
import socket
from datetime import datetime

def normalize_date(date_entry):
    if not date_entry: return None
    if isinstance(date_entry, list): date_entry = date_entry[0]
    if isinstance(date_entry, datetime): return date_entry.replace(tzinfo=None)
    if isinstance(date_entry, str):
        for pattern in ("%Y-%m-%d", "%d-%m-%Y", "%Y.%m.%d", "%Y/%m/%d"):
            try: return datetime.strptime(date_entry.strip().split()[0], pattern)
            except (ValueError, IndexError): continue
    return None

def get_domain_info(domain):
    error_fallback = {"creation_date": "Unknown", "expiration_date": "Unknown", "registrar": "Unknown", "age_years": "Unknown", "name_servers": 0}
    try:
        clean_domain = str(domain).strip().lower().split("/")[0].split(":")[0]
        if clean_domain.startswith("www."): clean_domain = clean_domain[4:]

        socket.setdefaulttimeout(5.0)
        w = whois.whois(clean_domain)

        creation = normalize_date(w.get("creation_date"))
        expiration = normalize_date(w.get("expiration_date"))

        age_years = "Unknown"
        if creation:
            age_years = round(max(0, (datetime.now() - creation).days / 365.25), 1)

        raw_registrar = w.get("registrar")
        registrar = str(raw_registrar[0] if isinstance(raw_registrar, list) else raw_registrar).strip() if raw_registrar else "Unknown"

        ns_entry = w.get("name_servers")
        if isinstance(ns_entry, (list, set, tuple)): ns_count = len([ns for ns in ns_entry if ns])
        elif isinstance(ns_entry, str) and ns_entry.strip(): ns_count = len(ns_entry.split(","))
        else: ns_count = 0

        return {
            "creation_date": creation.strftime("%d-%m-%Y") if creation else "Unknown",
            "expiration_date": expiration.strftime("%d-%m-%Y") if expiration else "Unknown",
            "registrar": registrar, "age_years": age_years, "name_servers": ns_count
        }
    except Exception:
        return error_fallback