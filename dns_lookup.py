import dns.resolver

def get_dns_info(domain):
    result = {"nameservers": [], "mx_records": [], "spf": "Not Found", "dmarc": "Not Found"}
    clean = str(domain).strip().lower()
    if "://" in clean: clean = clean.split("://")[-1]
    target_domain = clean.split("/")[0].split(":")[0]

    if not target_domain: return result

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ['1.1.1.1', '1.0.0.1']
    resolver.timeout = 2.5
    resolver.lifetime = 2.5

    try:
        ns = resolver.resolve(target_domain, "NS")
        result["nameservers"] = [str(x.target).rstrip(".") for x in ns if x.target]
    except Exception: pass

    try:
        mx = resolver.resolve(target_domain, "MX")
        result["mx_records"] = [str(x.exchange).rstrip(".") for x in mx if x.exchange]
    except Exception: pass

    try:
        txt = resolver.resolve(target_domain, "TXT")
        for record in txt:
            parts = [p.decode('utf-8', errors='ignore') if isinstance(p, bytes) else str(p) for p in record.strings]
            text = "".join(parts).strip()
            if text.lower().startswith("v=spf1"):
                result["spf"] = text
                break
    except Exception: pass

    try:
        txt_dmarc = resolver.resolve(f"_dmarc.{target_domain}", "TXT")
        for record in txt_dmarc:
            parts = [p.decode('utf-8', errors='ignore') if isinstance(p, bytes) else str(p) for p in record.strings]
            text = "".join(parts).strip()
            if "v=DMARC1" in text:
                result["dmarc"] = text
                break
    except Exception: pass

    return result