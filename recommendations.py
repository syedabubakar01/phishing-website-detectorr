def generate_recommendations(report):
    recommendations = []
    risk_score = report.get("risk_score", 0) or 0

    if report.get("ssl_status") != "Valid":
        recommendations.append({
            "title": "Install Trusted SSL/TLS Certificate", "severity": "CRITICAL", "category": "Encryption",
            "description": "Target domain lacks valid cryptographic layer architecture.", "remediation": "Deploy signed keys via trusted Certificate Authorities."
        })
    if risk_score >= 70:
        recommendations.append({
            "title": "Initiate Incident Isolation Protocols", "severity": "CRITICAL", "category": "Threat Intelligence",
            "description": "Risk assessment boundary triggers active high phishing matching zones.", "remediation": "Flag tracking routing vectors immediately."
        })
    if report.get("hsts") == "Missing":
        recommendations.append({
            "title": "Enforce HSTS Protections", "severity": "HIGH", "category": "Protocol Security",
            "description": "Missing Strict-Transport-Security configurations.", "remediation": "Configure policy header parameters: max-age=63072000; includeSubDomains"
        })
    if report.get("csp") == "Missing":
        recommendations.append({
            "title": "Implement Content Security Policy", "severity": "HIGH", "category": "Application Security",
            "description": "Absence of CSP structures risks structural Cross-Origin Scripting bugs.", "remediation": "Append Content-Security-Policy rulesets to server traffic configurations."
        })
    if report.get("x_frame") == "Missing":
        recommendations.append({
            "title": "Mitigate Clickjacking Vulnerabilities", "severity": "MEDIUM", "category": "Application Security",
            "description": "Missing X-Frame-Options policies exposes overlays exploitation.", "remediation": "Configure webserver headers to emit: X-Frame-Options: SAMEORIGIN"
        })
    if report.get("x_content") == "Missing":
        recommendations.append({
            "title": "Lock Content Type Sniffing protections", "severity": "MEDIUM", "category": "Application Security",
            "description": "Missing nosniff protections variables configuration blocks.", "remediation": "Deploy header policy explicitly tracking: X-Content-Type-Options: nosniff"
        })
    if report.get("spf") == "Not Found":
        recommendations.append({
            "title": "Publish Domain SPF Authentication", "severity": "MEDIUM", "category": "DNS Security",
            "description": "Missing valid SPF record allows malicious infrastructure email spoofing tracking.", "remediation": "Deploy TXT record mapping authorized mail nodes records explicitly."
        })
    if report.get("dmarc") == "Not Found":
        recommendations.append({
            "title": "Enforce DMARC Alignments Policy", "severity": "MEDIUM", "category": "DNS Security",
            "description": "Absence of active DMARC validation rulesets.", "remediation": "Publish zone records pointing to quarantine parameters inbox paths."
        })

    if not recommendations:
        recommendations.append({
            "title": "Security Posture Baseline Satisfied", "severity": "LOW", "category": "Compliance",
            "description": "No immediate vulnerabilities parsed during signature evaluation runs.", "remediation": "Maintain baseline rotation schedules."
        })
    else:
        s_weight = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        recommendations.sort(key=lambda x: s_weight.get(x["severity"], 4))
    return recommendations