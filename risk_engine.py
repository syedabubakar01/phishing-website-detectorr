import math

def calculate_score(prediction_num, malicious_count, ssl_info=None, domain_meta=None, headers_info=None):
    """
    Computes a non-linear, multi-factor risk score integrating machine learning 
    inferences, vendor reputations, infrastructure metrics, and proactive heuristics.
    """
    ssl_info = ssl_info or {}
    domain_meta = domain_meta or {}
    headers_info = headers_info or {}

    # 1. Base Machine Learning Classifier Component
    # If the ML model catches a phishing signature, launch with a high baseline risk
    base_score = 45.0 if prediction_num == 1 else 0.0

    # 2. Asymptotic Reputation Curve (VirusTotal Engine Scaling)
    # Uses a diminishing returns curve so a high threat count scales cleanly without breaking boundaries
    reputation_score = 0.0
    if malicious_count > 0:
        reputation_score = 35.0 * (1 - math.exp(-0.4 * malicious_count))

    calculated_risk = base_score + reputation_score

    # 3. Progressive Infrastructure Modifiers Accumulation
    modifiers = 0.0

    # SSL/TLS Validation Faults
    if ssl_info.get("ssl_status") == "Invalid" or not ssl_info.get("ssl_valid", True):
        modifiers += 12.0

    # Case-Insensitive Security Policy Headers Audit
    if headers_info.get("hsts") == "Missing":
        modifiers += 4.0
    if headers_info.get("csp") == "Missing":
        modifiers += 4.0
    if headers_info.get("x_frame") == "Missing":
        modifiers += 2.0

    # Domain Age Anomalies (High risk if a domain is younger than 1 year old)
    age_years = domain_meta.get("age_years", "Unknown")
    if isinstance(age_years, (int, float)) and age_years < 1.0:
        modifiers += 8.0

    # Advanced Proactive Security Threat Detections Integration
    # Checks if the template context or domain configuration carries active advanced risk flags
    if headers_info.get("fast_flux_risk") == "High Risk Detected":
        modifiers += 15.0
    if headers_info.get("is_squatted") == "True":
        modifiers += 25.0  # Heavy penalty for intentional typosquatting mimics
    if headers_info.get("has_login_form") == "Yes" and headers_info.get("has_privacy_policy") == "No":
        modifiers += 10.0

    calculated_risk += modifiers

    # 4. Long-Term Domain Trust Rewarding (Mitigates False Positives)
    # If the domain has zero threat flags and has been established for over 5 years, reward it
    if malicious_count == 0 and isinstance(age_years, (int, float)) and age_years >= 5.0:
        calculated_risk -= 15.0

    # 5. Enforce Boundary Box Constraints [0, 100]
    return int(max(0, min(calculated_risk, 100)))