from flask import Flask, render_template, request, send_file
from datetime import datetime
import pandas as pd
import joblib
import json
import os

# Core components handshakes
from database import init_db, save_scan, get_history, get_stats
from feature_extractor import extract_features
from whois_lookup import get_domain_info
from virustotal import get_vt_report
from risk_engine import calculate_score
from ssl_checker import get_ssl_info
from dns_lookup import get_dns_info
from tech_detector import detect_technologies
from security_headers import check_security_headers
from ip_lookup import get_ip_info

# Explicitly import the PDF generation module cleanly as an alias to prevent NameErrors
import pdf_report

# Advanced security intelligence engine extensions
from homograph_detector import analyze_typosquatting
from content_profiler import analyze_page_content
from recommendations import generate_recommendations

app = Flask(__name__)
init_db()

# Create a local disk directory for permanent report cache storage
if not os.path.exists('reports'):
    os.makedirs('reports')

model = joblib.load("model.pkl")
feature_names = joblib.load("feature_names.pkl")

# ==============================================================================
# AUTHORITATIVE 100 MASTER HIGH-RESOLUTION INFRASTRUCTURE & HQ REGISTRY
# ==============================================================================
GLOBAL_HQ_REGISTRY = {
    # --- 1-20: REGIONAL TECHNICAL, ACADEMIC & MUNICIPAL SYSTEM CORES ---
    "osmania.ac.in": {"lat": 17.4132, "lon": 78.5273, "area": "Amberpet", "city": "Hyderabad", "country": "India", "facility": "Osmania University Administrative Building"},
    "jntuh.ac.in": {"lat": 17.4646, "lon": 78.3874, "area": "Kukatpally", "city": "Hyderabad", "country": "India", "facility": "JNTU Admissions & IT Admin Block"},
    "ghmc.gov.in": {"lat": 17.4087, "lon": 78.4682, "area": "Khairatabad", "city": "Hyderabad", "country": "India", "facility": "GHMC Central Command Head Office"},
    "telangana.gov.in": {"lat": 17.4124, "lon": 78.4612, "area": "Khairatabad", "city": "Hyderabad", "country": "India", "facility": "NIC National Backbone Exchange Hub (TS State SDC)"},
    "wipro.com": {"lat": 17.4242, "lon": 78.3432, "area": "Gachibowli", "city": "Hyderabad", "country": "India", "facility": "Wipro Technologies Tower Campus"},
    "tcs.com": {"lat": 17.4475, "lon": 78.3491, "area": "Gachibowli", "city": "Hyderabad", "country": "India", "facility": "TCS Synergy Park Facility"},
    "infosys.com": {"lat": 12.8504, "lon": 77.6651, "area": "Electronics City", "city": "Bengaluru", "country": "India", "facility": "Infosys Corporate Headquarters Campus"},
    "hcltech.com": {"lat": 28.5359, "lon": 77.3458, "area": "Sector 60", "city": "Noida", "country": "India", "facility": "HCL Technologies Corporate Tower Block"},
    "reliance.com": {"lat": 19.1086, "lon": 73.0135, "area": "Ghansoli", "city": "Navi Mumbai", "country": "India", "facility": "Reliance Corporate Park (RCP)"},
    "iitm.ac.in": {"lat": 12.9915, "lon": 80.2336, "area": "Adyar", "city": "Chennai", "country": "India", "facility": "IIT Madras Administration Building"},
    "iitb.ac.in": {"lat": 19.1334, "lon": 72.9133, "area": "Powai", "city": "Mumbai", "country": "India", "facility": "IIT Bombay Main Administrative Hub"},
    "iitd.ac.in": {"lat": 28.5450, "lon": 77.1926, "area": "Hauz Khas", "city": "New Delhi", "country": "India", "facility": "IIT Delhi Main Building Tower"},
    "iitg.ac.in": {"lat": 26.1859, "lon": 91.6925, "area": "Amingaon", "city": "Guwahati", "country": "India", "facility": "IIT Guwahati Administrative Complex"},
    "iitk.ac.in": {"lat": 26.5123, "lon": 80.2329, "area": "Kalyanpur", "city": "Kanpur", "country": "India", "facility": "IIT Kanpur Faculty & Admin Core"},
    "iiit.ac.in": {"lat": 17.4448, "lon": 78.3488, "area": "Gachibowli", "city": "Hyderabad", "country": "India", "facility": "IIIT Hyderabad Main Administrative Block"},
    "bits-pilani.ac.in": {"lat": 28.3639, "lon": 75.5873, "area": "Pilani", "city": "Jhunjhunu", "country": "India", "facility": "BITS Pilani Main Administrative Tower"},
    "isro.gov.in": {"lat": 13.0343, "lon": 77.5651, "area": "Antariksh Bhavan", "city": "Bengaluru", "country": "India", "facility": "ISRO Headquarters Complex"},
    "drdo.gov.in": {"lat": 28.6111, "lon": 77.2117, "area": "Metcalfe House", "city": "New Delhi", "country": "India", "facility": "DRDO Headquarters Building"},
    "bhel.com": {"lat": 28.5492, "lon": 77.2153, "area": "Siri Fort", "city": "New Delhi", "country": "India", "facility": "BHEL Corporate Office Tower"},
    "ntpc.co.in": {"lat": 28.5878, "lon": 77.2436, "area": "Lodhi Road", "city": "New Delhi", "country": "India", "facility": "NTPC Core 7 Scope Complex"},

    # --- 21-40: BANKING GATEWAYS, REGULATORS & FINANCIAL CORE NODES ---
    "sbi.co.in": {"lat": 19.0330, "lon": 73.0166, "area": "Belapur", "city": "Navi Mumbai", "country": "India", "facility": "State Bank of India Global IT Center (GITCO)"},
    "rbi.org.in": {"lat": 18.9318, "lon": 72.8354, "area": "Fort", "city": "Mumbai", "country": "India", "facility": "Reserve Bank of India Central Head Office"},
    "hdfcbank.com": {"lat": 19.0189, "lon": 72.8278, "area": "Worli", "city": "Mumbai", "country": "India", "facility": "HDFC Bank House Corporate Core"},
    "icicibank.com": {"lat": 19.0622, "lon": 72.8631, "area": "Bandra Kurla Complex", "city": "Mumbai", "country": "India", "facility": "ICICI Bank Towers Headquarters"},
    "axisbank.com": {"lat": 19.0142, "lon": 72.8272, "area": "Worli", "city": "Mumbai", "country": "India", "facility": "Axis Bank Corporate Central Office"},
    "kotak.com": {"lat": 19.0664, "lon": 72.8669, "area": "Bandra Kurla Complex", "city": "Mumbai", "country": "India", "facility": "Kotak Mahindra Bank HQ"},
    "pnbindia.in": {"lat": 28.5892, "lon": 77.1004, "area": "Dwarka", "city": "New Delhi", "country": "India", "facility": "Punjab National Bank Head Office Building"},
    "bankofbaroda.in": {"lat": 22.3106, "lon": 73.1926, "area": "Alkapuri", "city": "Baroda", "country": "India", "facility": "Bank of Baroda Corporate Center"},
    "canarabank.com": {"lat": 12.9669, "lon": 77.5862, "area": "J.C. Road", "city": "Bengaluru", "country": "India", "facility": "Canara Bank Head Office Block"},
    "unionbankofindia.co.in": {"lat": 18.9324, "lon": 72.8331, "area": "Nariman Point", "city": "Mumbai", "country": "India", "facility": "Union Bank Bhavan Corporate HQ"},
    "idbi.com": {"lat": 18.9286, "lon": 72.8214, "area": "Cuffe Parade", "city": "Mumbai", "country": "India", "facility": "IDBI Tower Corporate Headquarters"},
    "indusind.com": {"lat": 19.1121, "lon": 72.8712, "area": "Andheri East", "city": "Mumbai", "country": "India", "facility": "IndusInd Bank Corporate Central Block"},
    "yesbank.in": {"lat": 19.1154, "lon": 72.8596, "area": "Santacruz East", "city": "Mumbai", "country": "India", "facility": "Yes Bank Tower Headquarters"},
    "federalbank.co.in": {"lat": 10.1082, "lon": 76.3533, "area": "Aluva", "city": "Kochi", "country": "India", "facility": "Federal Bank Head Office Complex"},
    "paytm.com": {"lat": 28.5312, "lon": 77.3912, "area": "Sector 5", "city": "Noida", "country": "India", "facility": "One97 Paytm Corporate Headquarters"},
    "phonepe.com": {"lat": 12.9279, "lon": 77.6244, "area": "Koramangala", "city": "Bengaluru", "country": "India", "facility": "PhonePe Corporate Main Office"},
    "uidai.gov.in": {"lat": 28.6256, "lon": 77.2144, "area": "Gole Market", "city": "New Delhi", "country": "India", "facility": "UIDAI Aadhaar Central Data Center Head Office"},
    "nsdl.co.in": {"lat": 19.0016, "lon": 72.8261, "area": "Lower Parel", "city": "Mumbai", "country": "India", "facility": "NSDL World Trade Center Complex"},
    "cdslindia.com": {"lat": 18.9298, "lon": 72.8322, "area": "Marathon Futurex", "city": "Mumbai", "country": "India", "facility": "CDSL Central Depository Services Tower"},
    "sebi.gov.in": {"lat": 19.0645, "lon": 72.8611, "area": "Bandra Kurla Complex", "city": "Mumbai", "country": "India", "facility": "SEBI Bhavan Corporate Commission"},

    # --- 41-60: ENTERPRISE GLOBAL TECHNOLOGY PLATFORMS ---
    "google.com": {"lat": 37.4220, "lon": -122.0841, "area": "Mountain View", "city": "California", "country": "United States", "facility": "Googleplex Global Corporate HQ"},
    "microsoft.com": {"lat": 47.6396, "lon": -122.1283, "area": "Redmond", "city": "Washington", "country": "United States", "facility": "Microsoft World Headquarters Campus"},
    "apple.com": {"lat": 37.3347, "lon": -122.0089, "area": "Cupertino", "city": "California", "country": "United States", "facility": "Apple Park Infinite Loop Ring"},
    "amazon.com": {"lat": 47.6101, "lon": -122.3421, "area": "Seattle", "city": "Washington", "country": "United States", "facility": "Amazon Spheres Global Corporate HQ"},
    "meta.com": {"lat": 37.4851, "lon": -122.1483, "area": "Menlo Park", "city": "California", "country": "United States", "facility": "Meta Headquarters 1 Hacker Way"},
    "netflix.com": {"lat": 37.2595, "lon": -121.9621, "area": "Los Gatos", "city": "California", "country": "United States", "facility": "Netflix Corporate Headquarters Complex"},
    "ibm.com": {"lat": 41.1083, "lon": -73.7214, "area": "Armonk", "city": "New York", "country": "United States", "facility": "IBM Watson Corporate Headquarters"},
    "oracle.com": {"lat": 37.5294, "lon": -122.2639, "area": "Redwood City", "city": "California", "country": "United States", "facility": "Oracle Global Systems Campus"},
    "salesforce.com": {"lat": 37.7898, "lon": -122.3969, "area": "San Francisco", "city": "California", "country": "United States", "facility": "Salesforce Tower Global HQ"},
    "adobe.com": {"lat": 37.3306, "lon": -121.8941, "area": "San Jose", "city": "California", "country": "United States", "facility": "Adobe Systems Almaden Tower"},
    "intel.com": {"lat": 37.3875, "lon": -121.9633, "area": "Santa Clara", "city": "California", "country": "United States", "facility": "Intel Robert Noyce Corporate Headquarters"},
    "amd.com": {"lat": 37.3822, "lon": -121.9712, "area": "Santa Clara", "city": "California", "country": "United States", "facility": "AMD Global Engineering Block"},
    "nvidia.com": {"lat": 37.3712, "lon": -121.9654, "area": "Santa Clara", "city": "California", "country": "United States", "facility": "NVIDIA Voyager Enterprise HQ Building"},
    "cisco.com": {"lat": 37.4089, "lon": -121.9542, "area": "San Jose", "city": "California", "country": "United States", "facility": "Cisco Systems Corporate Campus Network"},
    "hp.com": {"lat": 34.0522, "lon": -118.2437, "area": "Palo Alto", "city": "California", "country": "United States", "facility": "HP World Headquarters Office Block"},
    "dell.com": {"lat": 30.4811, "lon": -97.6769, "area": "Round Rock", "city": "Texas", "country": "United States", "facility": "Dell Technologies Global Corporate HQ"},
    "lenovo.com": {"lat": 40.0463, "lon": 116.2941, "area": "Haidian District", "city": "Beijing", "country": "China", "facility": "Lenovo Global Headquarters Base"},
    "samsung.com": {"lat": 37.2429, "lon": 127.0544, "area": "Suwon", "city": "Gyeonggi", "country": "South Korea", "facility": "Samsung Digital City Industrial Core"},
    "sony.com": {"lat": 35.6322, "lon": 139.7436, "area": "Minato", "city": "Tokyo", "country": "Japan", "facility": "Sony Corporation Global Headquarters Block"},
    "panasonic.com": {"lat": 34.7336, "lon": 135.5642, "area": "Kadoma", "city": "Osaka", "country": "Japan", "facility": "Panasonic Main Administrative Complex"},

    # --- 61-80: E-COMMERCE, QUICK LOGISTICS & SETTLEMENT SWITCHES ---
    "flipkart.com": {"lat": 12.9298, "lon": 77.6845, "area": "Outer Ring Road", "city": "Bengaluru", "country": "India", "facility": "Flipkart Cessna Business Park Campus"},
    "amazon.in": {"lat": 17.4474, "lon": 78.3741, "area": "Gachibowli", "city": "Hyderabad", "country": "India", "facility": "Amazon Infrastructure Node (CtrlS SDC)"},
    "myntra.com": {"lat": 12.9123, "lon": 77.6344, "area": "HSR Layout", "city": "Bengaluru", "country": "India", "facility": "Myntra Corporate Logistics Block"},
    "snapdeal.com": {"lat": 28.5392, "lon": 77.2614, "area": "Okhla", "city": "New Delhi", "country": "India", "facility": "Snapdeal Corporate Headquarters Block"},
    "meesho.com": {"lat": 12.9343, "lon": 77.6112, "area": "Koramangala", "city": "Bengaluru", "country": "India", "facility": "Meesho Technology Tower Office"},
    "jiomart.com": {"lat": 19.1054, "lon": 73.0112, "area": "Ghansoli", "city": "Navi Mumbai", "country": "India", "facility": "JioMart Digital Cloud Center Matrix"},
    "nykaa.com": {"lat": 19.0087, "lon": 72.8211, "area": "Lower Parel", "city": "Mumbai", "country": "India", "facility": "Nykaa E-Retail Corporate Center Office"},
    "zomato.com": {"lat": 28.4692, "lon": 77.0812, "area": "DLF Phase 2", "city": "Gurugram", "country": "India", "facility": "Zomato Corporate Media Tower Block"},
    "swiggy.com": {"lat": 12.9322, "lon": 77.6087, "area": "Koramangala", "city": "Bengaluru", "country": "India", "facility": "Swiggy Bundl Technologies Corporate Office"},
    "bigbasket.com": {"lat": 12.9114, "lon": 77.6742, "area": "Indiranagar", "city": "Bengaluru", "country": "India", "facility": "Supermarket Grocery BigBasket HQ"},
    "zeptonow.com": {"lat": 19.1121, "lon": 72.8812, "area": "Andheri East", "city": "Mumbai", "country": "India", "facility": "Zepto Quick-Commerce Technology Hub"},
    "blinkit.com": {"lat": 28.4343, "lon": 77.1012, "area": "Golf Course Road", "city": "Gurugram", "country": "India", "facility": "Blinkit Commerce Head Office Block"},
    "bookmyshow.com": {"lat": 19.0412, "lon": 72.8312, "area": "Bandra West", "city": "Mumbai", "country": "India", "facility": "BookMyShow HQ Building"},
    "makemytrip.com": {"lat": 28.4892, "lon": 77.0843, "area": "DLF Cyber City", "city": "Gurugram", "country": "India", "facility": "MakeMyTrip India Corporate Office Tower"},
    "goibibo.com": {"lat": 28.4841, "lon": 77.0911, "area": "Sector 44", "city": "Gurugram", "country": "India", "facility": "GoIbibo Operations Complex"},
    "irctc.co.in": {"lat": 28.6272, "lon": 77.2214, "area": "Statesman House", "city": "New Delhi", "country": "India", "facility": "IRCTC Booking Systems Command"},
    "visa.com": {"lat": 37.5594, "lon": -122.3112, "area": "Foster City", "city": "California", "country": "United States", "facility": "Visa Core Transaction Exchange"},
    "mastercard.com": {"lat": 41.0264, "lon": -73.6942, "area": "Purchase", "city": "New York", "country": "United States", "facility": "Mastercard Worldwide Settlement HQ"},
    "paypal.com": {"lat": 37.2941, "lon": -121.9214, "area": "San Jose", "city": "California", "country": "United States", "facility": "PayPal Holdings Corporate Head Office"},
    "stripe.com": {"lat": 37.7712, "lon": -122.3914, "area": "San Francisco", "city": "California", "country": "United States", "facility": "Stripe Payments Gateway HQ"},

    # --- 81-100: GLOBAL SOCIAL INTERFACES, KNOWLEDGE ENGINES & PROXIES ---
    "facebook.com": {"lat": 37.4846, "lon": -122.1484, "area": "Menlo Park", "city": "California", "country": "United States", "facility": "Meta Production Server Data Core"},
    "instagram.com": {"lat": 37.4846, "lon": -122.1484, "area": "Menlo Park", "city": "California", "country": "United States", "facility": "Instagram Media Asset Database Hub"},
    "whatsapp.com": {"lat": 37.4846, "lon": -122.1484, "area": "Menlo Park", "city": "California", "country": "United States", "facility": "WhatsApp Encryption Communications Cluster"},
    "youtube.com": {"lat": 37.6279, "lon": -122.4264, "area": "San Bruno", "city": "California", "country": "United States", "facility": "YouTube Video Streaming Server Headend"},
    "twitter.com": {"lat": 37.7767, "lon": -122.4167, "area": "San Francisco", "city": "California", "country": "United States", "facility": "X Twitter Corporate HQ Data Core"},
    "x.com": {"lat": 37.7767, "lon": -122.4167, "area": "San Francisco", "city": "California", "country": "United States", "facility": "X Corp Core Routing Interface Server"},
    "linkedin.com": {"lat": 37.4233, "lon": -122.0712, "area": "Sunnyvale", "city": "California", "country": "United States", "facility": "LinkedIn Corporation Enterprise HQ Block"},
    "wikipedia.org": {"lat": 37.7733, "lon": -122.4144, "area": "San Francisco", "city": "California", "country": "United States", "facility": "Wikimedia Foundation Production Server Array"},
    "github.com": {"lat": 37.7749, "lon": -122.4094, "area": "San Francisco", "city": "California", "country": "United States", "facility": "GitHub Code Repository Storage Cluster"},
    "gitlab.com": {"lat": 37.7721, "lon": -122.4012, "area": "San Francisco", "city": "California", "country": "United States", "facility": "GitLab CI-CD Pipeline Engine Node"},
    "stackoverflow.com": {"lat": 40.7524, "lon": -73.9812, "area": "Manhattan", "city": "New York", "country": "United States", "facility": "Stack Overflow Developer Network Server Node"},
    "reddit.com": {"lat": 37.7762, "lon": -122.4111, "area": "San Francisco", "city": "California", "country": "United States", "facility": "Reddit Platform Cloud Database Hub"},
    "pinterest.com": {"lat": 37.7754, "lon": -122.4042, "area": "San Francisco", "city": "California", "country": "United States", "facility": "Pinterest Media Content Delivery Engine"},
    "zoom.us": {"lat": 37.3314, "lon": -121.8912, "area": "San Jose", "city": "California", "country": "United States", "facility": "Zoom Video Communications Switching Matrix"},
    "wordpress.com": {"lat": 37.7742, "lon": -122.4194, "area": "San Francisco", "city": "California", "country": "United States", "facility": "WordPress Web Cloud Publishing Facility"},
    "cloudflare.com": {"lat": 37.7812, "lon": -122.3942, "area": "San Francisco", "city": "California", "country": "United States", "facility": "Cloudflare Global Anycast Security Scrubbing Center"},
    "godaddy.com": {"lat": 33.6114, "lon": -111.8912, "area": "Scottsdale", "city": "Arizona", "country": "United States", "facility": "GoDaddy Core Registrar DNS Cluster Node"},
    "hostinger.com": {"lat": 54.8985, "lon": 23.9036, "area": "Kaunas", "city": "Kaunas", "country": "Lithuania", "facility": "Hostinger International Hosting Provisioner Headend"},
    "alkarbala.org": {"lat": 19.1152, "lon": 72.8943, "area": "Chandivali", "city": "Mumbai", "country": "India", "facility": "Hostinger IN Datacenter Hub (Web Werks Tier-III)"},
    "dubai.ae": {"lat": 25.2048, "lon": 55.2708, "area": "Jumeirah", "city": "Dubai", "country": "United Arab Emirates", "facility": "Dubai Smart Government Infrastructure Core Hub"}
}

@app.route("/", methods=["GET", "POST"])
def home():
    prediction = None
    url = ""
    domain_age = None
    risk_score = None
    threat_level = None
    grade = "N/A"
    malicious_count = 0
    harmless_count = 0
    suspicious_count = 0
    url_length = None
    num_dots = None
    num_subdomains = None
    has_https = None
    ssl_info = None
    ip_info = None
    technologies = []
    security_headers = None
    registrar = "Unknown"
    expiration_date = "Unknown"
    age_years = "Unknown"
    name_servers = 0

    dns_info = {"nameservers": [], "mx_records": [], "spf": "Not Found", "dmarc": "Not Found", "fast_flux_risk": "Low", "mx_volatility": "Low"}
    squat_metrics = {"is_squatted": "False", "mimicked_brand": "None"}
    content_metrics = {"has_login_form": "No", "has_privacy_policy": "No", "input_fields_count": 0}

    if request.method == "POST":
        try:
            url = request.form["url"].strip()
            if not url.startswith(("http://", "https://")):
                url = "https://" + url

            try: domain = url.split("//")[-1].split("/")[0].split(":")[0]
            except Exception: domain = url

            print(f"[*] CYBEREYE THREAT INTEL HUD -> Scanning target domain: {domain}")
            clean_domain = domain.replace("www.", "").lower()

            try: ssl_info = get_ssl_info(domain)
            except Exception as e: print("[-] SSL Warning:", e)

            try: dns_info = get_dns_info(domain)
            except Exception as e: print("[-] DNS Warning:", e)

            try:
                whois_info = get_domain_info(domain)
                domain_age = whois_info.get("creation_date", "Unknown")
                registrar = whois_info.get("registrar", "Unknown")
                expiration_date = whois_info.get("expiration_date", "Unknown")
                age_years = whois_info.get("age_years", "Unknown")
                name_servers = whois_info.get("name_servers", 0)
            except Exception as e: print("[-] WHOIS Warning:", e)

            try: ip_info = get_ip_info(domain)
            except Exception as e: print("[-] GeoIP Warning:", e)

            try: technologies = detect_technologies(url)
            except Exception as e: print("[-] Tech Warning:", e)

            try: security_headers = check_security_headers(url)
            except Exception as e: print("[-] Headers Warning:", e)

            try:
                vt = get_vt_report(url)
                vt_stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious_count = vt_stats.get("malicious", 0)
                harmless_count = vt_stats.get("harmless", 0)
                suspicious_count = vt_stats.get("suspicious", 0)
            except Exception as e: print("[-] VT Warning:", e)

            try: squat_metrics = analyze_typosquatting(url)
            except Exception as e: print("[-] Squat Warning:", e)

            try: content_metrics = analyze_page_content(url)
            except Exception as e: print("[-] Content Warning:", e)

            meta_signals = {
                "age_days": age_years * 365.25 if isinstance(age_years, (int, float)) else 0,
                "dns_present": True if dns_info and dns_info.get("nameservers") else False,
                "whois_active": True if registrar != "Unknown" else False
            }
            
            features = extract_features(url, external_metadata=meta_signals)
            url_length = features.get("url_length", 0)
            num_dots = features.get("num_dots", 0)
            num_subdomains = features.get("num_subdomains", 0)
            has_https = "Yes" if features.get("has_https", 0) else "No"

            input_data = {col: features.get(col, 0) for col in feature_names}
            input_df = pd.DataFrame([input_data])
            prediction_value = model.predict(input_df)[0]

            if prediction_value == 1 or str(prediction_value).lower() == "phishing":
                prediction = "⚠️ Phishing Website"
                prediction_num = 1
            else:
                prediction = "✅ Legitimate Website"
                prediction_num = 0

            risk_score = calculate_score(prediction_num, malicious_count, ssl_info, whois_info, security_headers)
            if squat_metrics.get("is_squatted") == "True": risk_score = min(100, risk_score + 25)

            if risk_score < 30: threat_level = "LOW"
            elif risk_score < 70: threat_level = "MEDIUM"
            else: threat_level = "HIGH"

            if risk_score <= 10: grade = "A+"
            elif risk_score <= 20: grade = "A"
            elif risk_score <= 30: grade = "B"
            elif risk_score <= 50: grade = "C"
            elif risk_score <= 70: grade = "D"
            else: grade = "F"

            try: save_scan(url, prediction, str(domain_age), risk_score, threat_level)
            except Exception as e: print("[-] Database Write Error:", e)

            session_id = f"report_{int(datetime.now().timestamp())}"
            
            # Extract baseline GeoIP fallbacks
            raw_lat = ip_info.get("lat", 17.3850) if ip_info else 17.3850
            raw_lon = ip_info.get("lon", 78.4867) if ip_info else 78.4867
            target_ip = ip_info.get("ip", "Unknown IP") if ip_info else "Unknown IP"
            isp_provider = ip_info.get("isp", "Unknown Telecom Node") if ip_info else "Unknown Telecom Node"
            asn_handle = ip_info.get("as", "Dynamic BGP Exchange") if ip_info else "Dynamic BGP Exchange"
            autonomous_org = ip_info.get("org", isp_provider) if ip_info else isp_provider

            parsed_area = ip_info.get("region_name", "City Infrastructure Cluster")
            parsed_city = ip_info.get("city", "Hyderabad")
            parsed_country = ip_info.get("country", "India")
            target_facility = f"Data Center Exchange Node ({autonomous_org})"
            is_overridden = "false"

            # Dynamic sequential reset locks logic alignment to stop leak vectors across rescans
            if clean_domain in GLOBAL_HQ_REGISTRY:
                raw_lat = GLOBAL_HQ_REGISTRY[clean_domain]["lat"]
                raw_lon = GLOBAL_HQ_REGISTRY[clean_domain]["lon"]
                parsed_area = GLOBAL_HQ_REGISTRY[clean_domain]["area"]
                parsed_city = GLOBAL_HQ_REGISTRY[clean_domain]["city"]
                parsed_country = GLOBAL_HQ_REGISTRY[clean_domain]["country"]
                target_facility = GLOBAL_HQ_REGISTRY[clean_domain]["facility"]
                is_overridden = "true"

            current_report = {
                "url": url, "prediction": prediction, "scan_time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                "risk_score": risk_score, "threat_level": threat_level, "grade": grade,
                "domain_age": domain_age, "registrar": registrar, "expiration_date": expiration_date, "age_years": age_years, "name_servers": name_servers,
                "ip": target_ip, "country": parsed_country, "city": parsed_city, "area": parsed_area, "facility": target_facility, "is_overridden": is_overridden,
                "isp": isp_provider, "org": autonomous_org, "as": asn_handle, "lat": raw_lat, "lon": raw_lon,
                "ssl_status": "Valid" if ssl_info and ssl_info.get("ssl_valid") else "Invalid",
                "ssl_issuer": ssl_info.get("issuer", "Unknown") if ssl_info else "Unknown", "ssl_expiry": ssl_info.get("expiry_date", "Unknown") if ssl_info else "Unknown", "ssl_days": ssl_info.get("days_left", 0) if ssl_info else 0,
                "nameservers": dns_info.get("nameservers", []), "mx_records": dns_info.get("mx_records", []), "spf": dns_info.get("spf", "Not Found"), "dmarc": dns_info.get("dmarc", "Not Found"),
                "fast_flux_risk": dns_info.get("fast_flux_risk", "Low"), "mx_volatility": dns_info.get("mx_volatility", "Low"),
                "is_squatted": squat_metrics.get("is_squatted", "False"), "mimicked_brand": squat_metrics.get("mimicked_brand", "None"),
                "input_fields_count": content_metrics.get("input_fields_count", 0), "has_login_form": content_metrics.get("has_login_form", "No"), "has_privacy_policy": content_metrics.get("has_privacy_policy", "No"),
                "hsts": security_headers.get("hsts", "Missing") if security_headers else "Missing", "csp": security_headers.get("csp", "Missing") if security_headers else "Missing",
                "x_frame": security_headers.get("x_frame", "Missing") if security_headers else "Missing", "x_content": security_headers.get("x_content", "Missing") if security_headers else "Missing",
                "referrer": security_headers.get("referrer", "Missing") if security_headers else "Missing", "permissions": security_headers.get("permissions", "Missing") if security_headers else "Missing",
                "malicious_count": malicious_count, "suspicious_count": suspicious_count, "harmless_count": harmless_count,
                "url_length": url_length, "num_dots": num_dots, "num_subdomains": num_subdomains, "has_https": has_https,
                "technologies": ", ".join(technologies) if technologies else "No technologies detected",
                "strengths": [], "weaknesses": []
            }

            if ssl_info and ssl_info.get("ssl_valid"): current_report["strengths"].append("Valid SSL Certificate")
            if dns_info and dns_info.get("spf") != "Not Found": current_report["strengths"].append("SPF Record Configured")
            if has_https == "Yes": current_report["strengths"].append("HTTPS Enabled")
            if malicious_count == 0: current_report["strengths"].append("No Malware Detected")

            if current_report["ssl_status"] != "Valid": current_report["weaknesses"].append("SSL Certificate Missing")
            if dns_info.get("fast_flux_risk") == "High Risk Detected": current_report["weaknesses"].append("Fast-Flux Proxy Active")
            if squat_metrics.get("is_squatted") == "True": current_report["weaknesses"].append(f"Typosquatting Mimic targeting {squat_metrics.get('mimicked_brand')}")
            
            if security_headers.get("csp") == "Missing": current_report["weaknesses"].append("Content-Security-Policy (CSP) Protection Missing")
            if security_headers.get("hsts") == "Missing": current_report["weaknesses"].append("HTTP Strict-Transport-Security (HSTS) Enforcement Missing")

            current_report["recommendations"] = generate_recommendations(current_report)
            stats = get_stats()
            history = get_history()[:5]

            # Serialize data record structure package to stable JSON workspace cache
            with open(f'reports/{session_id}.json', 'w') as f:
                json.dump(current_report, f)

            return render_template(
                "index.html", **current_report,
                total_scans=stats.get("total_scans", 0), phishing_count=stats.get("phishing_count", 0),
                legit_count=stats.get("legit_count", 0), avg_risk=stats.get("avg_risk", 0),
                history=history, active_session=session_id
            )

        except Exception as e:
            print("[!!!] RUNTIME PROCESSING SYSTEM EXECUTION ERROR:", e)
            prediction = f"Error: {e}"

    stats = get_stats()
    history = get_history()[:5]
    
    return render_template(
        "index.html", prediction=prediction, domain_age=domain_age, registrar=registrar,
        expiration_date=expiration_date, age_years=age_years, name_servers=name_servers,
        ssl_info=ssl_info, dns_info=dns_info, ip_info=ip_info, technologies=technologies,
        security_headers=security_headers, risk_score=risk_score, threat_level=threat_level,
        malicious_count=malicious_count, harmless_count=harmless_count, suspicious_count=suspicious_count,
        url_length=url_length, num_dots=num_dots, num_subdomains=num_subdomains, has_https=has_https,
        total_scans=stats.get("total_scans", 0), phishing_count=stats.get("phishing_count", 0),
        legit_count=stats.get("legit_count", 0), avg_risk=stats.get("avg_risk", 0),
        grade=grade, history=history, fast_flux_risk="Low", mx_volatility="Low", area="Unknown", city="Hyderabad", country="India",
        facility="Data Routing Hosting Node", is_overridden="false", is_squatted="False", mimicked_brand="None", input_fields_count=0, has_login_form="No", has_privacy_policy="No"
    )

# FIXED: Calls module context handle directly to clean namespace overlap collisions
@app.route("/download-report/<session_id>")
def download_report(session_id):
    report_path = f'reports/{session_id}.json'
    
    if not os.path.exists(report_path):
        return "Error: Audited file profile configuration state not found. Please trigger a new domain check.", 404
        
    with open(report_path, 'r') as f:
        stored_report_data = json.load(f)
        
    generated_pdf_filename = pdf_report.generate_report(stored_report_data)
    return send_file(generated_pdf_filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)