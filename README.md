# phishing-website-detectorr

# CyberEye Threat Intelligence Platform

## Overview

CyberEye is an AI-powered phishing website detection and threat intelligence platform designed to analyze suspicious URLs using machine learning, infrastructure intelligence, domain reputation analysis, and live web content inspection.

Unlike traditional phishing detectors that rely solely on URL-based features, CyberEye performs multi-layered security analysis by examining domain registration data, DNS infrastructure, SSL certificates, security headers, brand impersonation attempts, and frontend credential harvesting patterns.

The platform provides a comprehensive threat assessment dashboard with risk scoring, geolocation mapping, threat intelligence indicators, and automated PDF report generation.

---

## Key Features

### AI-Powered URL Classification

* Machine Learning-based phishing detection
* Feature extraction from URLs
* Real-time classification of suspicious websites

### Domain Intelligence Analysis

* WHOIS registration analysis
* Domain age verification
* Registrar identification
* Expiration date monitoring
* Nameserver analysis

### SSL/TLS Security Inspection

* Certificate validation
* Certificate issuer verification
* Expiry date analysis
* TLS security posture assessment

### DNS Infrastructure Intelligence

* DNS record enumeration
* MX record analysis
* SPF verification
* DMARC verification
* Passive DNS stability assessment

### Fast-Flux Detection

* Identification of rapidly changing DNS infrastructures
* Detection of suspicious hosting patterns
* Infrastructure volatility analysis

### Brand Homograph Detection

* Typosquatting detection using Levenshtein Distance
* Brand impersonation analysis
* Lookalike domain identification
* Risk score penalty injection

### DOM Credential Harvesting Analysis

* Login form detection
* Password field inspection
* Credential collection point discovery
* Legal disclosure compliance verification

### Security Header Evaluation

* Content Security Policy (CSP)
* HSTS Verification
* X-Frame-Options
* X-Content-Type-Options
* Referrer Policy
* Permissions Policy

### Technology Fingerprinting

* Web server detection
* Framework identification
* Technology stack discovery

### Threat Intelligence Integration

* VirusTotal reputation analysis
* Malicious engine detection
* Suspicious activity tracking

### Geolocation Intelligence

* IP address analysis
* Country identification
* City mapping
* ISP detection
* Interactive map visualization

### PDF Reporting

* Automated threat intelligence reports
* Security audit generation
* Downloadable analysis summaries

### Historical Tracking

* Scan history logging
* Threat trend analysis
* Risk score tracking

---

## System Architecture

CyberEye follows a modular architecture:

```text
User URL Input
       │
       ▼
Feature Extraction Layer
       │
       ▼
Machine Learning Engine
       │
       ├── WHOIS Analysis
       ├── DNS Analysis
       ├── SSL Analysis
       ├── VirusTotal Analysis
       ├── Security Headers Analysis
       ├── Technology Detection
       ├── Homograph Detection
       └── DOM Content Profiling
       │
       ▼
Risk Engine
       │
       ▼
Threat Intelligence Dashboard
       │
       ▼
PDF Report Generation
```

---

## Technology Stack

### Backend

* Python
* Flask

### Machine Learning

* Scikit-Learn
* Pandas
* Joblib

### Threat Intelligence

* VirusTotal API
* WHOIS Lookup
* DNS Analysis

### Security Analysis

* SSL Inspection
* Security Header Validation
* Content Profiling

### Frontend

* HTML5
* CSS3
* JavaScript

### Reporting

* PDF Generation

### Database

* SQLite

---

## Project Structure

```text
CyberEye/
│
├── app.py
├── database.py
├── dns_lookup.py
├── feature_extractor.py
├── homograph_detector.py
├── ip_lookup.py
├── pdf_report.py
├── recommendations.py
├── risk_engine.py
├── security_headers.py
├── ssl_checker.py
├── tech_detector.py
├── virustotal.py
├── whois_lookup.py
│
├── templates/
│   └── index.html
│
├── static/
│
├── dataset/
│   └── phishing.csv
│
├── model.pkl
├── feature_names.pkl
├── history.db
└── README.md
```

---

## Installation

### Clone Repository

```bash
git clone https://github.com/your-username/phishing-website-detector.git
cd phishing-website-detector
```

### Create Virtual Environment

```bash
python -m venv venv
```

### Activate Virtual Environment

Windows:

```bash
venv\Scripts\activate
```

Linux / MacOS:

```bash
source venv/bin/activate
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Run Application

```bash
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

---

## Research Objectives

The objective of this project is to develop an intelligent phishing detection framework capable of identifying modern phishing campaigns through:

* Machine Learning Classification
* Infrastructure-Based Threat Analysis
* Domain Reputation Evaluation
* Behavioral Heuristics
* Credential Harvesting Detection
* Brand Impersonation Detection

---

## Future Enhancements

* Real-Time Threat Feed Integration
* Dark Web Intelligence Monitoring
* SIEM Integration
* Threat Hunting Dashboard
* Email Phishing Analysis
* Browser Extension Deployment
* Cloud Deployment
* Multi-Tenant Security Operations Support

---

## Academic Purpose

This project was developed as a cybersecurity and machine learning research initiative demonstrating practical applications of:

* Artificial Intelligence
* Threat Intelligence
* Web Security
* Infrastructure Analysis
* Cyber Threat Detection

---

## Author

**Syed Abubakar**

Bachelor of Engineering (Information Technology)

Cybersecurity | Data Engineering | Artificial Intelligence

---

## License

This project is intended for educational and research purposes only.
