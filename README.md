# OSINT Investigation & Intelligence Gathering

**OSINT IIG** — Open Source Intelligence Investigation & Intelligence Gathering

> **Public data, private conclusions — the art of Open Source Intelligence.**

A Python-based command-line OSINT framework designed to automate the collection, analysis, correlation, and reporting of publicly available information about domains and websites.

The framework performs passive reconnaissance and generates structured intelligence reports in **PDF, Markdown, and JSON** formats.

---

## Features

* 🔎 **WHOIS Investigation**

  * Registrar information
  * Registration date
  * Expiration date
  * Updated date
  * Name servers
  * Abuse contacts
  * Registrant organization

* 🌐 **DNS Intelligence**

  * A records
  * AAAA records
  * NS records
  * MX records
  * TXT records
  * CAA records
  * SOA records
  * CNAME records
  * DMARC records

* 🌍 **IP & ASN Intelligence**

  * IP information
  * Hosting organization
  * ASN information
  * Geographic information
  * Hostname information

* 🔐 **TLS / SSL Analysis**

  * Certificate subject
  * Certificate issuer
  * Serial number
  * Validity period
  * Subject Alternative Names (SAN)
  * Certificate version

* 🛡️ **Security Header Analysis**

  * Content-Security-Policy
  * X-Frame-Options
  * X-Content-Type-Options
  * Referrer-Policy
  * Permissions-Policy
  * Strict-Transport-Security
  * Cross-Origin policies
  * Legacy security headers

* ⚙️ **Technology Fingerprinting**

  * Web server detection
  * X-Powered-By detection
  * Next.js
  * React
  * Webpack
  * Vercel
  * Cloudflare
  * WordPress

* 🕵️ **Subdomain Enumeration**

  * Certificate Transparency logs
  * Cert Spotter
  * crt.sh
  * Dictionary-based DNS probing

* 📄 **Content Discovery**

  * robots.txt
  * sitemap.xml
  * Meta tags
  * External links
  * JavaScript resources

* 🚨 **Findings Engine**

  * High / Medium / Low / Informational findings
  * Security observations
  * Evidence source tracking
  * Remediation recommendations

* 📊 **Automated Reporting**

  * PDF intelligence report
  * Markdown report
  * JSON evidence
  * Source URL tracking

---

## Project Structure

```text
OSINT-IIG/
│
├── osint_iig.py
├── README.md
├── LICENSE
├── requirements.txt
├── .gitignore
│
└── osint_report/
    ├── OSINT_IIG_Report_<timestamp>.pdf
    ├── OSINT_IIG_Report_<timestamp>.md
    └── osint_evidence_<timestamp>.json
```

---

## Requirements

### Operating System

Recommended:

* Kali Linux
* Debian / Ubuntu
* Parrot Security OS

### Python

Python **3.8+**

### Python Dependencies

```bash
pip install requests reportlab cryptography
```

### System Dependencies

Debian/Kali:

```bash
sudo apt update
sudo apt install -y whois dnsutils
```

---

## Installation

Clone the repository:

```bash
git clone https://github.com/JOD7777/OSINT-Investigation-Intelligence-Gathering.git

cd OSINT-Investigation-Intelligence-Gathering
```

Install Python dependencies:

```bash
pip install requests reportlab
```

Install system dependencies:

```bash
sudo apt install -y whois dnsutils
```

Make the script executable:

```bash
chmod +x osint_iig.py
```

---

## Usage

Basic scan:

```bash
python3 osint_iig.py --url https://example.com/
```

Specify an output directory:

```bash
python3 osint_iig.py \
    --url https://example.com/ \
    --outdir osint_report
```

Skip PDF generation:

```bash
python3 osint_iig.py \
    --url https://example.com/ \
    --no-pdf
```

---

## Example

```bash
python3 osint_iig.py --url https://example.com/
```

The framework collects publicly available information and creates an output similar to:

```text
osint_report/
├── OSINT_IIG_Report_20260807_120000.pdf
├── OSINT_IIG_Report_20260807_120000.md
└── osint_evidence_20260807_120000.json
```

---

## Investigation Workflow

```text
                    ┌──────────────────┐
                    │   Target URL     │
                    └────────┬─────────┘
                             │
                             ▼
                    ┌──────────────────┐
                    │ Domain Extraction│
                    └────────┬─────────┘
                             │
          ┌──────────────────┼──────────────────┐
          ▼                  ▼                  ▼
      ┌────────┐         ┌────────┐         ┌────────┐
      │ WHOIS  │         │  DNS   │         │ IP/ASN │
      └────┬───┘         └────┬───┘         └────┬───┘
           │                  │                  │
           └──────────────────┼──────────────────┘
                              ▼
                     ┌─────────────────┐
                     │ TLS / SSL       │
                     └────────┬────────┘
                              ▼
                     ┌─────────────────┐
                     │ HTTP Analysis   │
                     └────────┬────────┘
                              ▼
                ┌──────────────────────────┐
                │ Security Headers & Tech  │
                │ Fingerprinting            │
                └────────────┬─────────────┘
                             ▼
                ┌──────────────────────────┐
                │ Subdomain Enumeration    │
                └────────────┬─────────────┘
                             ▼
                ┌──────────────────────────┐
                │ Content Discovery        │
                └────────────┬─────────────┘
                             ▼
                ┌──────────────────────────┐
                │ Findings & Recommendations│
                └────────────┬─────────────┘
                             ▼
                  ┌─────────────────────┐
                  │ Intelligence Report │
                  └─────────────────────┘
```

---

## Output

### PDF Report

The PDF report contains:

* Executive Summary
* Target & Scope
* Findings Register
* Intelligence Observations
* Recommendations
* Sources
* Methodology & Limitations

### Markdown Report

A lightweight report suitable for:

* Documentation
* GitHub
* Security assessments
* Research notes
* Case records

### JSON Evidence

The JSON output preserves structured evidence including:

```text
WHOIS
DNS
SOA
IP information
TLS certificate
HTTP information
Security headers
Technologies
Subdomains
robots.txt
Metadata
External links
Scripts
Findings
Sources
```

---

## Data Sources & Technologies

The framework can use publicly accessible services and local utilities including:

* WHOIS
* Google DNS
* Certificate Transparency logs
* Cert Spotter
* crt.sh
* IPinfo
* TLS / SSL
* HTTP responses
* DNS utilities
* Public robots.txt
* Public sitemap.xml

The project also references additional OSINT tools for corroboration, including:

* theHarvester
* Amass
* Subfinder
* Shodan
* SpiderFoot
* Maltego
* Recon-ng
* urlscan.io
* Censys
* SecurityTrails
* Wayback Machine
* Common Crawl
* Wappalyzer

---

## Methodology

OSINT IIG focuses on collecting information from publicly accessible sources.

The investigation workflow includes:

1. WHOIS enumeration
2. DNS inventory
3. IP/ASN attribution
4. TLS certificate inspection
5. HTTP profiling
6. Security-header analysis
7. Technology fingerprinting
8. Certificate Transparency enumeration
9. DNS-based subdomain discovery
10. robots.txt and sitemap analysis
11. Metadata and external-link extraction
12. Findings generation
13. Evidence preservation
14. Automated report generation

---

## Legal & Ethical Use

This project is intended for **authorized security assessments, OSINT research, defensive security, educational purposes, and investigation of publicly available information**.

Only investigate systems, domains, and infrastructure that you own or have explicit permission to assess.

Do **not** use this tool to:

* Access unauthorized systems
* Bypass authentication
* Exploit vulnerabilities
* Harass or stalk individuals
* Collect private or restricted information
* Conduct intrusive scanning without authorization
* Violate applicable laws or regulations

The author is not responsible for misuse of this software.

---

## Limitations

OSINT results are dependent on publicly available information and external services.

Results may be incomplete because of:

* Privacy-protected WHOIS records
* CDN or reverse-proxy infrastructure
* DNS configuration
* Rate limits
* Service availability
* Network restrictions
* Point-in-time observations
* Changes to public infrastructure

OSINT data should always be independently verified before being used for critical decisions.

---

## Security Notice

This tool is primarily designed for **passive reconnaissance and public-data intelligence gathering**.

It does not attempt to exploit discovered vulnerabilities.

However, automated requests and DNS probes can still generate network traffic. Always obtain authorization before investigating infrastructure that you do not own.

---

## Author

**Supriyo Malik**

OSINT Investigation & Intelligence Gathering

---

## License

This project is licensed under the **MIT License**.

Copyright © 2026 **Supriyo Malik**.

See [`LICENSE`](LICENSE) for the complete license text.

---

## Disclaimer

> **Use responsibly.**
>
> This project is provided for educational, research, defensive-security, and authorized OSINT purposes only. The user is solely responsible for ensuring that their use of this software complies with all applicable laws, regulations, terms of service, and authorization requirements.
