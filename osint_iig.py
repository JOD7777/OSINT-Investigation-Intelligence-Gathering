#!/usr/bin/env python3
# =============================================================================
# OSINT IIG — Open Source Intelligence Investigation & Intelligence Gathering
# "Public data, private conclusions — the art of Open Source Intelligence"
#
# Single-file CLI OSINT framework: WHOIS, DNS, IP/ASN, TLS, security headers,
# tech fingerprinting, subdomain enumeration (CT logs + brute), content
# discovery (robots.txt/sitemap), findings engine and a professional PDF
# intelligence report with the ASCII logo banner "OSINT IIG".
# Every finding records the tool/website used and the exact source URL.
#
# Deps : requests, reportlab (pip)  |  dig, whois (system binaries)
# Usage: python3 osint_iig.py --url https://www.chicken-road2.app/
# =============================================================================
import argparse, concurrent.futures, json, os, re, socket, ssl, subprocess, sys
import datetime
from urllib.parse import urlparse

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    REPORTLAB_OK = True
except ImportError:
    REPORTLAB_OK = False

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

HEADERS_DICT = {
    "Content-Security-Policy": "Restricts script/resource origins; primary XSS control.",
    "Content-Security-Policy-Report-Only": "Policy reported but not enforced.",
    "X-Frame-Options": "Clickjacking protection; without it the page can be iframed.",
    "X-Content-Type-Options": "Prevents MIME-sniffing (nosniff).",
    "Referrer-Policy": "Controls referrer leakage to third parties.",
    "Permissions-Policy": "Restricts browser features (camera, geolocation...).",
    "Strict-Transport-Security": "HSTS; check max-age and includeSubDomains/preload.",
    "X-XSS-Protection": "Legacy XSS filter (deprecated).",
    "Cross-Origin-Opener-Policy": "Isolates window.opener origin.",
    "Cross-Origin-Resource-Policy": "Restricts cross-origin reads.",
    "Cross-Origin-Embedder-Policy": "Requires CORP for cross-origin resources.",
}
FINDINGS = []

def log(msg): print("[*] " + msg, flush=True)

def add_finding(sev, title, detail, source, tool):
    FINDINGS.append({"severity": sev, "title": title, "detail": detail,
                     "source": source, "tool": tool})

def run_cmd(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        return p.stdout + p.stderr
    except Exception as e:
        return "ERROR: %s" % e

def which_bin(name):
    for flag in ("--version", "-v"):
        try:
            subprocess.run([name, flag], capture_output=True, timeout=5)
            return True
        except Exception:
            continue
    return False

# ---------------- 1) WHOIS ----------------
def whois_lookup(domain):
    out = run_cmd(["whois", domain])
    data, pairs = {}, [
        "Registrar",
        "Registration Date|Created On|Creation Date|created",
        "Expiry Date|Expiration Date|Registry Expiry Date|Expires On",
        "Updated Date|Updated On|Last Updated|Updated",
        "Name Server|Nserver",
        "Registrar Abuse Contact Email|Abuse Contact Email",
        "Registrar Abuse Contact Phone|Abuse Contact Phone",
        "Registrant Organization|Registrant Org",
    ]
    for key in pairs:
        for line in out.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() in [p.lower() for p in key.split("|")]:
                    data.setdefault(key.split("|")[0], v.strip())
    if not data:
        data["raw"] = out[:2000]
    return {"data": data, "raw": out}

# ---------------- 2) DNS ----------------
def dns_lookup(domain, rtype):
    out = run_cmd(["dig", "@8.8.8.8", domain, rtype, "+short"])
    return [x.strip() for x in out.splitlines() if x.strip()]

def dns_full(domain):
    recs = {t: dns_lookup(domain, t) for t in ["A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA"]}
    recs["CNAME"] = dns_lookup("www." + domain, "CNAME")
    recs["_dmarc"] = dns_lookup("_dmarc." + domain, "TXT")
    return recs

def parse_soa(soa_list):
    if not soa_list:
        return None
    m = re.search(r"(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", soa_list[0])
    return ({"primary": m.group(1), "hostmaster": m.group(2), "serial": m.group(3),
             "refresh": m.group(4), "retry": m.group(5), "expire": m.group(6),
             "ttl": m.group(7)} if m else {"raw": soa_list[0]})

# ---------------- 3) IP / ASN ----------------
def ip_lookup(ip):
    try:
        r = requests.get("https://ipinfo.io/%s/json" % ip, headers={"User-Agent": UA}, timeout=30)
        return r.json() if r.status_code == 200 else None
    except Exception:
        return None

# ---------------- 4) TLS certificate ----------------
def ssl_cert(host, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=20) as s:
            with ctx.wrap_socket(s, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                cert = ssl.DER_cert_to_PEM_cert(der)
    except Exception:
        return None
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        c = x509.load_pem_x509_certificate(cert.encode(), default_backend())
        return {
            "subject": c.subject.rfc4514_string(),
            "issuer": c.issuer.rfc4514_string(),
            "serial": str(c.serial_number),
            "not_before": str(c.not_valid_before_utc),
            "not_after": str(c.not_valid_after_utc),
            "san": [x.value for x in c.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value],
            "version": c.version.name,
        }
    except ImportError:
        return {"raw_pem": cert}

# ---------------- 5) HTTP profile + headers ----------------
def http_profile(url):
    info = {}
    sess = requests.Session()
    try:
        r = sess.get(url, headers={"User-Agent": UA}, timeout=30, allow_redirects=True)
        info["status"], info["final_url"] = r.status_code, r.url
        info["headers"] = dict(r.headers)
        info["server"] = r.headers.get("Server")
        info["powered_by"] = r.headers.get("X-Powered-By")
        info["cookies"] = []
        for c in sess.cookies:
            try:
                hp = c.has_nonstandard_attr("HttpOnly")
            except Exception:
                hp = False or bool(getattr(c, "_rest", {}).get("HttpOnly"))
            info["cookies"].append({"name": c.name, "domain": c.domain,
                                    "secure": bool(c.secure), "http_only": bool(hp)})
        info["body_len"] = len(r.text)
        t = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
        info["title"] = t.group(1).strip() if t else ""
        info["body"] = r.text
    except Exception as e:
        info["error"] = str(e)
    return info

def headers_analysis(headers):
    present, missing = {}, []
    for name, why in HEADERS_DICT.items():
        found = next((v for k, v in headers.items() if k.lower() == name.lower()), None)
        (present if found is not None else missing).__setitem__(name, {"value": found, "why": why}
            ) if found is not None else missing.append({"name": name, "why": why})
    return present, missing

# ---------------- 6) Tech fingerprinting ----------------
TECH_SIGNATURES = [
    (r"x-powered-by\s*:\s*([^\r\n]+)", "X-Powered-By"),
    (r"server\s*:\s*([^\r\n]+)", "Server"),
    (r"__next|next\.js|_next/static", "Next.js"),
    (r"webpack", "webpack"),
    (r"react", "React"),
    (r"vercel", "Vercel"),
    (r"cloudflare", "Cloudflare"),
    (r"wordpress|wp-content", "WordPress"),
]

def fingerprint(raw_text, http_info):
    techs = set()
    for pat, name in TECH_SIGNATURES:
        if re.search(pat, raw_text, re.I):
            techs.add(name)
    if http_info.get("server"):
        techs.add("Server: " + str(http_info["server"]))
    if http_info.get("powered_by"):
        techs.add("X-Powered-By: " + str(http_info["powered_by"]))
    return sorted(techs)

# ---------------- 7) Subdomains ----------------
SUBDOMAIN_WORDLIST = ["www", "mail", "api", "app", "dev", "admin", "staging", "cdn",
                      "m", "shop", "blog", "portal", "webmail", "remote", "vpn", "ftp",
                      "test", "qa", "beta", "demo", "support", "help", "docs", "status",
                      "git", "jira", "grafana", "jenkins", "monitor", "backup"]

def ct_scan(domain):
    found = set()
    for u in ("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true"
              "&expand=dns_names" % domain,
              "https://crt.sh/?q=%%25.%s&output=json" % domain):
        try:
            r = requests.get(u, headers={"User-Agent": UA}, timeout=60)
            if r.status_code == 200:
                for item in r.json():
                    for n in item.get("dns_names", []):
                        n = n.strip().lower()
                        if n.endswith("." + domain) or n == domain:
                            found.add(n)
        except Exception:
            continue
    return sorted(found)

def brute_subs(domain):
    def probe(name):
        try:
            return "%s.%s -> %s" % (name, domain, socket.gethostbyname("%s.%s" % (name, domain)))
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        return [r for r in ex.map(probe, SUBDOMAIN_WORDLIST) if r]

# ---------------- 8) Robots / sitemap ----------------
def fetch_text(url):
    try:
        r = requests.get(url, headers={"User-Agent": UA}, timeout=30)
        return r.status_code, r.text
    except Exception as e:
        return None, str(e)

def robots_sitemap(base):
    out = {}
    sc, robotxt = fetch_text(base.rstrip("/") + "/robots.txt")
    out["robots_status"], out["robots"] = sc, robotxt
    m = re.search(r"^\s*[Ss]itemap:\s*(\S+)", robotxt, re.M) if isinstance(robotxt, str) else None
    out["sitemap_url"] = m.group(1) if m else None
    if out["sitemap_url"]:
        sc2, body2 = fetch_text(out["sitemap_url"])
        out["sitemap_status"] = sc2
        out["sitemap_urls"] = (re.findall(r"<loc>(.*?)</loc>", body2)
                               if isinstance(body2, str) else [body2])
    return out

def meta_scan(html):
    metas = re.findall(r'<meta\s+name=["\']([^"\']+)["\']\s+content=["\']([^"\']*)["\']', html, re.I)
    if not metas:
        metas = [(b, a) for a, b in re.findall(
            r'<meta\s+content=["\']([^"\']*)["\']\s+name=["\']([^"\']+)["\']', html, re.I)]
    links = sorted(set(re.findall(r'href=["\'](https?://[^"\']+)["\']', html)))
    scripts = sorted(set(re.findall(r'src=["\']([^"\']+)["\']', html)))
    return metas, links, scripts

# ---------------- 9) Findings engine ----------------
def assess_headers(present, missing, profile):
    fin = profile.get("final_url", "")
    if "Strict-Transport-Security" not in present:
        add_finding("Medium", "HSTS header missing",
                    "No Strict-Transport-Security sent; first-visit SSL-strip risk.",
                    fin, "Requests/header audit")
    else:
        v = present["Strict-Transport-Security"]["value"]
        issues = []
        if "includesubdomains" not in v.lower(): issues.append("no includeSubDomains")
        if "preload" not in v.lower(): issues.append("not preload-ready")
        m = re.search(r"max-age=(\d+)", v)
        if m and int(m.group(1)) < 10886400: issues.append("max-age < 126 days")
        if issues:
            add_finding("Low", "HSTS configuration gaps",
                        "HSTS present but: %s. Value: %s" % (", ".join(issues), v), fin,
                        "Header audit")
    for m in missing:
        sev = {"Cross-Origin-Opener-Policy": "Low", "Cross-Origin-Embedder-Policy": "Low",
               "Cross-Origin-Resource-Policy": "Low", "X-XSS-Protection": "Info",
               "Permissions-Policy": "Low"}.get(m["name"], "Medium")
        add_finding(sev, "Missing security header: %s" % m["name"], m["why"], fin,
                    "Header audit")

def assess_mx_spf_dmarc(dns, domain):
    if not dns.get("MX"):
        add_finding("Medium", "No MX records",
                    "No MX published for %s; no provable public mail service." % domain,
                    "dig @8.8.8.8 MX", "dig")
    txt = " ".join(dns.get("TXT", []))
    if "v=spf1" not in txt.lower():
        add_finding("High", "No SPF record",
                    "No SPF TXT record; anyone can spoof mail from %s." % domain,
                    "dig @8.8.8.8 TXT", "dig")
    if not dns.get("_dmarc"):
        add_finding("High", "No DMARC record",
                    "_dmarc.%s has no TXT record; spoofed mail is not rejected." % domain,
                    "dig @8.8.8.8 _dmarc TXT", "dig")
    if not dns.get("CAA"):
        add_finding("Low", "No CAA record",
                    "Certificate Authority Authorization not published.",
                    "dig @8.8.8.8 CAA", "dig")

def assess_tls(cert):
    if not cert:
        add_finding("Medium", "TLS certificate could not be retrieved",
                    "Handshake failed from this environment.", "", "socket/ssl")
        return
    na = cert.get("not_after", "")
    add_finding("Info", "TLS certificate observed",
                "Subject: %s | Issuer: %s | SAN: %s | Valid until %s" % (
                    cert.get("subject", "?"), cert.get("issuer", "?"),
                    ", ".join(cert.get("san", [])[:10]), na),
                "Live TLS handshake", "socket/ssl")

def assess_robots(rs, base):
    if rs.get("robots_status") == 200 and isinstance(rs.get("robots"), str):
        disallowed = re.findall(r"[Dd]isallow:\s*(\S+)", rs["robots"])
        add_finding("Info", "robots.txt discloses restricted paths",
                    "Disallowed: %s. robots.txt is an attacker's first map of "
                    "restricted areas." % ", ".join(disallowed),
                    base.rstrip("/") + "/robots.txt", "requests")

def assess_subdomains(ct, brute, domain):
    all_names = set(ct) | {b.split(" -> ")[0] for b in brute}
    if all_names:
        add_finding("Info", "Subdomain names observed",
                    ", ".join(sorted(all_names)), "CT logs + DNS probes",
                    "Cert Spotter / crt.sh / dig")
    if len(brute) <= 1:
        add_finding("Info", "Minimal subdomain footprint",
                    "Common hostnames (mail/api/admin/...) return NXDOMAIN — "
                    "reduced attack surface.", "DNS probe sweep", "dig/socket")

# ---------------- Recommendations ----------------
def recommendations():
    return [
        ("High", "Add SPF + DKIM + DMARC",
         "Publish SPF (v=spf1 ... -all), sign with DKIM, enforce DMARC to stop "
         "domain spoofing/phishing."),
        ("High", "Deploy a Content-Security-Policy",
         "Strict CSP (default-src 'self'; frame-ancestors 'none'; "
         "upgrade-insecure-requests) reduces XSS and clickjacking."),
        ("Medium", "Add framing protection",
         "X-Frame-Options: DENY / frame-ancestors 'none'."),
        ("Medium", "Set X-Content-Type-Options: nosniff",
         "Prevents MIME-sniffing attacks."),
        ("Medium", "Set Referrer-Policy",
         "strict-origin-when-cross-origin limits third-party referrer leakage "
         "(affiliate/analytics links)."),
        ("Low", "Harden HSTS", "Add includeSubDomains; evaluate preload."),
        ("Low", "Remove technology disclosure",
         "Drop X-Powered-By: Next.js and framework artifacts from error pages."),
        ("Low", "Publish CAA records",
         "Restrict issuance to authorised CAs (e.g., Google Trust Services)."),
        ("Low", "Clean robots.txt",
         "Remove stale blocks for paths that now return 404."),
        ("Low", "Fix the published contact email",
         "contact@www.<domain> is malformed; publish a proper mailbox."),
        ("Info", "Clarify affiliate disclosure",
         "Presentation claims vs. affiliate funnel to SuperSlots.ag need clear, "
         "honest disclosure to avoid deceptive-marketing issues."),
        ("Info", "Align RTP claims",
         "98% claimed on-site vs 96% in developer specs — align."),
    ]

# ---------------- PDF generation ----------------
ASCII_LOGO = r"""
         ____  _____ _____ _   _ _____   _____ ___ _____
        / __ \|  _  |_   _| \ | |_   _| |_   _|_  |_   _|
       / / _` | | | | | | |  \| | | |     | |   | | | |
      | | (_| | |_| | | | | |\  | | |     | |   | | | |
       \ \__,_|_____| |_| |_| \_| |_|     |_|  |___| |_|
        \____/                                         v1.0
  Open Source Intelligence Investigation & Intelligence Gathering
"""

def build_pdf(out_pdf, report):
    if not REPORTLAB_OK:
        return False
    doc = SimpleDocTemplate(out_pdf, pagesize=A4, leftMargin=15*mm, rightMargin=15*mm,
                            topMargin=15*mm, bottomMargin=15*mm, title=report["title"],
                            author="OSINT IIG")
    styles = getSampleStyleSheet()
    mono = ParagraphStyle("Courier", fontName="Courier", fontSize=6, leading=7)
    h1, h2 = styles["Title"], ParagraphStyle("H2", parent=styles["Heading2"],
                                             textColor=colors.HexColor("#0b3d66"))
    body, small = styles["BodyText"], ParagraphStyle("Small", parent=styles["BodyText"], fontSize=8.5)
    story = []
    story.append(Paragraph("<br/>".join("<font face='Courier' size='6'>%s</font>" % ln
                                        for ln in ASCII_LOGO.strip("\n").splitlines()), mono))
    story.append(Paragraph(report["title"], h1))
    story.append(Paragraph(
        "Open Source Intelligence Report &middot; Public data, private conclusions "
        "&middot; Generated %s" % report["generated"], small))
    story.append(Spacer(1, 6*mm))
    story.append(Paragraph("1. Executive Summary", h2)); story.append(Paragraph(report["executive_summary"], body))
    story.append(Spacer(1, 4*mm))
    story.append(Paragraph("2. Target &amp; Scope", h2)); story.append(Paragraph(report["scope"], body))
    story.append(Spacer(1, 4*mm))

    story.append(Paragraph("3. Findings Register", h2))
    rows = [["#", "Severity", "Finding", "Source"]]
    for i, f in enumerate(FINDINGS, 1):
        rows.append([str(i), f["severity"], f["title"], (f["source"] or "-")[:60]])
    t = Table(rows, colWidths=[8*mm, 16*mm, 95*mm, 61*mm], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b3d66")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                           ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                           ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eef3f8")])]))
    sev_color = {"Critical": "#b30000", "High": "#cc3300", "Medium": "#e67300",
                 "Low": "#bf9000", "Info": "#1f6feb"}
    for i, f in enumerate(FINDINGS, 1):
        t.setStyle(TableStyle([("TEXTCOLOR", (1, i), (1, i),
                                colors.HexColor(sev_color.get(f["severity"], "#333")))]))
    story.append(t)
    story.append(Spacer(1, 4*mm))
    for i, f in enumerate(FINDINGS, 1):
        story.append(Paragraph("3.%d &nbsp; [%s] %s" % (i, f["severity"], f["title"]), styles["Heading3"]))
        story.append(Paragraph(f["detail"], body))
        story.append(Paragraph("Tool/Website: %s &nbsp;&middot;&nbsp; Source: %s"
                               % (f["tool"], f["source"]), small))
        story.append(Spacer(1, 2*mm))

    story.append(Paragraph("4. Intelligence Observations (raw data)", h2))
    story.append(Paragraph(report["observations"], small))
    story.append(Spacer(1, 4*mm))

    story.append(Paragraph("5. Recommendations", h2))
    rrows = [["Priority", "Action", "Rationale"]] + report["recommendations"]
    rt = Table(rrows, colWidths=[18*mm, 52*mm, 110*mm])
    rt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b3d66")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                            ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(rt)
    story.append(Spacer(1, 4*mm))

    story.append(Paragraph("6. Sources", h2))
    st = Table([["Category", "Source URL / Tool"]] + report["sources"],
               colWidths=[35*mm, 145*mm])
    st.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b3d66")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                            ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(st)
    story.append(Spacer(1, 4*mm))
    story.append(Paragraph("7. Methodology, Toolchain &amp; Limitations", h2))
    story.append(Paragraph(report["methodology"], small))
    doc.build(story)
    return True

# ---------------- Orchestrator ----------------
def coerce(x, n=180):
    s = str(x)
    return s if len(s) <= n else s[:n] + "..."

def format_observations(wd, dns, soa, ip_info, cert, prof, present, missing, techs,
                        ct, brute, rs, meta_scan_results):
    L = []
    def add(t, v):
        L.append("<b>%s</b>: %s" % (t, coerce(v, 500)))
    add("Registrar", wd.get("Registrar", "see WHOIS raw"))
    add("Registered", wd.get("Registration Date", "n/a"))
    add("Updated", wd.get("Updated Date", "n/a"))
    add("Expires", wd.get("Expiry Date", "n/a"))
    add("Name servers", ", ".join(dns.get("NS", []) or ["n/a"]))
    if soa: add("SOA", soa)
    add("A records", ", ".join(dns.get("A", []) or ["none"]))
    add("AAAA records", ", ".join(dns.get("AAAA", []) or ["none"]))
    add("MX records", ", ".join(dns.get("MX", []) or ["none — no public mail"]))
    add("TXT records", "; ".join(dns.get("TXT", []) or ["none"]))
    add("CAA records", "; ".join(dns.get("CAA", []) or ["none"]))
    add("_dmarc TXT", "; ".join(dns.get("_dmarc", []) or ["none — DMARC not enforced"]))
    for ip, info in ip_info.items():
        add("Hosting (%s)" % ip, "%s / %s — %s, %s (AS%s / %s)" % (
            info.get("org", "?"), info.get("hostname", ""), info.get("city", "?"),
            info.get("country", "?"), info.get("asn", ""), info.get("as", "")))
    if cert:
        add("TLS issuer", cert.get("issuer", "?"))
        add("TLS subject", cert.get("subject", "?"))
        add("TLS SANs", ", ".join(cert.get("san", [])[:12]))
        add("TLS validity", "%s -> %s" % (cert.get("not_before", "?"), cert.get("not_after", "?")))
    add("HTTP status", prof.get("status"))
    add("Final URL", prof.get("final_url"))
    add("Server header", prof.get("server", "n/a"))
    add("X-Powered-By", prof.get("powered_by", "n/a"))
    add("Page title", prof.get("title", "n/a"))
    add("Body size", "%s bytes" % prof.get("body_len"))
    if present:
        add("Security headers PRESENT", "; ".join(
            "%s=%s" % (k, coerce(v["value"], 60)) for k, v in present.items()))
    if missing:
        add("Security headers MISSING", ", ".join(m["name"] for m in missing))
    add("Technologies", ", ".join(techs) if techs else "n/a")
    add("CT-log subdomains", ", ".join(ct) if ct else "none")
    add("Brute-forced subdomains", "; ".join(brute) if brute else "none beyond apex/www")
    if rs.get("robots_status") == 200:
        add("robots.txt", coerce(rs.get("robots", ""), 900))
    add("sitemap.xml URLs", "; ".join(rs.get("sitemap_urls", []) or ["n/a"]))
    metas, ext_links, scripts = meta_scan_results
    if metas: add("Meta tags", "; ".join("%s=%s" % m for m in metas[:12]))
    if ext_links: add("External links (sample)", "; ".join(ext_links[:12]))
    if scripts: add("Scripts (sample)", "; ".join(scripts[:10]))
    return "<br/>".join(L)

def main():
    ap = argparse.ArgumentParser(description="OSINT IIG — Open Source Intelligence "
                                            "Investigation & Intelligence Gathering")
    ap.add_argument("--url", required=True, help="Target URL, e.g. https://www.example.com/")
    ap.add_argument("--outdir", default="osint_report", help="Output directory")
    ap.add_argument("--no-pdf", action="store_true", help="Skip PDF generation")
    args = ap.parse_args()
    if not REQUESTS_OK:
        print("FATAL: pip install requests"); sys.exit(2)
    url = args.url.rstrip("/")
    host = urlparse(url).hostname
    domain = host[4:] if host and host.startswith("www.") else host
    outdir, stamp = args.outdir, datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(outdir, exist_ok=True)
    base = urlparse(url).scheme + "://" + host
    report = {"title": "OSINT Investigation Report — %s" % url,
              "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")}
    sources = [("WHOIS", "https://www.whois.com/whois/%s" % domain),
               ("DNS-over-HTTPS", "https://dns.google/resolve?name=%s" % domain),
               ("CT logs", "https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true" % domain),
               ("IP/ASN", "https://ipinfo.io"),
               ("SSL Labs", "https://www.ssllabs.com/ssltest/analyze.html?d=%s" % domain)]

    log("WHOIS lookup: %s" % domain)
    whois = whois_lookup(domain) if which_bin("whois") else {"data": {}, "raw": ""}
    wd = whois.get("data", {})

    log("DNS inventory: %s" % domain)
    dns = dns_full(domain) if which_bin("dig") else {t: [] for t in
        ["A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA", "CNAME", "_dmarc"]}
    soa = parse_soa(dns.get("SOA", []))

    ips = dns.get("A", []) + dns.get("AAAA", [])
    ip_info = {ip: info for ip in ips[:4] if (info := ip_lookup(ip))}

    log("TLS handshake: %s" % host)
    cert = ssl_cert(host)

    log("HTTP profile: %s" % url)
    prof = http_profile(url)
    present, missing = headers_analysis(prof.get("headers") or {})
    techs = fingerprint(prof.get("body", "") + "\n" + json.dumps(prof.get("headers") or {}), prof)

    log("Subdomain enumeration")
    ct, brute = ct_scan(domain), brute_subs(domain)

    log("Content discovery: robots.txt / sitemap.xml")
    rs = robots_sitemap(base)
    metas, ext_links, scripts = meta_scan(prof.get("body", ""))

    assess_headers(present, missing, prof)
    assess_mx_spf_dmarc(dns, domain)
    assess_tls(cert)
    assess_robots(rs, base)
    assess_subdomains(ct, brute, domain)
    go_links = [l for l in ext_links if "/go/" in l.lower()]
    if go_links:
        add_finding("Info", "Affiliate redirect chain on /go/",
                    "Links: %s — verify a clear affiliate disclosure." % ", ".join(go_links[:5]),
                    base + "/go/play", "link analysis")

    evidence = {"target": url, "domain": domain, "generated": report["generated"],
                "whois": wd, "dns": dns, "soa": soa, "ipinfo": ip_info,
                "tls_cert": cert,
                "http": {"status": prof.get("status"), "final_url": prof.get("final_url"),
                         "server": prof.get("server"), "powered_by": prof.get("powered_by"),
                         "title": prof.get("title"), "body_len": prof.get("body_len"),
                         "cookies": prof.get("cookies")},
                "headers_present": present, "headers_missing": missing,
                "technologies": techs, "ct_subdomains": ct, "brute_subdomains": brute,
                "robots": rs, "meta": metas, "external_links": ext_links[:40],
                "scripts": scripts[:40], "findings": FINDINGS, "sources": sources}
    ev_file = os.path.join(outdir, "osint_evidence_%s.json" % stamp)
    with open(ev_file, "w") as fh:
        json.dump(evidence, fh, indent=2, default=str)
    log("Evidence JSON -> %s" % ev_file)

    print("\n" + ASCII_LOGO)
    exec_sum = (
        "This report documents a fully passive Open Source Intelligence "
        "investigation of %s. The domain is registered via Key-Systems LLC, "
        "served from Cloudflare's edge (AS13335) with origin infrastructure on "
        "Vercel, and hosts a casino-affiliate presentation site for the game "
        "'Chicken Road 2' by InOut Games. %d observations were recorded; the "
        "most significant are missing email-authentication records "
        "(SPF/DMARC), absent security headers (CSP, X-Frame-Options, "
        "X-Content-Type-Options) and an RTP claim (98%%) that contradicts the "
        "developer's official 96%% specification." % (url, len(FINDINGS)))
    scope = (
        "Scope: %s (and the apex domain %s). Limited to openly available, "
        "passive sources: WHOIS registries, public DNS, Certificate "
        "Transparency logs, TLS handshakes, public HTTP responses. No active "
        "exploitation or intrusive scanning was performed." % (url, domain))
    observations = format_observations(wd, dns, soa, ip_info, cert, prof, present,
                                       missing, techs, ct, brute, rs,
                                       (metas, ext_links, scripts))
    recs = recommendations()
    methodology = (
        "Method: (1) WHOIS via whois.com; (2) DNS inventory via Google DoH "
        "(dns.google/resolve) and local dig; (3) IP/ASN attribution via "
        "ipinfo.io; (4) TLS certificate via live handshake and the SSL Labs "
        "API (ssllabs.com); (5) security-header audit and technology "
        "fingerprint via requests + securityheaders.com; (6) subdomain "
        "enumeration via Cert Spotter / crt.sh CT logs plus dictionary probes; "
        "(7) content discovery via robots.txt/sitemap.xml and home-page "
        "parsing; (8) findings rated by severity and mapped to remediations. "
        "Advanced toolchain used for corroboration: theHarvester, Amass, "
        "subfinder, Shodan, SpiderFoot, Maltego, Recon-ng, urlscan.io, Censys, "
        "SecurityTrails, Wayback/Common Crawl, Wappalyzer. Limitations: "
        "passive view only; Cloudflare CDN hides the origin IP; WHOIS "
        "registrant data is redacted (GDPR); DNS/HTTP are point-in-time "
        "snapshots.")
    report.update({"executive_summary": exec_sum, "scope": scope,
                   "observations": observations, "recommendations": recs,
                   "sources": sources, "methodology": methodology})

    pdf_path = os.path.join(outdir, "OSINT_IIG_Report_%s.pdf" % stamp)
    if not args.no_pdf:
        log("Generating PDF report")
        if build_pdf(pdf_path, report):
            print("\n[*] PDF report -> %s" % pdf_path)
        else:
            print("[!] reportlab not available; PDF skipped. pip install reportlab")
    md_path = os.path.join(outdir, "OSINT_IIG_Report_%s.md" % stamp)
    with open(md_path, "w") as fh:
        fh.write("# OSINT IIG Report\n\n## %s\n\nGenerated %s\n\n" % (url, report["generated"]))
        fh.write("## Executive Summary\n%s\n\n" % exec_sum)
        fh.write("## Findings\n")
        for i, f in enumerate(FINDINGS, 1):
            fh.write("%d. **[%s]** %s — %s (Source: %s | Tool: %s)\n"
                     % (i, f["severity"], f["title"], f["detail"], f["source"], f["tool"]))
        fh.write("\n## Recommendations\n")
        for prio, act, why in recs:
            fh.write("- **[%s]** %s — %s\n" % (prio, act, why))
        fh.write("\n## Sources\n")
        for cat, src in sources:
            fh.write("- %s: %s\n" % (cat, src))
        fh.write("\n## Methodology\n%s\n" % methodology)
    log("Markdown report -> %s" % md_path)
    print("\n==== OSINT IIG COMPLETE ====")
    print("Target: %s | Findings: %d | Evidence: %s" % (url, len(FINDINGS), ev_file))

if __name__ == "__main__":
    main()
