# Phase 3: Vulnerability Identification — Reference Guide

## Vulnerability Prioritization Framework

### CVSS v3.1 Severity Bands
| Score | Severity | Response SLA |
|-------|----------|-------------|
| 9.0–10.0 | Critical | Immediate (24h) |
| 7.0–8.9 | High | 7 days |
| 4.0–6.9 | Medium | 30 days |
| 0.1–3.9 | Low | 90 days |
| 0.0 | Informational | Next cycle |

---

## Tool Command Reference

### Nuclei (Primary Web/Network Scanner)
```bash
# Update templates first
nuclei -update-templates

# Full scan against target list
nuclei -l live_hosts.txt \
  -t cves/ \
  -t exposures/ \
  -t misconfiguration/ \
  -t default-logins/ \
  -severity critical,high,medium \
  -o phase3_nuclei.txt \
  -stats \
  -rate-limit 50

# Web-only scan
nuclei -l web_targets.txt \
  -t technologies/ \
  -t vulnerabilities/ \
  -t exposed-panels/ \
  -o phase3_nuclei_web.txt

# Parse JSON output for structured analysis
nuclei -l live_hosts.txt -t cves/ -json -o phase3_nuclei.json
```

### Nikto (Web Server Audit)
```bash
# Basic scan
nikto -h <target> -o phase3_nikto.txt -Format txt

# With SSL
nikto -h <target> -ssl -o phase3_nikto_ssl.txt

# Tuning options (specific check categories)
# -T 1 = interesting files, 2 = misconfiguration, 4 = XSS, 6 = DoS (avoid), 8 = code disclosure
nikto -h <target> -T 12458 -o phase3_nikto_tuned.txt

# Multiple hosts
nikto -h web_targets.txt -o phase3_nikto_multi.txt
```

### Nmap Vuln Scripts
```bash
# All vuln category scripts
nmap --script vuln -p <ports> <targets> -oA phase3_nmap_vuln

# Specific high-value scripts
nmap --script \
  http-shellshock,\
  http-sql-injection,\
  http-csrf,\
  http-dombased-xss,\
  http-stored-xss,\
  http-fileupload-exploiter \
  -p 80,443,8080 <web-targets>

# SMB specific
nmap --script smb-vuln-ms17-010,smb-vuln-ms08-067,smb-vuln-cve-2020-0796 -p 445 <targets>

# SSL/TLS
nmap --script ssl-heartbleed,ssl-poodle,ssl-ccs-injection -p 443,8443 <targets>
```

### testssl.sh (TLS/SSL Deep Audit)
```bash
# Full audit
testssl.sh --severity HIGH --color 0 <target>:443 | tee phase3_tls.txt

# JSON output
testssl.sh --jsonfile phase3_tls.json <target>:443

# Check specific items
testssl.sh --protocols --ciphers --headers --vulnerable <target>:443
```

### Web Application Scanning

#### Directory Discovery
```bash
# Feroxbuster (fast, recursive)
feroxbuster \
  -u https://<target> \
  -w /usr/share/wordlists/dirb/common.txt \
  -x php,asp,aspx,jsp,html,txt,bak \
  -r \
  -k \
  -o phase3_dirs.txt \
  -t 50

# Gobuster
gobuster dir \
  -u https://<target> \
  -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt \
  -x .php,.html,.txt,.bak \
  -o phase3_gobuster.txt

# FFUF (parameter fuzzing)
ffuf -u https://<target>/FUZZ \
  -w /usr/share/wordlists/dirb/common.txt \
  -mc 200,301,302,403 \
  -o phase3_ffuf.json \
  -of json
```

#### Header Security Check
```bash
# Check security headers
curl -sI https://<target> | grep -iE \
  "strict-transport|content-security|x-frame|x-content-type|referrer|permissions"

# Automated header check
shcheck.py -t <target>
```

#### JavaScript Analysis
```bash
# Extract JS files and endpoints
getJS --url https://<target> --output phase3_js.txt
# Review for API keys, endpoints, hardcoded creds
cat phase3_js.txt | xargs -I{} curl -s {} | grep -oE '"[A-Za-z0-9_-]{20,}"'
```

---

## CVE Lookup Methodology

### From Service Version (Phase 2 output)
```bash
# searchsploit (local exploit-db)
searchsploit "<service> <version>"
searchsploit --id "<service> <version>"   # Just IDs for scripting

# CVE lookup by CPE
# Format: cpe:/a:<vendor>:<product>:<version>
# Use: https://nvd.nist.gov/products/cpe/search
```

### From Nuclei/Nmap findings
1. Take CVE ID from tool output
2. Look up at: `https://nvd.nist.gov/vuln/detail/<CVE-ID>`
3. Check for public PoC: `https://github.com/search?q=<CVE-ID>`
4. Check exploit availability: `searchsploit <CVE-ID>`

---

## False Positive Identification

Common false positives to verify manually:

| Tool | Common FP | Verification |
|------|-----------|-------------|
| Nikto | "Server leaks inodes via ETags" | Check if actually exploitable |
| Nikto | "Uncommon header 'X-...' found" | Usually informational only |
| Nmap vulns | SSL/TLS issues | Always verify with testssl.sh |
| Nuclei | Default login templates | Manually attempt credentials |
| Nuclei | "Exposed panel" | Verify accessibility and auth state |
| Any | Version-based CVEs | Verify patch level; vendor may have backported fix |

### Verification Approach
1. **Rerun the specific check** with verbose output
2. **Manual probe**: `curl -v` the endpoint in question
3. **Check patch level**: Many distros backport fixes without changing version strings
4. **Contextual analysis**: Is the service even reachable externally?

---

## Vulnerability Deduplication

When combining outputs from multiple tools:

```python
# Dedupe script concept
vulns = {}
for finding in all_findings:
    key = f"{finding.host}:{finding.port}:{finding.cve_or_title}"
    if key not in vulns:
        vulns[key] = finding
    else:
        # Merge tool sources for same finding
        vulns[key].sources.append(finding.tool)
```

Priority order for severity: nuclei CVE > nmap vuln > nikto > manual

---

## Service-to-Known-Vuln Quick Reference

| Service/Version Pattern | Common CVEs to Check |
|------------------------|---------------------|
| Apache 2.4.x | CVE-2021-41773, CVE-2021-42013 (path traversal) |
| Apache Struts | CVE-2017-5638 (RCE) |
| OpenSSH < 7.7 | CVE-2018-15919 (user enum) |
| Heartbleed | CVE-2014-0160 (OpenSSL ≤ 1.0.1f) |
| SMBv1 | CVE-2017-0144 (EternalBlue/MS17-010) |
| Log4j | CVE-2021-44228 (Log4Shell) |
| Spring Framework | CVE-2022-22965 (Spring4Shell) |
| ProxyLogon (Exchange) | CVE-2021-26855 |
| PrintNightmare | CVE-2021-1675, CVE-2021-34527 |
| Confluence | CVE-2022-26134 (RCE) |
| Redis (unauth) | No CVE — misconfiguration |
| MongoDB (unauth) | No CVE — misconfiguration |
