---
name: red-team-recon
description: >
  Automated network reconnaissance and vulnerability assessment skill for authorized red team operations.
  Trigger this skill whenever the user provides an IP address, domain name, or URL and asks for
  a security scan, port scan, vulnerability assessment, recon, enumeration, or penetration testing
  recon phase. Also trigger when the user says things like "scan this target", "check for open ports",
  "find vulnerabilities on", "nmap scan", "service discovery", or "what's running on this host".
  This skill covers the full recon-to-CVE pipeline: TCP/UDP port scanning → service/version detection →
  internet CVE lookup → structured vulnerability report table.
  ALWAYS use this skill when any scanning or host enumeration task is requested, even if the user
  doesn't explicitly mention nmap or CVEs.
compatibility:
  tools:
    - bash (nmap must be installed on the system)
    - web_search (for CVE/vulnerability lookups)
  requirements:
    - nmap >= 7.80
    - Python 3.x (for report formatting, optional)
    - Authorized access to the target — operator must confirm scope before running
---

# Red Team Recon Skill

A structured, repeatable recon workflow for authorized penetration testing and red team engagements.
Covers full-scope port scanning, service fingerprinting, and CVE research, culminating in a clean
markdown table report.

---

## ⚠️ Authorization Gate (ALWAYS RUN FIRST)

Before executing **any** scan, explicitly confirm:

```
"Do you confirm you have written authorization to scan [TARGET]?
Unauthorized scanning may be illegal. Type YES to proceed."
```

If the user does not confirm, **stop** and explain why. Never skip this step.

---

## Workflow Overview

```
INPUT: IP / Domain / URL
        │
        ▼
  [1] Resolve & Validate Target
        │
        ▼
  [2] Full TCP Port Scan (all 65535 ports)
        │
        ▼
  [3] UDP Top-1000 Port Scan
        │
        ▼
  [4] Service & Version Detection on Open Ports (TCP + UDP)
        │
        ▼
  [5] CVE / Vulnerability Research (web search per service/version)
        │
        ▼
  [6] Generate Structured Report Table
```

---

## Step 1 — Resolve & Validate Target

Extract and normalize the target from whatever the user provides:

| Input Type | Example | Normalize To |
|---|---|---|
| IP address | `192.168.1.10` | Use as-is |
| Domain | `example.com` | Use as-is (nmap resolves) |
| URL | `https://example.com/path` | Strip to `example.com` |

Set `TARGET=<normalized value>` for all subsequent commands.

---

## Step 2 — Full TCP Port Scan

Scan all 65,535 TCP ports with SYN scan (fast, stealthy).

```bash
nmap -sS -p- --open -T4 --min-rate 1000 -oN /tmp/tcp_scan.txt $TARGET
```

**Flags explained:**
- `-sS` — SYN (stealth) scan
- `-p-` — All 65535 ports
- `--open` — Only show open ports
- `-T4` — Aggressive timing (fast)
- `--min-rate 1000` — Minimum 1000 packets/sec
- `-oN` — Save normal output

Parse open TCP ports into a list: `TCP_OPEN_PORTS` (comma-separated, e.g. `22,80,443,8080`).

---

## Step 3 — UDP Top-1000 Port Scan

```bash
nmap -sU --top-ports 1000 --open -T4 -oN /tmp/udp_scan.txt $TARGET
```

**Flags explained:**
- `-sU` — UDP scan (requires root/sudo)
- `--top-ports 1000` — Scan the 1000 most common UDP ports
- `--open` — Only show open/open|filtered

> Note: UDP scans are slower; `open|filtered` means the port may be open but unresponsive.
> Treat `open|filtered` as potentially open for service detection.

Parse open UDP ports into `UDP_OPEN_PORTS`.

---

## Step 4 — Service & Version Detection

Run service/version detection **only on open ports** (both TCP and UDP) to reduce scan time.

**TCP Service Detection:**
```bash
nmap -sV -sC -p $TCP_OPEN_PORTS -oN /tmp/tcp_services.txt $TARGET
```

**UDP Service Detection (if UDP_OPEN_PORTS is non-empty):**
```bash
nmap -sU -sV -p $UDP_OPEN_PORTS -oN /tmp/udp_services.txt $TARGET
```

**Flags explained:**
- `-sV` — Service/version detection
- `-sC` — Default NSE scripts (banner grab, auth checks, etc.)

Extract from output:
- Port number
- Protocol (tcp/udp)
- State (open / open|filtered)
- Service name (e.g. `ssh`, `http`, `ftp`)
- Product & version (e.g. `OpenSSH 7.4`, `Apache httpd 2.4.29`)

---

## Step 5 — CVE & Vulnerability Research

For **each discovered service + version**, perform a web search to find known CVEs and exploits.

### Search Strategy

Use `web_search` with queries like:
- `"OpenSSH 7.4 CVE exploit"`
- `"Apache 2.4.29 vulnerability 2023"`
- `"vsftpd 2.3.4 exploit"`
- `"<service> <version> site:nvd.nist.gov"`

### For each service, collect:
- CVE ID (e.g. `CVE-2023-38408`)
- CVSS Score (Critical/High/Medium/Low)
- Brief description of the vulnerability
- Whether a public exploit/PoC exists (check ExploitDB, GitHub, Metasploit)
- Recommended remediation

### CVSS Severity Reference:
| CVSS Score | Severity |
|---|---|
| 9.0 – 10.0 | 🔴 Critical |
| 7.0 – 8.9 | 🟠 High |
| 4.0 – 6.9 | 🟡 Medium |
| 0.1 – 3.9 | 🟢 Low |
| N/A | ⚪ Informational |

---

## Step 6 — Generate Report

Output a full structured markdown report with three tables.

---

### Report Template

```markdown
# 🔍 Recon Report — [TARGET]
**Scan Date:** [DATE]
**Assessor:** [Red Team Agent]
**Scope:** Authorized — confirmed by operator

---

## 📋 Summary

| Metric | Value |
|---|---|
| Target | [TARGET] |
| Open TCP Ports | [COUNT] |
| Open UDP Ports | [COUNT] |
| Services Identified | [COUNT] |
| Critical CVEs Found | [COUNT] |
| High CVEs Found | [COUNT] |

---

## 🔓 Open Ports

| Port | Protocol | State | Service | Product | Version |
|---|---|---|---|---|---|
| 22 | TCP | Open | ssh | OpenSSH | 7.4 |
| 80 | TCP | Open | http | Apache httpd | 2.4.29 |
| 161 | UDP | Open\|Filtered | snmp | Net-SNMP | 5.7.2 |

---

## 🛡️ Vulnerability Findings

| Port | Service | Version | CVE ID | CVSS | Severity | Description | Exploit Available | Fix / Mitigation |
|---|---|---|---|---|---|---|---|---|
| 22 | OpenSSH | 7.4 | CVE-2023-38408 | 9.8 | 🔴 Critical | Remote code execution via ssh-agent | ✅ Yes (PoC on GitHub) | Upgrade to OpenSSH 9.3p2+ |
| 80 | Apache | 2.4.29 | CVE-2021-41773 | 9.8 | 🔴 Critical | Path traversal & RCE via mod_cgi | ✅ Yes (Metasploit) | Upgrade to Apache 2.4.51+ |
| 161 | Net-SNMP | 5.7.2 | CVE-2022-44792 | 7.5 | 🟠 High | NULL pointer deref / DoS | ❌ No public exploit | Upgrade to Net-SNMP 5.9.4+ |

---

## 📌 Recommendations

1. **Immediately patch** all Critical and High severity findings.
2. Disable unused services (e.g. SNMP if not required).
3. Apply network-level firewall rules to restrict port exposure.
4. Enable IDS/IPS monitoring for exploitation attempts on flagged CVEs.

---

*Report generated by Red Team Recon Skill — for authorized use only.*
```

---

## Error Handling

| Scenario | Response |
|---|---|
| nmap not installed | Inform user: `nmap` must be installed. Provide install command for their OS. |
| Permission denied (UDP scan) | Re-run with `sudo`. Inform user elevated privileges are needed for UDP. |
| No open ports found | Report that the host may be firewalled or offline. Do not assume no services exist. |
| Service version not detected | Mark version as `Unknown` and search for generic service CVEs. |
| CVE search returns no results | Mark as `No known CVEs found at time of scan` — do not fabricate CVEs. |
| Target unreachable | Confirm target is correct and online; check DNS resolution with `nslookup $TARGET`. |

---

## Ethics & Legal Reminder

> This skill is for **authorized security assessments only**.
> Running scans against systems you do not own or have explicit written permission to test
> may violate computer fraud laws (e.g., CFAA in the US, Computer Misuse Act in the UK).
> Always obtain written scope approval before beginning any scan.
> The agent must refuse to proceed if authorization is not confirmed.
