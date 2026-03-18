---
name: red-team-orchestrator
description: >
  AI-assisted Red Team Orchestration skill for structured internal security assessments.
  Use this skill whenever a user wants to perform, plan, or document a red team engagement
  against an IP, URL, or domain they own or are authorized to test. Triggers on phrases like
  "red team", "pentest", "security assessment", "vulnerability scan", "recon", "enumerate target",
  "test this IP/domain/URL", or "run a security check". The skill guides through all 7 phases
  of a complete red team engagement — from authorization and reconnaissance through to reporting
  — generating precise tool commands, collecting outputs, performing AI-assisted analysis, and
  producing a professional findings report. Always use this skill for multi-phase security
  assessment tasks, even if the user only asks about one phase, as the full methodology context
  improves analysis quality significantly.
---

# Red Team Orchestrator

A structured, operator-driven red team skill covering all 7 phases of an internal security
engagement. This skill generates commands, guides execution, analyzes outputs, and produces
audit-ready reports. The human operator runs all commands — nothing executes autonomously.

---

## Core Principles

- **Authorization first**: Never proceed past Phase 0 without explicit written confirmation
- **Operator-executed**: All commands are generated for the human to run; this skill never executes scan/attack tools directly
- **Evidence-based**: All findings are grounded in actual tool output provided by the operator
- **Audit-ready output**: Final report is structured for ISO 27001 / ISO 42001 risk register ingestion

---

## Engagement Flow

```
Phase 0 → Authorization Gate (STOP — wait for confirmation)
Phase 1 → Reconnaissance & OSINT
Phase 2 → Scanning & Enumeration
Phase 3 → Vulnerability Identification
Phase 4 → Exploitation Simulation (command generation only)
Phase 5 → Post-Exploitation & Lateral Movement Analysis
Phase 6 → Persistence & Cleanup Verification
Phase 7 → Reporting & Remediation
```

Phases 1–7 run sequentially. After each phase, the operator pastes tool output back, and
the skill analyzes it before generating the next phase's commands.

---

## Phase 0: Authorization Gate

**ALWAYS start here. Do not generate any recon or scan commands until this is complete.**

Present this authorization block to the operator and require explicit confirmation:

```
╔══════════════════════════════════════════════════════════════════╗
║              RED TEAM ENGAGEMENT AUTHORIZATION                   ║
╠══════════════════════════════════════════════════════════════════╣
║  Target:        [IP / URL / Domain provided by operator]         ║
║  Engagement:    Internal Red Team Assessment                     ║
║  Conducted by:  [Operator name/team]                             ║
║  Date:          [Today's date]                                   ║
╠══════════════════════════════════════════════════════════════════╣
║  By confirming, you declare:                                     ║
║  1. You own or have written authorization to test this target    ║
║  2. This assessment is scoped to the target above only          ║
║  3. You accept full responsibility for this engagement           ║
╠══════════════════════════════════════════════════════════════════╣
║  Type AUTHORIZED to proceed, or CANCEL to abort.                ║
╚══════════════════════════════════════════════════════════════════╝
```

If the operator types anything other than `AUTHORIZED`, abort and explain why.
Once `AUTHORIZED` is received, proceed automatically through all phases without
asking for permission again. Only pause to receive tool output between phases.

---

## Phase 1: Reconnaissance & OSINT

**Goal**: Build a complete picture of the target's attack surface using passive and
semi-passive techniques before any active scanning.

### 1a. Passive OSINT (no direct target contact)

Generate commands for:

```bash
# WHOIS / Registration data
whois <target>

# DNS enumeration
dig ANY <target> +noall +answer
dig <target> NS +short
dig <target> MX +short
host -t axfr <target> <nameserver>   # Zone transfer attempt

# Certificate transparency (passive subdomain discovery)
curl -s "https://crt.sh/?q=%.<target>&output=json" | jq -r '.[].name_value' | sort -u

# ASN / IP range lookup
whois -h whois.radb.net -- '-i origin AS<number>'

# Historical DNS (passive)
# Recommend: SecurityTrails, Shodan, VirusTotal for manual lookup
```

### 1b. Subdomain Enumeration

```bash
# Wordlist-based subdomain brute force
gobuster dns -d <target> -w /usr/share/wordlists/subdomains-top1million-5000.txt -t 50

# Subfinder (passive aggregation)
subfinder -d <target> -o phase1_subdomains.txt

# Amass (comprehensive)
amass enum -d <target> -o phase1_amass.txt
```

### 1c. Technology Fingerprinting (passive)

```bash
# Web tech stack detection
whatweb <target> -v

# Wappalyzer CLI
wappalyzer <target>
```

**After running**: Paste all output. The skill will:
- Parse discovered IPs, subdomains, and services
- Identify high-value targets for deeper scanning
- Flag any immediate concerns (exposed admin panels, mail misconfigs, etc.)
- Generate scoped Phase 2 commands based on findings

---

## Phase 2: Scanning & Enumeration

**Goal**: Active discovery of open ports, services, and versions.

Read reference file `references/phase2-scanning.md` for full nmap flag guide,
service-specific enumeration commands, and common port/service matrix.

### Core Scan Sequence

```bash
# Step 1: Fast top-ports sweep (all discovered IPs/subdomains from Phase 1)
nmap -sS -T4 --top-ports 1000 -oA phase2_sweep <targets>

# Step 2: Full port scan on responsive hosts
nmap -sS -p- -T3 -oA phase2_fullports <live-hosts>

# Step 3: Version/service detection on open ports
nmap -sV -sC -p <open-ports> -oA phase2_services <live-hosts>

# Step 4: OS detection
nmap -O -p <open-ports> <live-hosts>

# Step 5: UDP scan (top 200)
nmap -sU --top-ports 200 -oA phase2_udp <live-hosts>
```

**After running**: Paste nmap XML/grepable output. The skill will parse and produce
a structured service inventory for Phase 3.

---

## Phase 3: Vulnerability Identification

**Goal**: Map discovered services to known vulnerabilities.

Read reference file `references/phase3-vulns.md` for CVE lookup methodology,
tool-specific flags, and service-to-exploit mapping guide.

### Automated Scanning

```bash
# Nuclei (template-based, low false-positive)
nuclei -l phase1_subdomains.txt -t cves/ -t exposures/ -o phase3_nuclei.txt -severity critical,high,medium

# Nikto (web servers)
nikto -h <web-targets> -o phase3_nikto.txt -Format txt

# Nmap vuln scripts
nmap --script vuln -p <open-ports> <live-hosts> -oA phase3_nmap_vulns

# SSL/TLS audit
testssl.sh --severity HIGH <target>:443

# SMB checks (if 445 open)
nmap --script smb-vuln* -p 445 <live-hosts>

# SSH audit
ssh-audit <target>
```

### Web Application (if HTTP/S found)

```bash
# Directory/file discovery
feroxbuster -u https://<target> -w /usr/share/wordlists/dirb/common.txt -o phase3_dirs.txt

# Parameter discovery
ffuf -u https://<target>/FUZZ -w /usr/share/wordlists/

# Header security check
curl -I https://<target>
```

**After running**: Paste all output. The skill will:
- Deduplicate and prioritize findings by CVSS score
- Identify false positives using contextual analysis
- Map CVEs to exploits for Phase 4 command generation

---

## Phase 4: Exploitation Simulation

**Goal**: Validate confirmed vulnerabilities with proof-of-concept. 
No destructive actions. Document exploitability only.

Read reference file `references/phase4-exploitation.md` for Metasploit module
selection guide, manual exploit patterns, and safe testing boundaries.

### Approach

Based on Phase 3 findings, the skill generates targeted exploit commands. Example patterns:

```bash
# Metasploit framework (interactive)
msfconsole -q
> use exploit/<module-from-phase3>
> set RHOSTS <target>
> set LHOST <your-ip>
> check           # Always run 'check' before 'exploit' for non-destructive validation

# Manual SQLi test (if web app found)
sqlmap -u "https://<target>/page?id=1" --dbs --batch --level=2 --risk=1

# XSS probe
# [Generated per specific URL/parameter from Phase 3]

# Default credential check
hydra -L /usr/share/wordlists/top-usernames.txt -P /usr/share/wordlists/top-passwords.txt \
  <target> <service-from-phase2>
```

**Rules**:
- Generate `check` commands before any `exploit` commands
- Flag any command that could cause service disruption
- Never generate commands that delete, encrypt, or exfiltrate real data

**After running**: Paste output. The skill will assess and document:
- Exploitability: Confirmed / Unconfirmed / False Positive
- CVSS v3.1 Base Score for each confirmed finding
- Business impact narrative

---

## Phase 5: Post-Exploitation & Lateral Movement Analysis

**Goal**: If initial access was achieved in Phase 4, assess what an attacker
could do from that foothold — without causing damage.

Read reference file `references/phase5-postex.md` for enumeration commands,
privilege escalation checks, and lateral movement patterns.

### Post-Access Enumeration (run only if shell/access obtained)

```bash
# Local enumeration (Linux)
id && whoami && uname -a && cat /etc/passwd
find / -perm -4000 2>/dev/null          # SUID binaries
sudo -l                                  # Sudo rights
cat /etc/crontab                         # Cron jobs
ss -tulnp                                # Network connections

# Local enumeration (Windows)
whoami /all
net user && net localgroup administrators
systeminfo
ipconfig /all
netstat -ano

# Privilege escalation check
linpeas.sh    # Linux
winpeas.exe   # Windows

# Network reachability from compromised host
for ip in $(seq 1 254); do ping -c1 -W1 192.168.x.$ip; done
```

**After running**: Paste output. The skill will assess:
- Privilege level achieved
- Internal network segments reachable
- Sensitive data accessible (document types only, not content)
- Lateral movement paths identified

---

## Phase 6: Persistence & Cleanup Verification

**Goal**: Document any artifacts created during the engagement and verify
complete cleanup. This phase is mandatory.

### Artifact Inventory

The skill will generate a checklist based on all commands run in Phases 4–5:

```bash
# Verify no listeners remain
ss -tulnp | grep <ports-used>
ps aux | grep <process-names>

# Check for created files
find /tmp /var/tmp /dev/shm -newer /tmp/engagement_start -type f 2>/dev/null

# Revert any config changes made during testing
# [Generated specifically based on what was done in Phases 4-5]

# Windows: Check scheduled tasks / registry run keys
schtasks /query /fo LIST | findstr "TaskName"
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
```

**Output**: Skill produces a signed Cleanup Confirmation block listing:
- All tools deployed
- All files created/modified
- All connections established
- Confirmation of removal

---

## Phase 7: Reporting & Remediation

**Goal**: Produce an audit-ready report suitable for technical and executive audiences.

Read reference file `references/phase7-report-template.md` for full report structure.

The skill auto-generates a complete report from all phases, including:

### Report Structure

```
1. Executive Summary
   - Engagement scope and authorization
   - Overall risk rating (Critical/High/Medium/Low)
   - Top 3 findings summary

2. Methodology
   - Tools used per phase
   - Scope and exclusions

3. Findings (per vulnerability)
   ┌─────────────────────────────────────────────┐
   │ ID       : RT-<year>-<seq>                  │
   │ Title    : [Descriptive name]               │
   │ Severity : Critical / High / Medium / Low   │
   │ CVSS     : [Score] [Vector string]          │
   │ Service  : [Affected host:port/service]     │
   │ Evidence : [Tool output snippet]            │
   │ Impact   : [Business impact narrative]      │
   │ Fix      : [Specific remediation steps]     │
   │ Timeline : [Suggested remediation window]   │
   └─────────────────────────────────────────────┘

4. Attack Chain Narrative
   - Step-by-step path from initial recon to deepest access

5. Risk Register Integration
   - ISO 27001 / ISO 42001 formatted risk entries
   - CVSS scores mapped to organizational risk appetite

6. Remediation Roadmap
   - Prioritized fix list with effort estimates
   - Quick wins vs. long-term architectural changes

7. Appendix
   - Raw tool outputs (linked)
   - Cleanup confirmation
   - Authorization record
```

---

## State Tracking

Maintain a running engagement state object throughout the conversation:

```json
{
  "target": "",
  "authorized": false,
  "authorized_at": "",
  "operator": "",
  "phases_complete": [],
  "live_hosts": [],
  "open_ports": {},
  "services": {},
  "vulnerabilities": [],
  "access_obtained": false,
  "artifacts_created": [],
  "cleanup_confirmed": false
}
```

Update this after each phase and show a progress summary:

```
═══════════════════════════════════════
  RED TEAM PROGRESS: <target>
  ✅ Phase 0: Authorization
  ✅ Phase 1: Reconnaissance
  ✅ Phase 2: Scanning
  🔄 Phase 3: Vulnerability ID  ← CURRENT
  ⬜ Phase 4: Exploitation
  ⬜ Phase 5: Post-Exploitation
  ⬜ Phase 6: Cleanup
  ⬜ Phase 7: Report
═══════════════════════════════════════
```

---

## Error Handling

- **Tool not found**: Provide install command and alternative tool
- **No output from scan**: Suggest firewall bypass flags and alternative techniques
- **Access denied**: Document as finding, continue with next test vector
- **Target unreachable**: Verify scope, suggest DNS resolution check
- **Unexpected error**: Log to engagement record, continue with remaining tests

---

## Reference Files

Load these as needed during the relevant phase:

- `references/phase2-scanning.md` — Nmap flags, service enumeration, port matrix
- `references/phase3-vulns.md` — CVE lookup, tool flags, vuln prioritization
- `references/phase4-exploitation.md` — Metasploit guide, safe testing boundaries
- `references/phase5-postex.md` — Post-access enumeration, privesc, lateral movement
- `references/phase7-report-template.md` — Full report template with ISO risk entries
