# Phase 2: Scanning & Enumeration — Reference Guide

## Nmap Flag Reference

| Flag | Purpose | When to Use |
|------|---------|-------------|
| `-sS` | SYN scan (stealth) | Default for TCP; requires root |
| `-sT` | TCP connect scan | When no root/sudo |
| `-sU` | UDP scan | Always include; slow but critical |
| `-sV` | Version detection | After port discovery |
| `-sC` | Default scripts | Safe scripts for fingerprinting |
| `-O` | OS detection | Requires root |
| `-A` | Aggressive (OS+version+scripts+traceroute) | Use on specific hosts only |
| `-p-` | All 65535 ports | Full coverage; slow |
| `--top-ports N` | Top N common ports | Fast initial sweep |
| `-T0`–`-T5` | Timing (0=paranoid, 5=insane) | T3=normal, T4=aggressive |
| `--min-rate N` | Minimum packets/sec | Speed up slow scans |
| `-oA <base>` | Output all formats | Always use; saves .nmap/.gnmap/.xml |
| `--open` | Only show open ports | Cleaner output |
| `-Pn` | Skip host discovery | Use when ICMP is blocked |
| `-n` | No DNS resolution | Faster scanning |
| `--reason` | Show reason for port state | Useful for debugging |

## Recommended Scan Sequence

### Phase 2a — Host Discovery
```bash
# ICMP + TCP/UDP host discovery
nmap -sn -PE -PP -PS22,80,443,3389 -PA80,443 <network/CIDR>
# Save live hosts
nmap -sn <network/CIDR> | grep "Nmap scan report" | awk '{print $NF}' > live_hosts.txt
```

### Phase 2b — Fast Port Sweep
```bash
nmap -sS --top-ports 1000 -T4 -n -Pn --open -oA phase2_sweep -iL live_hosts.txt
```

### Phase 2c — Full Port Scan
```bash
# Run after sweep; only scan confirmed live hosts
nmap -sS -p- -T3 -n -Pn --open --min-rate 1000 -oA phase2_fullports -iL live_hosts.txt
```

### Phase 2d — Service Version + Scripts
```bash
# Extract open ports from previous scan
PORTS=$(grep "open" phase2_fullports.gnmap | grep -oP '\d+/open' | cut -d/ -f1 | sort -u | tr '\n' ',')
nmap -sV -sC -p$PORTS -T3 -Pn -oA phase2_services -iL live_hosts.txt
```

### Phase 2e — OS Detection
```bash
nmap -O --osscan-guess -p$PORTS -Pn -oA phase2_os -iL live_hosts.txt
```

### Phase 2f — UDP (Top 200)
```bash
nmap -sU --top-ports 200 -T3 --open -oA phase2_udp -iL live_hosts.txt
```

---

## Common Port / Service Matrix

| Port(s) | Service | Key Recon Commands |
|---------|---------|-------------------|
| 21 | FTP | `ftp <ip>` (anon login); `nmap --script ftp-anon,ftp-vuln*` |
| 22 | SSH | `ssh-audit <ip>`; banner grab version |
| 23 | Telnet | `nc <ip> 23`; check for unencrypted auth |
| 25/587 | SMTP | `nmap --script smtp-enum-users,smtp-open-relay` |
| 53 | DNS | `dig axfr @<ip> <domain>`; zone transfer |
| 80/443 | HTTP/S | `nikto`, `feroxbuster`, `whatweb` |
| 110/995 | POP3 | `nmap --script pop3-capabilities` |
| 139/445 | SMB | `enum4linux -a <ip>`; `smbclient -L //<ip>` |
| 161 | SNMP | `snmpwalk -v2c -c public <ip>`; `onesixtyone` |
| 389/636 | LDAP | `ldapsearch -x -H ldap://<ip>`; enum AD |
| 1433 | MSSQL | `nmap --script ms-sql-info,ms-sql-empty-password` |
| 3306 | MySQL | `nmap --script mysql-info,mysql-empty-password` |
| 3389 | RDP | `nmap --script rdp-enum-encryption`; screenshot |
| 5432 | PostgreSQL | `nmap --script pgsql-brute` (with wordlist) |
| 5900 | VNC | `nmap --script vnc-info,vnc-brute` |
| 6379 | Redis | `redis-cli -h <ip> ping`; check unauth access |
| 8080/8443 | Alt HTTP | Same as 80/443 |
| 27017 | MongoDB | `nmap --script mongodb-info`; check unauth |

---

## Service-Specific Enumeration

### SMB (139/445)
```bash
enum4linux -a <ip> 2>&1 | tee phase2_smb_enum.txt
smbclient -L //<ip>/ -N
nmap --script smb-enum-shares,smb-enum-users,smb-os-discovery -p 445 <ip>
crackmapexec smb <ip> --shares
```

### SNMP (161)
```bash
onesixtyone -c /usr/share/wordlists/snmp.txt <ip>
snmpwalk -v1 -c public <ip> .1
snmpwalk -v2c -c public <ip> system
```

### LDAP (389/636)
```bash
ldapsearch -x -H ldap://<ip> -b "" -s base
ldapsearch -x -H ldap://<ip> -b "dc=<domain>,dc=<tld>" "(objectClass=*)"
```

### DNS Zone Transfer
```bash
# Get nameservers
dig NS <domain>
# Attempt zone transfer against each NS
dig axfr <domain> @<nameserver>
host -l <domain> <nameserver>
```

---

## Output Parsing Tips

### Extract live hosts from nmap
```bash
grep "Up" phase2_sweep.gnmap | awk '{print $2}' > live_confirmed.txt
```

### Extract open ports
```bash
grep "open" phase2_services.gnmap | awk -F'\t' '{print $2}' 
```

### Parse nmap XML with python
```python
import xml.etree.ElementTree as ET
tree = ET.parse('phase2_services.xml')
for host in tree.findall('.//host'):
    addr = host.find('address').get('addr')
    for port in host.findall('.//port'):
        portid = port.get('portid')
        state = port.find('state').get('state')
        service = port.find('service')
        name = service.get('name') if service is not None else 'unknown'
        if state == 'open':
            print(f"{addr}:{portid} ({name})")
```
