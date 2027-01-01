---
name: network-ids-nsm-zeek-suricata
description: Network IDS/NSM with Zeek and Suricata — Suricata rules, Zeek scripting, JA4 fingerprinting, NDR beacon hunting, PCAP analysis
category: security
risk: safe
source: custom
source_type: original
date_added: "2026-12-31"
license: MIT
license_source: ""
compatibility:
  - antigravity
  - godot-prompter
metadata:
  author: "Blue Team SOC Track"
  version: "1.0.0"
  track: "blue-team-soc"
  prerequisites:
    - "Network TAP/SPAN access for traffic mirroring"
    - "Zeek/Suricata sensors deployed (physical/virtual)"
    - "Log aggregation (Elastic, Splunk, Kafka, Sentinel)"
    - "Rule management workflow (Git, CI/CD)"
  related_skills:
    - "siem-engineering-sentinel-splunk-chronicle"
    - "detection-as-code-sigma-soar"
    - "edr-endpoint-telemetry-engineering"
    - "network-telemetry-pcap-diagnostics"
    - "enterprise-dfir-windows-cloud-linux"
  tags:
    - "Network IDS"
    - "NSM"
    - "Zeek"
    - "Suricata"
    - "JA4"
    - "NDR"
    - "Beacon Hunting"
    - "PCAP Analysis"
    - "Suricata Rules"
    - "Zeek Scripting"
---

## When to Use

Use this skill when you need to:
- Deploy and operate Zeek (network security monitor) for protocol analysis
- Deploy and operate Suricata (network IDS/IPS) for signature-based detection
- Write and manage Suricata rules (Emerging Threats, custom)
- Develop Zeek scripts for protocol parsing, anomaly detection, file extraction
- Implement JA4/JA4S/JA4H fingerprinting for TLS/client identification
- Hunt for beaconing/C2 traffic (periodicity, jitter, domain analysis)
- Perform PCAP analysis for incident response
- Integrate network telemetry with SIEM and detection pipelines

**Do NOT use for:**
- Firewall rule management (see `enterprise-ngfw-engineering`)
- Network performance monitoring (see `network-telemetry-pcap-diagnostics`)
- Cloud network monitoring only (see `sdwan-sase-architecture`)

---

## Prerequisites

### Access & Authorization
- **MUST HAVE** Network TAP/SPAN/ERSPAN access for traffic visibility
- **MUST HAVE** Sensor deployment capability (Linux servers, VMs, appliances)
- **MUST HAVE** Log aggregation pipeline (Kafka, Elastic, Splunk, Sentinel)
- **MUST NOT** deploy sensors without capacity planning (CPU, RAM, Disk, Network)
- **MUST NOT** enable IPS mode without extensive tuning and approval

### Technical Baseline
- **Zeek**: Event engine, Scripting (Zeek/ZeekScript), Protocols (HTTP, DNS, SSL, SSH, SMB, Kerberos, etc.), File extraction, Notice framework, Package manager (zkg)
- **Suricata**: Multi-threaded, Rules (Emerging Threats, ET Pro, custom), Lua scripting, Eve JSON output, IPS mode (NFQ, AF_PACKET), Hyperscan
- **JA4**: TLS Client Fingerprinting (JA4), Server Fingerprinting (JA4S), HTTP Fingerprinting (JA4H)
- **NDR**: Network Detection and Response, Beacon analysis, Flow analysis, ML-based anomalies
- **PCAP**: tcpdump, tshark, Zeek PCAP reading, Suricata PCAP mode

### Tooling
- **Zeek**: zeek, zeekctl, zkg, zeek-cut, zeek-json, zeek-awk
- **Suricata**: suricata, suricata-update, suricata-verify, scirius (rule management)
- **JA4**: ja4 (Go), ja4.py (Python), Zeek JA4 package, Suricata JA4 keywords
- **Analysis**: tshark, Wireshark, Arkime (Moloch), NetworkMiner, Brim
- **Management**: Ansible, Docker, Kubernetes (Zeek/Suricata operators)
- **Sigma**: Network rule conversion (Zeek/Suricata output)

---

## Core Content

### 1. Zeek Deployment & Configuration

```bash
# Zeek Installation (Ubuntu/RHEL)
# Ubuntu
echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /" | tee /etc/apt/sources.list.d/security:zeek.list
wget -qO- https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/Release.key | apt-key add -
apt update && apt install zeek

# RHEL
dnf install https://download.opensuse.org/repositories/security:/zeek/Rocky_9/security:zeek.repo
dnf install zeek
```

```bash
# Zeek Node Configuration (/opt/zeek/etc/node.cfg)
[manager]
type=manager
host=localhost

[logger]
type=logger
host=localhost

[proxy-1]
type=proxy
host=localhost

[worker-1]
type=worker
host=localhost
interface=eth1  # Mirror interface
lb_method=af_packet
pin_cpus=0,1,2,3

[worker-2]
type=worker
host=localhost
interface=eth2
lb_method=af_packet
pin_cpus=4,5,6,7
```

```zeek
# Zeek Local Site Policy (/opt/zeek/share/zeek/site/local.zeek)
@load base/frameworks/notice
@load base/frameworks/sumstats
@load base/protocols/http
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/ssh
@load base/protocols/smb
@load base/protocols/kerberos
@load base/files/hash
@load base/files/extract

# JA4 Fingerprinting
@load packages/ja4

# Custom Scripts
@load local/scripts/suspicious-http
@load local/scripts/beacon-detection
@load local/scripts/file-extraction
@load local/scripts/c2-detection

# Network Variables
redef Site::local_nets = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 };
redef Site::private_address_space = Site::local_nets;

# Log Rotation
redef Log::default_rotation_interval = 1hr;
redef Log::default_rotation_postprocessor_cmd = "/opt/zeek/bin/zeek-rotate-postprocessor";

# File Extraction
redef FileExtract::default_limit = 100MB;
redef FileExtract::prefix = "/nsm/extracted/";
```

### 2. Zeek Custom Scripts

```zeek
# local/scripts/suspicious-http.zeek
module SuspiciousHTTP;

export {
    redef enum Notice::Type += {
        Suspicious_User_Agent,
        Suspicious_URI,
        Data_Exfiltration,
        Web_Shell_Activity
    };
}

event http_message(c: connection, is_orig: bool, msg: http_message) {
    # Suspicious User Agents
    if (msg$header["user-agent"]) {
        local ua = msg$header["user-agent"];
        if (ua =~ /sqlmap|nmap|nikto|dirb|gobuster|w3af|burp|acunetix|nessus|openvas/i) {
            NOTICE([$note=Suspicious_User_Agent, $msg=fmt("Suspicious UA: %s", ua), $src=c$id$orig_h, $dst=c$id$resp_h, $conn=c]);
        }
    }
    
    # Suspicious URIs (Web Shells, Exploits)
    if (c$http$uri =~ /(cmd|shell|exec|eval|system|passthru|base64_decode|assert|preg_replace)\.php/i) {
        NOTICE([$note=Web_Shell_Activity, $msg=fmt("Possible web shell: %s", c$http$uri), $src=c$id$orig_h, $dst=c$id$resp_h, $conn=c]);
    }
    
    # Large POST (Data Exfil)
    if (is_orig && msg$method == "POST" && c$http$request_body_len > 10MB) {
        NOTICE([$note=Data_Exfiltration, $msg=fmt("Large POST: %d bytes", c$http$request_body_len), $src=c$id$orig_h, $dst=c$id$resp_h, $conn=c]);
    }
}

# local/scripts/beacon-detection.zeek
module BeaconDetection;

export {
    redef enum Notice::Type += { Beaconing_Detected };
    global beacon_threshold: count = 10;  // Minimum connections
    global beacon_interval_min: interval = 30sec;
    global beacon_interval_max: interval = 3600sec;
    global beacon_jitter_max: double = 0.3;  // 30% jitter
}

event connection_state_remove(c: connection) {
    if (c$conn_state == "SF" && c$duration > beacon_interval_min && c$duration < beacon_interval_max) {
        # Track periodic connections per src/dst pair
        # This is simplified; production uses sumstats framework
        if (c$orig_pkts > beacon_threshold && c$resp_pkts > beacon_threshold) {
            local interval = c$duration / c$orig_pkts;
            local jitter = calculate_jitter(c);  # Custom function
            if (jitter < beacon_jitter_max) {
                NOTICE([$note=Beaconing_Detected, $msg=fmt("Possible beacon: %s -> %s every %s (jitter: %.2f%%)", c$id$orig_h, c$id$resp_h, interval, jitter*100), $src=c$id$orig_h, $dst=c$id$resp_h, $conn=c]);
            }
        }
    }
}

# local/scripts/file-extraction.zeek
module FileExtraction;

redef FileExtract::default_limit = 50MB;

event file_new(f: fa_file) {
    # Extract executables, scripts, archives
    if (f$info$mime_type =~ /^application\/(x-executable|x-sh|x-msdownload|zip|gzip|x-rar)/) {
        Files::add_extract(f, Files::ANALYZE_EXTRACT);
    }
}

event file_hash(f: fa_file, kind: string, hash: string) {
    if (kind == "sha256") {
        # Check against threat intel (local cache or API)
        if (ThreatIntel::check_hash(hash)) {
            NOTICE([$note=File_Hash_Match, $msg=fmt("Malicious file hash: %s", hash), $src=f$source, $conn=f$conn]);
        }
    }
}
```

### 3. Suricata Rules & Configuration

```yaml
# suricata.yaml (Key Sections)
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7]"
    EXTERNAL_NET: "!$HOME_NET"
  port-groups:
    HTTP_PORTS: "80,8080,8000,8081,8443"
    HTTPS_PORTS: "443,8443"
    SHELLCODE_PORTS: "!80,!443,!8080,!8443"

default-rule-path: /etc/suricata/rules
rule-files:
  - suricata.rules
  - /etc/suricata/rules/etpro/*.rules
  - /etc/suricata/rules/custom/*.rules

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: /var/log/suricata/eve.json
      types:
        - alert:
            payload: yes
            payload-buffer-size: 4kb
            payload-printable: yes
        - http:
            extended: yes
        - dns:
            query: yes
            answer: yes
        - tls:
            extended: yes
        - ssh:
        - smb:
        - files:
            force-magic: no
        - smtp:
        - flow:
        - netflow:
        - stats:
            totals: yes
            threads: yes
        - metadata:

threading:
  set-cpu-affinity: yes
  cpu-affinity:
    - management-cpu-set:
        cpu: [0]
    - receive-cpu-set:
        cpu: [1,2,3,4]
    - worker-cpu-set:
        cpu: [5,6,7,8,9,10,11,12,13,14,15]
  detect-thread-ratio: 1.5

app-layer:
  protocols:
    tls:
      enabled: yes
      ja4-fingerprints: yes
    http:
      enabled: yes
    dns:
      enabled: yes
    ssh:
      enabled: yes
    smb:
      enabled: yes
```

```suricata
# Custom Rules (/etc/suricata/rules/custom/local.rules)
# Suspicious PowerShell Download Cradle
alert http $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (
    msg:"SUSPICIOUS PowerShell Download Cradle";
    flow:established,to_server;
    content:"User-Agent|3a|"; http_header;
    pcre:"/User-Agent:.*(PowerShell|WinHttp|Microsoft BITS)/i";
    content:"GET"; http_method;
    pcre:"/\/(download|downloadstring|invoke-expression|iex|net\.webclient)/i";
    metadata:mitre_attack T1059.001, mitre_attack T1105;
    classtype:trojan-activity;
    sid:1000001; rev:1;
)

# Beaconing Detection (Periodic HTTP)
alert http $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (
    msg:"BEACONING Periodic HTTP Callback";
    flow:established,to_server;
    threshold:type both, track by_src, count 10, seconds 300;
    metadata:mitre_attack T1071.001;
    classtype:trojan-activity;
    sid:1000002; rev:1;
)

# Suspicious TLS JA4 Fingerprint
alert tls $HOME_NET any -> $EXTERNAL_NET any (
    msg:"SUSPICIOUS TLS JA4 Fingerprint - Known C2";
    tls.ja4c; content:"t13d1510h2_abc123";  # Example malicious JA4
    metadata:mitre_attack T1071.001;
    classtype:bad-unknown;
    sid:1000003; rev:1;
)

# SMB Lateral Movement
alert smb $HOME_NET any -> $HOME_NET 445 (
    msg:"LATERAL MOVEMENT SMB Admin Share Access";
    smb.cmd; content:"Tree Connect AndX Request";
    pcre:"/IPC\$|ADMIN\$|C\$/i";
    threshold:type both, track by_src, count 5, seconds 60;
    metadata:mitre_attack T1021.002;
    classtype:attempted-admin;
    sid:1000004; rev:1;
)

# DNS Tunneling
alert dns $HOME_NET any -> any 53 (
    msg:"DNS TUNNELING High Entropy Subdomain";
    dns.query; pcre:"/^[a-z0-9]{20,}\./i";
    threshold:type both, track by_src, count 20, seconds 300;
    metadata:mitre_attack T1071.004;
    classtype:trojan-activity;
    sid:1000005; rev:1;
)
```

### 4. JA4 Fingerprinting Implementation

```bash
# Zeek JA4 Package Installation
zkg install zeek/ja4

# Suricata JA4 (Built-in 7.0+)
# Enable in suricata.yaml:
# app-layer.protocols.tls.ja4-fingerprints: yes

# JA4 Rule Example (Suricata)
alert tls any any -> any any (
    msg:"JA4 Malicious Fingerprint - Cobalt Strike";
    tls.ja4c; content:"t13d1510h2_abc123def456";
    metadata:mitre_attack T1071.001;
    sid:2000001; rev:1;
)

# Zeek JA4 Usage
@load packages/ja4

event zeek_init() {
    JA4::log_ja4 = T;
    JA4::log_ja4s = T;
    JA4::log_ja4h = T;
}

# JA4 Enrichment in SIEM (KQL Example)
let ja4_threat_intel = datatable(ja4:string, threat:string)
[
    "t13d1510h2_abc123", "Cobalt Strike",
    "t13d1510h2_def456", "Metasploit",
    "t13d1510h2_ghi789", "Sliver"
];
SecurityEvent
| where EventID == 4624
| join kind=inner (ja4_threat_intel) on ja4
| project TimeGenerated, Computer, ja4, threat
```

### 5. Beacon Hunting (Zeek + Suricata + SIEM)

```zeek
# Advanced Beacon Detection (Zeek SumStats)
module BeaconHunter;

export {
    global beacon_min_connections = 6;
    global beacon_max_interval = 3600sec;
    global beacon_min_interval = 30sec;
    global beacon_jitter_threshold = 0.2;
}

event zeek_init() {
    # SumStats for periodic connections
    SumStats::create([$name="beacon_http",
        $epoch=300sec,
        $key=connection$id$orig_h,
        $val=connection$id$resp_h,
        $threshold=5.0,
        $action=BeaconHunter::check_beacon
    ]);
    
    SumStats::create([$name="beacon_dns",
        $epoch=300sec,
        $key=connection$id$orig_h,
        $val=dns$query,
        $threshold=20.0,
        $action=BeaconHunter::check_dns_beacon
    ]);
}

function check_beacon(key: string, val: string, count: double, threshold: double) {
    if (count >= BeaconHunter::beacon_min_connections) {
        # Analyze timing for periodicity
        # This triggers a detailed analysis
        NOTICE([$note=Beaconing_HTTP, $src=key, $dst=val, $msg="Potential HTTP beacon"]);
    }
}
```

```kql
// SIEM Beacon Hunting Query (KQL)
let beacon_threshold = 6;
let interval_min = 30s;
let interval_max = 1h;
let jitter_max = 0.3;

let connections = 
    ZeekConn
    | where TimeGenerated > ago(4h)
    | where conn_state == "SF"
    | where duration > interval_min and duration < interval_max
    | summarize 
        connections = count(),
        avg_interval = avg(duration),
        stdev_interval = stdev(duration),
        first_seen = min(TimeGenerated),
        last_seen = max(TimeGenerated)
        by id_orig_h, id_resp_h, id_resp_p
    | where connections >= beacon_threshold
    | extend jitter = stdev_interval / avg_interval
    | where jitter < 0.3
    | extend duration_minutes = avg_interval / 1m
    | project id_orig_h, id_resp_h, id_resp_p, connections, duration_minutes, jitter, first_seen, last_seen
    | sort by connections desc;

connections
```

### 6. PCAP Analysis Workflow

```bash
# Zeek PCAP Processing
zeek -r capture.pcap local

# Output: conn.log, http.log, dns.log, ssl.log, files.log, notice.log, etc.

# Suricata PCAP Processing
suricata -r capture.pcap -l /tmp/suricata-output -k none

# Output: eve.json, fast.log, http.log, tls.log, files/

# Combined Analysis with tshark
# Extract HTTP objects
tshark -r capture.pcap --export-objects "http,/tmp/http_objects"

# Extract TLS certificates
tshark -r capture.pcap -Y "tls.handshake.certificate" -T fields -e tls.handshake.certificate

# Follow TCP Stream
tshark -r capture.pcap -z follow,tcp,ascii,0

# IO Graph
tshark -r capture.pcap -z io,stat,1,"COUNT(frame)frame","SUM(frame.len)frame.len"

# Expert Analysis
tshark -r capture.pcap -z expert
```

---

## Validation

### Sensor Health
1. **Capture Rate**: > 99% packets processed (Zeek `capture_loss`, Suricata `capture.kernel_packets`)
2. **Log Volume**: Expected logs/day per sensor
3. **Rule Performance**: Suricata rule profiling (`suricata --engine-analysis`)
4. **Zeek Load**: Worker CPU < 80%, memory stable

### Detection Quality
1. **Rule Coverage**: MITRE ATT&CK technique coverage for Network (T1071, T1021, T1048, T1071.004, etc.)
2. **FP Rate**: < 1% for custom rules
3. **True Positive Rate**: Validated via Atomic Red Team / Red Team exercises
4. **Latency**: Alert generation < 30 seconds from packet

### Operational
1. **Log Ingestion**: Zeek/Suricata logs in SIEM within 5 minutes
2. **Alert Enrichment**: JA4, GeoIP, Threat Intel auto-enriched
3. **PCAP Retention**: Hot 7 days, Warm 30 days, Cold 1 year
4. **Sensor Updates**: Rule updates deployed via CI/CD weekly

---

## Best Practices

1. **Zeek for Visibility, Suricata for Detection** — Complementary strengths
2. **JA4 Everywhere** — TLS fingerprinting on both platforms
3. **Rule Management** — Git, CI/CD, versioned, tested
4. **PCAP Retention** — Tiered (Hot/Warm/Cold) for IR
5. **Beacon Hunting** — Automated + manual (SumStats + SIEM queries)
6. **File Extraction** — Zeek for files, Suricata for metadata
7. **Enrichment at SIEM** — GeoIP, Threat Intel, CMDB at query time
8. **Sensor Redundancy** — Multiple vantage points (Core, DMZ, Cloud)

---

## Related Skills

- `siem-engineering-sentinel-splunk-chronicle` — SIEM ingestion, normalization
- `detection-as-code-sigma-soar` — Network rules in Sigma, SOAR response
- `edr-endpoint-telemetry-engineering` — Endpoint + Network correlation
- `network-telemetry-pcap-diagnostics` — Deep PCAP analysis
- `enterprise-dfir-windows-cloud-linux` — Network evidence in DFIR

---

## Limitations

- **Does not cover**: Cloud-native network monitoring (VPC Flow Logs, Mirroring)
- **Does not cover**: Encrypted traffic analysis without keys (JA4 only)
- **Does not cover**: Hardware appliances (vendor-specific)
- **Tool caveats**:
  - Zeek: Single-threaded workers; scale with more workers
  - Suricata: Hyperscan required for performance; rule order matters
  - JA4: Requires TLS 1.2+; not for TLS 1.0/1.1
  - PCAP: Storage costs; legal/privacy for full capture
- **Scale**: 10G+ sensors need AF_PACKET/DPDK, multiple workers

---

### Example

**Scenario**: Deploy Zeek + Suricata for East-West traffic monitoring in data center.

```bash
# 1. Network TAP Deployment
# TAP on aggregation switches (East-West)
# 2x 10G links per sensor (RX only)
# 4 sensors for HA (2 per rack)

# 2. Zeek Deployment
# 4 workers per sensor (pinned CPUs)
# Local scripts: suspicious-http, beacon-detection, file-extraction
# JA4 package enabled
# Logs → Kafka → SIEM

# 3. Suricata Deployment
# AF_PACKET mode, 8 worker threads
# Rules: ET Pro + Custom (local.rules)
# JA4 enabled
# Eve JSON → Kafka → SIEM

# 4. SIEM Integration
# Zeek: conn, http, dns, ssl, notice, files → ASIM NetworkSession
# Suricata: eve.json (alert, http, dns, tls, flow, files) → ASIM
# Enrichment: GeoIP, Threat Intel, CMDB

# 5. Detection Rules
# Suricata: Custom rules for org-specific threats
# Zeek: Beacon detection via SumStats
# SIEM: Cross-correlation (Zeek notice + Suricata alert + EDR)

# 6. Beacon Hunting
# Automated: Zeek SumStats + SIEM scheduled query
# Manual: Weekly hunt for low-and-slow beacons

# 7. Validation
# Atomic Red Team: T1071, T1021, T1048, T1572
# Red Team Exercise: Quarterly
# Metrics: Detection rate, FP rate, Latency
```