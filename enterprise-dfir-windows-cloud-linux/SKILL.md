---
name: enterprise-dfir-windows-cloud-linux
description: Enterprise DFIR — Windows (EVTX, KAPE, Hayabusa), Entra ID/M365/AWS forensics, ransomware recovery, timeline, IOC extraction, chain of custody (replaces digital-forensics)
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
    - "Forensic workstation (Linux/Windows) with tools installed"
    - "Evidence storage (write-blockers, encrypted drives, chain of custody forms)"
    - "Cloud access (Entra ID, M365, AWS, Azure, GCP) for cloud forensics"
    - "Legal/compliance authorization for forensic acquisition"
  related_skills:
    - "siem-engineering-sentinel-splunk-chronicle"
    - "detection-as-code-sigma-soar"
    - "edr-endpoint-telemetry-engineering"
    - "network-ids-nsm-zeek-suricata"
    - "cti-stix-misp-opencti"
    - "purple-team-adversary-emulation"
  tags:
    - "DFIR"
    - "Digital Forensics"
    - "Windows Forensics"
    - "Cloud Forensics"
    - "EVTX"
    - "KAPE"
    - "Hayabusa"
    - "Entra ID"
    - "M365"
    - "AWS Forensics"
    - "Ransomware Recovery"
    - "Chain of Custody"
---

## When to Use

Use this skill when you need to:
- Conduct Windows endpoint forensics (EVTX, Registry, File System, Memory)
- Use KAPE for targeted collection and Hayabusa for timeline analysis
- Perform cloud forensics (Entra ID, Microsoft 365, AWS, Azure, GCP)
- Investigate ransomware incidents (encryption analysis, recovery, attribution)
- Build forensic timelines (Plaso/log2timeline, manual)
- Extract IOCs (file hashes, IPs, domains, registry, mutex)
- Maintain chain of custody and evidence integrity
- Coordinate with legal, law enforcement, insurance

**Do NOT use for:**
- Basic log analysis (see `siem-engineering-sentinel-splunk-chronicle`)
- Malware reverse engineering (separate skill)
- Incident response coordination only (see `detection-as-code-sigma-soar` for SOAR)

---

## Prerequisites

### Access & Authorization
- **MUST HAVE** Written authorization (scope, systems, timeframe)
- **MUST HAVE** Forensic workstation with validated tools
- **MUST HAVE** Write-blockers, encrypted evidence drives, chain of custody forms
- **MUST HAVE** Cloud admin access for cloud forensics (Entra ID, M365, AWS)
- **MUST NOT** analyze original evidence — always work on forensic images
- **MUST NOT** modify evidence without documentation

### Technical Baseline
- **Windows Artifacts**: EVTX (Security, System, PowerShell, Sysmon), Registry (NTUSER.DAT, SAM, SYSTEM, SOFTWARE), Prefetch, LNK, Jump Lists, SRUM, Amcache, Shimcache, MFT, USN Journal, VSS
- **Tools**: KAPE (Kroll Artifact Parser and Extractor), Hayabusa, Eric Zimmerman tools (MFTECmd, EvtxECmd, RegistryExplorer, TimelineExplorer), Plaso/log2timeline, Volatility 3, Rekall
- **Memory**: WinPMEM, DumpIt, AVML, LiME (Linux), Volatility 3 plugins
- **Cloud**: Entra ID Sign-in/ Audit logs, M365 Unified Audit Log, AWS CloudTrail, GuardDuty, Azure Activity Log, GCP Audit Logs
- **Ransomware**: Encryption identification, Shadow Copy analysis, Backup validation, Decryptor availability (No More Ransom)
- **Chain of Custody**: Hash verification (SHA256), Evidence bags, Custody forms, Transfer logs

### Tooling
- **Collection**: KAPE (targeted), FTK Imager (full disk), Guymager (Linux), dd/ddrescue, WinPMEM (memory)
- **Analysis**: Hayabusa (EVTX timeline), TimelineExplorer, RegistryExplorer, MFTECmd, EvtxECmd, Plaso, Volatility 3
- **Cloud**: Azure CLI, PowerShell (MSOnline, ExchangeOnline, MgGraph), AWS CLI, Stratus Red Team (simulation)
- **Timeline**: Plaso/log2timeline, Timesketch, Hayabusa + TimelineExplorer
- **IOC**: YARA, IOC Editor, MISP, OpenCTI
- **Reporting**: Markdown, Jupyter Notebooks, Timesketch, custom templates

---

## Core Content

### 1. Windows Forensic Collection (KAPE)

```powershell
# KAPE Collection (Targeted, Fast)
# Download: https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kape

# Basic Collection (Live Response)
.\kape.exe --tsource C --tdest D:\Evidence\Collection_20261231 --target WindowsKape --module "!PowerShell" --vhdx

# Full Collection (Dead Box - Mounted Image)
.\kape.exe --tsource \\.\PhysicalDrive1 --tdest D:\Evidence\Image_Collection --target WindowsKape --module "!PowerShell"

# Custom Target (Specific Artifacts)
.\kape.exe --tsource C --tdest D:\Evidence\Custom --target "CustomTarget" --module "EventLogs,Registry,Prefetch,Amcache,SRUM,MFT,USNJournal,VSS"

# KAPE Target Definition (CustomTarget.kape)
# Targets: EventLogs, Registry, Prefetch, LNK, JumpLists, Amcache, Shimcache, SRUM, MFT, USNJournal, VSS, RecycleBin, BrowserHistory, PowerShellConsole
```

```yaml
# KAPE Module Example (EventLogs)
name: EventLogs
description: "Collect Windows Event Logs"
files:
  - source: "C:\Windows\System32\winevt\Logs\*.evtx"
    destination: "EventLogs\"
    recursive: true
  - source: "C:\Windows\System32\winevt\Logs\*.evtx"
    destination: "EventLogs\"
    recursive: true
    # VSS copies for deleted logs
    vss: true
```

### 2. Windows Forensic Analysis (Hayabusa + Timeline)

```bash
# Hayabusa - Fast EVTX Timeline & Threat Hunting
# Download: https://github.com/Yamato-Security/hayabusa

# Basic Timeline Generation
hayabusa.exe -d "D:\Evidence\EventLogs" -o "D:\Analysis\Timeline.csv" -t "D:\Analysis\Timeline.xlsx" --no-banner

# With Custom Rules
hayabusa.exe -d "D:\Evidence\EventLogs" -o "D:\Analysis" -r "https://github.com/Yamato-Security/hayabusa-rules/releases/latest/download/rules.zip" --rules-dir "D:\Rules"

# Sigma Rule Conversion
hayabusa.exe -d "D:\Evidence\EventLogs" -o "D:\Analysis" --sigma "D:\Sigma\rules\windows" --convert-sigma

# Output: Timeline.csv (CSV), Timeline.xlsx (Excel with pivots), Timeline.json (JSON)
```

```powershell
# Eric Zimmerman Tools (Manual Deep Dive)
# EvtxECmd - EVTX to CSV
.\EvtxECmd.exe -d "D:\Evidence\EventLogs" --csv "D:\Analysis\EVTX_CSV" --csvf "Security.csv"

# RegistryExplorer - GUI Registry Analysis
.\RegistryExplorer.exe

# MFTECmd - MFT Analysis
.\MFTECmd.exe -f "D:\Evidence\$MFT" --csv "D:\Analysis\MFT" --csvf "MFT.csv"

# TimelineExplorer - Unified Timeline View
.\TimelineExplorer.exe --csv "D:\Analysis\Timeline.csv"
```

### 3. Memory Forensics (Volatility 3)

```bash
# Memory Acquisition
# WinPMEM (Windows)
winpmem_mini_x64_rc2.exe D:\Evidence\Memory\mem.raw

# AVML (Linux)
./avml D:\Evidence\Memory\mem.lime

# Volatility 3 Analysis
# Python 3.8+, pip install volatility3

# Image Identification
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.info

# Process List
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.pslist

# Network Connections
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.netscan

# Command History (PowerShell, CMD)
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.cmdline

# Malware Detection (Malfind, Hollowfind)
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.malfind
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.hollowfind

# DLL List per Process
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.dlllist -p 1234

# Registry Hives
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.registry.hivelist
python3 vol.py -f D:\Evidence\Memory\mem.raw windows.registry.printkey -o "Microsoft\Windows\CurrentVersion\Run"
```

### 4. Cloud Forensics

#### Entra ID / Microsoft 365
```powershell
# Prerequisites: ExchangeOnlineManagement, MicrosoftGraph, AzureAD modules
Connect-ExchangeOnline -UserPrincipalName admin@domain.com
Connect-MgGraph -Scopes "AuditLog.Read.All", "Directory.Read.All"

# Entra ID Sign-in Logs (Last 30 days)
Get-MgAuditLogSignIn -Filter "createdDateTime ge 2026-12-01T00:00:00Z" -Top 10000 | Export-Csv "Entra_SignIns.csv"

# Entra ID Audit Logs
Get-MgAuditLogDirectoryAudit -Filter "activityDateTime ge 2026-12-01T00:00:00Z" -Top 10000 | Export-Csv "Entra_Audit.csv"

# M365 Unified Audit Log (Requires Audit.Log search permissions)
# Use Search-UnifiedAuditLog or Microsoft 365 Defender portal
Search-UnifiedAuditLog -StartDate "2026-12-01" -EndDate "2026-12-31" -ResultSize 50000 | Export-Csv "M365_Audit.csv"

# Key M365 Audit Operations:
# MailItemsAccessed, Send, HardDelete, SoftDelete, MailboxLogin
# FileAccessed, FileDownloaded, FileDeleted, FolderCreated
# UserLoggedIn, AdminLogin, AdminLogout
# RoleGroupMemberAdded, RoleGroupMemberRemoved
```

#### AWS Forensics
```bash
# AWS CloudTrail (API Activity)
aws cloudtrail lookup-events --start-time 2026-12-01 --end-time 2026-12-31 --output json > cloudtrail.json

# GuardDuty Findings
aws guardduty list-findings --detector-id $DETECTOR_ID --finding-criteria '{"Criterion":{"updatedAt":{"Gte":1701388800}}}' > guardduty.json

# VPC Flow Logs (Network)
aws logs filter-log-events --log-group-name "VPCFlowLogs" --start-time 1701388800000 --end-time 1701475200000 > vpc-flows.json

# EBS Snapshot (Disk Forensics)
aws ec2 create-snapshot --volume-id vol-1234567890abcdef0 --description "Forensic snapshot 2026-12-31"

# Memory Acquisition (EC2)
# Use SSM Run Command with AVML or LiME
aws ssm send-command --instance-ids i-1234567890abcdef0 --document-name "AWS-RunShellScript" --parameters 'commands=["wget https://github.com/microsoft/avml/releases/latest/download/avml -O /tmp/avml && chmod +x /tmp/avml && /tmp/avml /tmp/mem.lime && aws s3 cp /tmp/mem.lime s3://forensic-bucket/mem.lime"]'

# S3 Access Logs
aws s3api get-bucket-logging --bucket my-bucket
```

#### Azure Forensics
```bash
# Azure Activity Log
az monitor activity-log list --start-time 2026-12-01 --end-time 2026-12-31 --output json > activity-log.json

# Microsoft Defender for Cloud Alerts
az security alert list --output json > defender-alerts.json

# Disk Snapshot (Forensics)
az snapshot create --resource-group RG --name forensic-snap-20261231 --source /subscriptions/.../resourceGroups/RG/providers/Microsoft.Compute/disks/OSDisk

# Memory Dump (VM)
az vm run-command invoke --resource-group RG --name VMName --command-id RunPowerShellScript --scripts "Invoke-Expression (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/velocidex/velociraptor/master/windows/velociraptor.ps1')"
```

### 5. Ransomware Investigation & Recovery

```bash
# Ransomware Identification
# 1. File Extension Analysis
find /evidence -type f -name "*.encrypted" -o -name "*.locked" -o -name "*.crypted" | head -20

# 2. Ransom Note Collection
find /evidence -type f -name "*README*" -o -name "*DECRYPT*" -o -name "*HOW_TO*" | xargs cat

# 3. Encryption Analysis (Hayabusa + Custom)
# Look for: Rapid file modification, entropy increase, specific extensions

# 4. Threat Intel Matching
# Upload ransom note / sample to: ID Ransomware (id-ransomware.malwarehunterteam.com)
# Check No More Ransom (nomoreransom.org) for decryptors

# 5. Shadow Copy Analysis
# Windows
vssadmin list shadows
# Mount shadow copy
vshadow -p C:  # Creates \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyX
# Browse for unencrypted files

# Linux
ls /dev/mapper/ | grep snap
mount /dev/mapper/vg0-snap_var /mnt/recovery

# 6. Backup Validation
# Verify backup integrity (checksums, test restores)
# Check backup age vs encryption time
# Identify last clean backup

# 7. Recovery Priority
# Tier 1: Domain Controllers, PKI, Database, Critical Apps
# Tier 2: File Servers, Application Servers
# Tier 3: Workstations (reimage)

# 8. Attribution
# IOCs: File hashes, IPs, Domains, Ransom note text, Bitcoin wallet
# MITRE ATT&CK: Map TTPs (T1486, T1490, T1485, T1070)
# Threat Actor: Match to known groups (LockBit, BlackCat, Clop, Akira, etc.)
```

### 6. Timeline Analysis (Plaso + Timesketch)

```bash
# Plaso/log2timeline (Super Timeline)
# Install: pip install plaso

# Generate Timeline
log2timeline.py --partition all --output-format plaso /evidence/timeline.plaso /evidence/disk.raw

# Filter & Export
psort.py -z "UTC" -o csv /evidence/timeline.plaso "timestamp > '2026-12-01 00:00:00'" > timeline.csv

# Timesketch (Web-based Timeline Analysis)
# Docker: docker run -d -p 5000:5000 -v /data:/data timesketch/timesketch
# Import: Plaso file or CSV
# Features: Search, Filter, Annotations, Stories, Sketches

# Hayabusa + TimelineExplorer (Windows-Focused)
# 1. Hayabusa → Timeline.csv
# 2. TimelineExplorer → Load CSV → Filter, Pivot, Annotate
# 3. Export annotated timeline for report
```

### 7. IOC Extraction & Chain of Custody

```bash
# IOC Extraction (Automated)
# File Hashes
find /evidence -type f -exec sha256sum {} \; > file_hashes.txt

# Network IOCs (from PCAP/Zeek/Suricata)
tshark -r capture.pcap -Y "dns" -T fields -e dns.qry.name | sort -u > domains.txt
tshark -r capture.pcap -Y "ip" -T fields -e ip.dst | sort -u > ips.txt

# Registry IOCs (Persistence)
python3 -m RegistryExplorer --csv /evidence/Registry --key "Run,RunOnce,Winlogon,Image File Execution Options,AppInit_DLLs,Services" > persistence_iocs.csv

# Mutex/Process IOCs (Memory)
python3 vol.py -f mem.raw windows.mutantscan > mutexes.txt
python3 vol.py -f mem.raw windows.pslist > processes.txt

# YARA Scanning
yara -r rules/malware.yar /evidence > yara_matches.txt

# IOC Package (STIX 2.1)
# Use OpenCTI/MISP to create STIX bundle with:
# - Indicators (file hashes, IPs, domains, mutexes, registry keys)
# - Observables (files, processes, network traffic)
# - TTPs (ATT&CK mapping)
# - Threat Actor (if attributed)
```

```text
# Chain of Custody Form (Per Evidence Item)
Evidence ID: EVD-20261231-001
Case ID: CASE-2026-001
Description: Forensic image of WORKSTATION-01 (C:)
Collection Date/Time: 2026-12-31 10:00 UTC
Collector: John Doe (Analyst)
Collection Method: FTK Imager (E01, SHA256 verified)
Hash (SHA256): a1b2c3d4e5f6...
Storage Location: Evidence Locker A, Shelf 3 (Encrypted Drive)
Access Log:
  2026-12-31 10:00 - Collected by John Doe
  2026-12-31 10:30 - Transferred to Lab (Seal #12345)
  2026-12-31 11:00 - Verified by Jane Smith (Hash match)
  2026-12-31 14:00 - Analysis started by John Doe
  2026-12-31 18:00 - Analysis complete, returned to locker
Seal Numbers: 12345, 12346
Custody Transfers: 1 (Field → Lab)
Legal Authority: Search Warrant #SW-2026-001 / Consent Form #CF-2026-001
```

---

## Validation

### Forensic Soundness
1. **Hash Verification**: All images verified (SHA256) pre/post analysis
2. **Write Protection**: Hardware write-blockers used, verified
3. **Tool Validation**: Tools tested on known samples (NIST CFReDS)
3. **Documentation**: Every action logged with timestamp, analyst, tool

### Analysis Quality
1. **Timeline Completeness**: No unexplained gaps > 1 hour
2. **Artifact Coverage**: All relevant Windows artifacts collected (KAPE target)
3. **Cloud Log Retention**: Logs cover incident window + 30 days prior
4. **IOC Accuracy**: Extracted IOCs validated (VT, internal sightings)

### Legal/Compliance
1. **Chain of Custody**: Unbroken, documented, signed
2. **Scope Adherence**: Analysis within authorized scope
3. **Privilege Protection**: Attorney-client, work product identified
4. **Reporting**: Findings documented, reviewable, defensible

---

## Best Practices

1. **Image First, Analyze Second** — Never work on original
2. **KAPE for Speed** — Targeted collection in minutes
3. **Hayabusa for Timeline** — Fast EVTX processing
4. **Memory for Active Threats** — Capture before shutdown
5. **Cloud Logs Early** — Retention limits (Entra ID 30d, CloudTrail 90d)
6. **Ransomware: Don't Pay First** — Check decryptors, shadow copies, backups
7. **Chain of Custody Always** — Every transfer documented
8. **Tool Validation** — NIST CFReDS reference images

---

## Related Skills

- `siem-engineering-sentinel-splunk-chronicle` — SIEM logs as forensic source
- `detection-as-code-sigma-soar` — Detection rules as hunt queries
- `edr-endpoint-telemetry-engineering` — EDR data for forensics
- `network-ids-nsm-zeek-suricata` — Network evidence
- `cti-stix-misp-opencti` — IOC management, threat intel
- `purple-team-adversary-emulation` — Validation via emulation

---

## Limitations

- **Does not cover**: Mobile forensics (iOS/Android) — separate tools (Cellebrite, Magnet, open source)
- **Does not cover**: MacOS forensics — separate (mac_apt, APFS, unified logs)
- **Does not cover**: Malware reverse engineering (IDA, Ghidra, x64dbg)
- **Does not cover**: Industrial/OT forensics (PLC, Historian, proprietary)
- **Tool caveats**:
  - KAPE: Windows only; VSS access requires admin
  - Hayabusa: EVTX only; no registry/file system timeline
  - Volatility 3: Python-based; slower than Volatility 2
  - Cloud logs: Retention limits (Entra ID 30d, M365 90d/1yr, CloudTrail 90d)
  - Timesketch: Requires Elasticsearch; setup complexity
- **Scale**: Large environments need distributed collection, centralized processing

---

### Example

**Scenario**: Investigate suspected ransomware on WORKSTATION-01.

```bash
# 1. Authorization & Chain of Custody
# Scope: WORKSTATION-01, C: drive, Memory
# Form: COC-20261231-001 signed

# 2. Live Memory Acquisition
winpmem_mini_x64_rc2.exe \\server\evidence\WORKSTATION-01_mem.raw

# 3. KAPE Targeted Collection
.\kape.exe --tsource C --tdest \\server\evidence\WORKSTATION-01_KAPE --target WindowsKape --vhdx

# 4. Disk Image (Dead Box - if possible)
# FTK Imager → E01 → \\server\evidence\WORKSTATION-01.E01

# 5. Analysis
# Memory: Volatility 3 (malfind, netscan, cmdline, dlllist)
# EVTX: Hayabusa → Timeline.csv → TimelineExplorer
# MFT: MFTECmd → Deleted file recovery
# Registry: RegistryExplorer → Persistence keys
# Cloud: Entra ID Sign-ins, M365 Audit (last 30 days)

# 6. Ransomware Specific
# Identify variant (ID Ransomware)
# Check decryptors (No More Ransom)
# Shadow copy analysis (vssadmin, vshadow)
# Backup validation (last clean backup)

# 7. IOC Extraction
# File hashes, IPs, Domains, Mutexes, Registry keys
# STIX bundle → MISP/OpenCTI

# 8. Reporting
# Executive Summary, Technical Findings, Timeline, IOCs, Recommendations
# Chain of Custody maintained throughout
```