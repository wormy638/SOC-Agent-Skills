---
name: siem-engineering-sentinel-splunk-chronicle
description: SIEM engineering for Microsoft Sentinel, Splunk, Google Chronicle — KQL/SPL/YARA-L, OCSF/ASIM normalization, log cost architecture, detection pipelines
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
    - "SIEM platform deployed (Sentinel, Splunk, Chronicle)"
    - "Log sources identified and onboarded"
    - "KQL/SPL/YARA-L proficiency"
    - "Detection engineering workflow (CI/CD for rules)"
  related_skills:
    - "detection-as-code-sigma-soar"
    - "edr-endpoint-telemetry-engineering"
    - "network-ids-nsm-zeek-suricata"
    - "cti-stix-misp-opencti"
    - "enterprise-dfir-windows-cloud-linux"
  tags:
    - "SIEM"
    - "Sentinel"
    - "Splunk"
    - "Chronicle"
    - "KQL"
    - "SPL"
    - "YARA-L"
    - "OCSF"
    - "ASIM"
    - "Detection Engineering"
    - "Log Cost"
---

## When to Use

Use this skill when you need to:
- Design and implement SIEM architecture (Sentinel, Splunk, Chronicle)
- Build detection pipelines with KQL (Sentinel), SPL (Splunk), YARA-L (Chronicle)
- Normalize logs using OCSF (Open Cybersecurity Schema Framework) and ASIM (Advanced SIEM Information Model)
- Optimize log ingestion costs (data tiering, parsing, filtering)
- Implement detection-as-code workflows (Git, CI/CD, testing)
- Create dashboards, workbooks, and hunting queries
- Manage retention, compliance, and data sovereignty

**Do NOT use for:**
- Log source onboarding only (see platform docs)
- Basic dashboard creation (see platform docs)
- Incident response playbooks (see `detection-as-code-sigma-soar` for SOAR)

---

## Prerequisites

### Access & Authorization
- **MUST HAVE** SIEM admin/engineer role (not just analyst)
- **MUST HAVE** Log source owner engagement for onboarding
- **MUST HAVE** Budget authority for ingestion costs
- **MUST NOT** ingest logs without parsing/normalization strategy
- **MUST NOT** create rules without testing in staging

### Technical Baseline
- **Sentinel**: KQL, Log Analytics Workspace, Data Connectors, ASIM Parsers, Workbooks, Analytics Rules, Hunting Queries
- **Splunk**: SPL, Indexers/Search Heads/Heavy Forwarders, CIM (Common Information Model), Data Models, ES (Enterprise Security), SOAR
- **Chronicle**: YARA-L 2.0, UDM (Unified Data Model), Ingestion API, Rules Engine, Retrohunts
- **Normalization**: OCSF 1.2+, ASIM (Sentinel), CIM (Splunk), UDM (Chronicle)
- **Cost Management**: Data tiering (Hot/Warm/Cold/Archive), Parsing at ingest, Field extraction

### Tooling
- **Sentinel**: Azure CLI, ARM/Bicep/Terraform, KQL Magic (Jupyter), Sentinel Utils
- **Splunk**: Splunk CLI, REST API, Splunk SDK (Python), ITSI, SOAR
- **Chronicle**: Chronicle API, YARA-L Validator, Chronicle CLI
- **Cross-Platform**: Sigma (rule format), OpenCTI (threat intel), MISP
- **CI/CD**: GitHub Actions, GitLab CI, Azure DevOps for rule deployment

---

## Core Content

### 1. SIEM Architecture Comparison

```text
| Aspect | Microsoft Sentinel | Splunk Enterprise | Google Chronicle |
|--------|-------------------|-------------------|------------------|
| Query Language | KQL (Kusto Query Language) | SPL (Search Processing Language) | YARA-L 2.0 |
| Data Model | ASIM (Advanced SIEM Information Model) | CIM (Common Information Model) | UDM (Unified Data Model) |
| Normalization | ASIM Parsers (built-in + custom) | CIM Add-ons, Splunk Apps | UDM Field Mapping |
| Ingestion | Data Connectors (200+), CEF, Syslog, API | Heavy Forwarders, HEC, Modular Inputs | Ingestion API, Forwarders, Cloud Logging |
| Scaling | Azure-managed (auto-scale) | Self-managed (indexer clustering) | Google-managed (auto-scale) |
| Cost Model | Per GB ingested + retention | Per GB/day indexed + infrastructure | Per GB ingested + retention |
| Retention | 30-730 days (configurable) | Configurable (frozen buckets) | 1-365 days (configurable) |
| SOAR | Logic Apps / Playbooks | Splunk SOAR (Phantom) | Chronicle SOAR (integrated) |
| Threat Intel | Built-in TI connectors, STIX/TAXII | ES Threat Intel, STIX/TAXII | Built-in TI, VirusTotal, Mandiant |
| Deployment | Azure-native | On-prem, Cloud, Hybrid | Cloud-native (GCP) |
```

### 2. Log Normalization (OCSF + Platform Models)

```text
OCSF (Open Cybersecurity Schema Framework) 1.2:
- Core Classes: Event, Actor, File, Network, Process, User, Device, Cloud, etc.
- Categories: System Activity, Network Activity, Findings, Identity, etc.
- Profiles: Cloud, Host, Network, Application

Mapping Strategy:
1. Source → OCSF (at collector/forwarder)
2. OCSF → Platform Model (ASIM/CIM/UDM) at SIEM ingest
3. Platform Model → Analytics/Queries

Example: Windows Process Creation (Event ID 4688)
OCSF:
{
  "class_uid": 1001,  // Process Activity
  "category_uid": 1,  // System Activity
  "activity_id": 1,   // Process Created
  "actor": {"user": {"name": "jdoe", "domain": "CORP"}},
  "process": {"name": "powershell.exe", "pid": 1234, "parent_process": {"name": "cmd.exe", "pid": 5678}},
  "command_line": "powershell.exe -enc base64...",
  "timestamp": "2026-12-31T10:00:00Z"
}

ASIM (Sentinel) — ProcessEvent Schema:
| Field | OCSF Mapping |
|-------|--------------|
| EventType | "ProcessCreated" |
| ActingProcessName | process.name |
| ActingProcessId | process.pid |
| TargetProcessName | process.name (same for creation) |
| CommandLine | command_line |
| User | actor.user.name |
| TimeGenerated | timestamp |

CIM (Splunk) — Endpoint.Processes:
| Field | OCSF Mapping |
|-------|--------------|
| process_name | process.name |
| process_id | process.pid |
| parent_process_name | process.parent_process.name |
| parent_process_id | process.parent_process.pid |
| process_path | process.path |
| command_line | command_line |
| user | actor.user.name |
| _time | timestamp |

UDM (Chronicle) — PROCESS_LAUNCH:
| Field | OCSF Mapping |
|-------|--------------|
| principal.process.pid | process.pid |
| principal.process.file.full_path | process.path |
| principal.process.command_line | command_line |
| principal.user.userid | actor.user.name |
| metadata.event_timestamp | timestamp |
| metadata.event_type | PROCESS_LAUNCH |
```

### 3. Detection Rule Development

#### Microsoft Sentinel (KQL + Analytics Rules)
```kql
// Analytics Rule: Suspicious PowerShell Encoded Command
// MITRE: T1059.001, T1027
let encodedRegex = @"(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{50,}";
SecurityEvent
| where EventID == 4688
| where ProcessName =~ "powershell.exe"
| where CommandLine matches regex encodedRegex
| extend 
    User = tostring(split(Account, "\\")[-1]),
    Host = Computer,
    CommandLine = CommandLine
| project TimeGenerated, Host, User, ProcessName, CommandLine, NewProcessId
| summarize Count = count(), CommandLines = make_set(CommandLine) by Host, User, bin(TimeGenerated, 1h)
| where Count > 1
| extend Timestamp = TimeGenerated, CustomEntity = pack("Host", Host, "User", User)
```

```kql
// Hunting Query: Living Off The Land Binaries (LOLBins)
let lolbins = dynamic(["certutil.exe","bitsadmin.exe","regsvr32.exe","rundll32.exe","mshta.exe","wmic.exe","cscript.exe","wscript.exe","msbuild.exe","installutil.exe","regasm.exe","regsvcs.exe"]);
SecurityEvent
| where EventID == 4688
| where ProcessName in (lolbins)
| where CommandLine !contains "C:\\Windows\\System32\\" // Exclude legitimate system paths
| extend User = tostring(split(Account, "\\")[-1])
| project TimeGenerated, Computer, User, ProcessName, CommandLine, NewProcessId
| sort by TimeGenerated desc
```

#### Splunk (SPL + Enterprise Security)
```spl
// Correlation Search: Suspicious PowerShell Encoded Command
// MITRE: T1059.001, T1027
index=winevents sourcetype=xmlwineventlog EventCode=4688
| eval encoded=if(match(CommandLine, "(?i)(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{50,}"), 1, 0)
| where encoded=1
| eval User=mvindex(split(Account, "\\"), -1)
| stats count values(CommandLine) as CommandLines by Computer, User, _time
| where count > 1
| `sendalert` notable, severity=high
```

```spl
// Data Model Acceleration Search: LOLBin Execution
| tstats `summariesonly` count from datamodel=Endpoint.Processes 
where Processes.process_name IN ("certutil.exe","bitsadmin.exe","regsvr32.exe","rundll32.exe","mshta.exe","wmic.exe","cscript.exe","wscript.exe","msbuild.exe","installutil.exe","regasm.exe","regsvcs.exe")
by Processes.dest, Processes.user, Processes.process_name, Processes.process_id, _time
| `drop_dm_object_name("Processes")`
| eval suspicious=if(like(process_path, "%\\Windows\\System32\\%"), 0, 1)
| where suspicious=1
```

#### Google Chronicle (YARA-L 2.0)
```yaml
// Rule: Suspicious PowerShell Encoded Command
// MITRE: T1059.001, T1027
rule suspicious_powershell_encoded {
  meta:
    author = "SOC Team"
    severity = "HIGH"
    mitre_attack = ["T1059.001", "T1027"]
    description = "Detects PowerShell with encoded commands"
  events:
    $e1: 
      metadata.event_type = "PROCESS_LAUNCH"
      principal.process.file.full_path = /.*powershell\.exe$/i
      principal.process.command_line = /(-enc|-encodedcommand)\s+[A-Za-z0-9+\/=]{50,}/
  condition:
    $e1
  outcome:
    $outcome = $e1
    $outcome.metadata.detection.severity = "HIGH"
    $outcome.metadata.detection.mitre_attack = ["T1059.001", "T1027"]
}
```

```yaml
// Rule: LOLBin Execution
rule lolbin_execution {
  meta:
    severity = "MEDIUM"
    mitre_attack = ["T1218"]
  events:
    $e1:
      metadata.event_type = "PROCESS_LAUNCH"
      principal.process.file.full_path = /.*\.(exe|dll)$/i
      principal.process.file.file_name = /certutil|bitsadmin|regsvr32|rundll32|mshta|wmic|cscript|wscript|msbuild|installutil|regasm|regsvcs/i
      principal.process.file.full_path != /.*\\Windows\\System32\\.*/i
  condition:
    $e1
}
```

### 4. Log Cost Optimization

```text
Cost Optimization Strategies:

1. **Tiered Retention**
   - Hot (30 days): High-value sources (Security, Firewall, AD, EDR)
   - Warm (90 days): Medium-value (Web proxy, DNS, DHCP)
   - Cold (1 year): Low-value (Application logs, Debug)
   - Archive (7 years): Compliance-only (Audit, Legal)

2. **Parsing at Ingest**
   - Drop: Debug logs, Health checks, Heartbeats
   - Trim: Verbose fields (stack traces, full payloads)
   - Extract: Only needed fields at parser
   - Enrich: At query time, not ingest

3. **Field Reduction**
   - Sentinel: `parse-kv` / `parse-json` → project only needed
   - Splunk: `FIELDALIAS`, `REPORT` at index time, `KV_MODE = none`
   - Chronicle: UDM field mapping → only required fields

3. **Sampling**
   - High-volume/low-value: NetFlow (1:1000), DNS (1:100)
   - Not for: Authentication, Privileged actions, Security alerts

4. **Cost Monitoring**
   - Sentinel: `Usage` table, `Billing` workbook
   - Splunk: `license_usage.log`, `Metrics` index
   - Chronicle: `Ingestion` metrics, `Billing` API

Cost Dashboard Query (Sentinel KQL):
```kql
Usage
| where TimeGenerated > ago(30d)
| summarize IngestedGB = sum(Quantity) / 1000 by DataType, bin(TimeGenerated, 1d)
| render timechart
```

### 5. Detection-as-Code Pipeline

```yaml
# .github/workflows/sentinel-rules.yml
name: Sentinel Detection Rules CI/CD

on:
  push:
    paths:
      - 'rules/sentinel/**'
  pull_request:
    paths:
      - 'rules/sentinel/**'

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Setup Azure CLI
        uses: azure/login@v1
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}
      
      - name: Validate KQL Syntax
        run: |
          for rule in rules/sentinel/*.yaml; do
            kql=$(yq '.query' "$rule")
            az monitor log-analytics workspace query --workspace-id ${{ secrets.LA_WORKSPACE_ID }} --analytics-query "$kql" --output none
          done
      
      - name: Test Rules (Simulation)
        run: |
          python test_rules.py --rules rules/sentinel/ --workspace ${{ secrets.LA_WORKSPACE_ID }}
      
      - name: Deploy to Staging
        if: github.ref == 'refs/heads/main'
        run: |
          az sentinel analytics-rule create --resource-group ${{ secrets.RG }} --workspace-name ${{ secrets.WS }} --rules @rules/sentinel/
```

```python
# test_rules.py (Rule Testing Framework)
import yaml, json, subprocess
from datetime import datetime, timedelta

def test_rule(rule_path, workspace_id):
    with open(rule_path) as f:
        rule = yaml.safe_load(f)
    
    kql = rule['query']
    # Run query over last 24h (simulation)
    result = subprocess.run([
        'az', 'monitor', 'log-analytics', 'workspace', 'query',
        '--workspace-id', workspace_id,
        '--analytics-query', kql,
        '--timespan', 'P1D'
    ], capture_output=True, text=True)
    
    if result.returncode != 0:
        return {"status": "ERROR", "error": result.stderr}
    
    # Parse results
    rows = json.loads(result.stdout)
    return {
        "status": "OK",
        "rows_returned": len(rows),
        "sample": rows[:3] if rows else []
    }

# Run all rules
for rule_file in glob.glob("rules/sentinel/*.yaml"):
    result = test_rule(rule_file, WORKSPACE_ID)
    print(f"{rule_file}: {result['status']} ({result.get('rows_returned', 0)} rows)")
```

### 6. ASIM Parser Development (Sentinel)

```kql
// Custom ASIM Parser for Custom Firewall Logs
// Save as: ASIMFirewallParser
let parser = (sourceTable: string) {
    table(sourceTable)
    | parse-kv raw as (src_ip, dst_ip, src_port, dst_port, protocol, action, bytes, rule_name) with (kvdelim=" ", pairdelim="=")
    | extend 
        EventType = "NetworkSession",
        EventSchemaVersion = "0.2.1",
        EventSchema = "NetworkSession",
        Dvc = "Firewall-01",
        DvcIpAddr = src_ip,
        SrcIpAddr = src_ip,
        DstIpAddr = dst_ip,
        SrcPortNumber = toint(src_port),
        DstPortNumber = toint(dst_port),
        NetworkProtocol = protocol,
        NetworkAction = case(action =~ "allow" ~ "Allow", action =~ "deny" ~ "Block", "Other"),
        EventCount = 1,
        EventStartTime = TimeGenerated,
        EventEndTime = TimeGenerated,
        RuleName = rule_name,
        BytesSent = tolong(bytes)
    | project-away raw, src_ip, dst_ip, src_port, dst_port, protocol, action, bytes, rule_name
};
// Usage: parser("FirewallLogs_CL")
```

---

## Validation

### Rule Quality
1. **Syntax**: KQL/SPL/YARA-L validates without errors
2. **False Positive Rate**: < 5% (measured over 30 days)
3. **Coverage**: MITRE ATT&CK technique coverage mapped
4. **Performance**: Query execution < 30 seconds (Sentinel), < 60 seconds (Splunk)

### Pipeline Health
1. **CI/CD Pass Rate**: 100% for validated rules
2. **Deployment Success**: Staging → Production automated
3. **Rollback Capability**: Previous version deployable in < 5 min
4. **Test Coverage**: Unit tests for parser logic, integration tests for rules

### Cost Control
1. **Daily Ingestion**: Within budget (alert at 80%)
2. **Retention Compliance**: No data beyond policy
3. **Parsing Efficiency**: < 5% parse errors
3. **Field Reduction**: > 50% field reduction at ingest

---

## Best Practices

1. **Normalize Early** — OCSF at collector, platform model at SIEM
2. **Detection-as-Code** — Git, CI/CD, testing, versioned rules
3. **MITRE Mapping** — Every rule tagged with technique(s)
4. **FP Tracking** — Dashboard for false positive trends
5. **Cost Awareness** — Ingestion budget, tiered retention, parsing
6. **Cross-Platform Sigma** — Write once (Sigma), deploy everywhere
7. **Enrichment at Query** — Not at ingest (flexibility, cost)
8. **Documentation** — Rule metadata: author, date, references, testing

---

## Related Skills

- `detection-as-code-sigma-soar` — Sigma rules, SOAR playbooks
- `edr-endpoint-telemetry-engineering` — EDR log sources, Sysmon
- `network-ids-nsm-zeek-suricata` — Network logs, Zeek/Suricata
- `cti-stix-misp-opencti` — Threat intel enrichment in SIEM
- `enterprise-dfir-windows-cloud-linux` — DFIR queries in SIEM

---

## Limitations

- **Does not cover**: SIEM platform administration (user mgmt, RBAC, clustering)
- **Does not cover**: Advanced analytics (ML-based anomalies) — platform-specific
- **Does not cover**: Log source onboarding procedures (vendor-specific)
- **Tool caveats**:
  - Sentinel: KQL learning curve; ASIM parsers evolving
  - Splunk: SPL complexity; CIM add-on maintenance
  - Chronicle: YARA-L 2.0 differences from 1.0; UDM schema strict
  - OCSF: Not all sources have parsers; custom development needed
- **Scale**: > 100 GB/day requires dedicated engineering team

---

### Example

**Scenario**: Deploy "Suspicious Scheduled Task Creation" detection across Sentinel, Splunk, Chronicle.

```bash
# 1. Write Sigma Rule (rules/scheduled_task_creation.yml)
title: Suspicious Scheduled Task Creation
id: 12345678-1234-1234-1234-123456789012
status: stable
description: Detects scheduled task creation via schtasks.exe or COM
references:
  - https://attack.mitre.org/techniques/T1053/005/
author: SOC Team
date: 2026-12-31
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\schtasks.exe'
    CommandLine|contains: '/create'
  condition: selection
falsepositives:
  - Legitimate admin task creation
level: medium
tags:
  - attack.t1053.005
  - attack.persistence

# 2. Convert to Platform Formats
# Sigma CLI: sigma convert -t splunk -t sentinel -t chronicle rules/scheduled_task_creation.yml

# 3. Review & Enrich Platform-Specific
# Sentinel: Add ASIM entity mapping, MITRE tags
# Splunk: Add CIM tags, ES notable configuration
# Chronicle: Add UDM entity mapping, outcome section

# 4. CI/CD Pipeline
# Push to Git → Validate → Test in Staging → Deploy to Production

# 5. Monitor
# FP Rate: Track in dashboard
# Coverage: MITRE T1053.005 ✓
# Cost: Minimal (process creation logs already ingested)
```