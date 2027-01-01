---
name: edr-endpoint-telemetry-engineering
description: EDR endpoint telemetry engineering — Sysmon modular, osquery/Fleet, Velociraptor VQL, Falco/Tetragon runtime rules, detection coverage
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
    - "EDR platform deployed (CrowdStrike, SentinelOne, Cortex XDR, Defender for Endpoint, Elastic)"
    - "Sysmon/osquery/Velociraptor/Falco deployment capability"
    - "SIEM integration for telemetry forwarding"
    - "Detection engineering team for rule development"
  related_skills:
    - "siem-engineering-sentinel-splunk-chronicle"
    - "detection-as-code-sigma-soar"
    - "network-ids-nsm-zeek-suricata"
    - "enterprise-dfir-windows-cloud-linux"
    - "purple-team-adversary-emulation"
  tags:
    - "EDR"
    - "Endpoint Telemetry"
    - "Sysmon"
    - "osquery"
    - "Fleet"
    - "Velociraptor"
    - "VQL"
    - "Falco"
    - "Tetragon"
    - "Runtime Security"
---

## When to Use

Use this skill when you need to:
- Design and deploy endpoint telemetry collection (Sysmon, osquery, Velociraptor, Falco, Tetragon)
- Build modular Sysmon configurations with rule management
- Deploy osquery/Fleet for live querying and scheduled monitoring
- Use Velociraptor VQL for advanced endpoint hunting and collection
- Implement Falco/Tetragon for Kubernetes/container runtime security
- Engineer detection coverage from endpoint telemetry
- Optimize telemetry volume vs. detection value
- Integrate endpoint telemetry with SIEM and detection pipelines

**Do NOT use for:**
- EDR vendor selection (architectural decision)
- Basic EDR agent deployment (vendor docs)
- Malware analysis (separate skill)
- Incident response execution (see `enterprise-dfir-windows-cloud-linux`)

---

## Prerequisites

### Access & Authorization
- **MUST HAVE** Endpoint admin privileges for agent/config deployment
- **MUST HAVE** SIEM log source onboarding capability
- **MUST HAVE** Change management for endpoint configuration changes
- **MUST NOT** deploy telemetry without volume/cost estimation
- **MUST NOT** collect PII without privacy review

### Technical Baseline
- **Sysmon**: Event IDs (1=ProcessCreate, 3=NetworkConnect, 7=ImageLoad, 8=CreateRemoteThread, 10=ProcessAccess, 11=FileCreate, 12/13/14=Reg, 15=FileCreateStreamHash, 17/18=Pipe, 19/20=WmiEvent), Rule schema (v4+), Condition filtering
- **osquery**: Tables (processes, listening_ports, scheduled_tasks, services, drivers, patches, hardware), Packs, Decorators, Logger plugins (TLS, filesystem, Kafka)
- **Fleet**: osquery management, enroll secrets, labels, queries, packs, results API
- **Velociraptor**: VQL (Velociraptor Query Language), Artifacts, Hunts, Notebooks, Server/Client architecture
- **Falco**: Rules (syscall, k8s audit), Outputs (stdout, file, syslog, gRPC), Falcosidekick
- **Tetragon**: eBPF-based, TracingPolicy, JSON output, Kubernetes-native
- **Detection Coverage**: MITRE ATT&CK data sources mapping (DS0009, DS0017, DS0018, DS0022, etc.)

### Tooling
- **Sysmon**: Sysinternals Sysmon, SwiftOnSecurity/sysmon-config, Olaf Hartong/sysmon-modular
- **osquery**: Facebook osquery, FleetDM, Kolide, osquery.io schema
- **Velociraptor**: Velocidex/velociraptor, Artifact definitions, VQL notebooks
- **Falco**: Falco Security, Falcosidekick, falcoctl, rules repository
- **Tetragon**: Cilium Tetragon, eBPF, TracingPolicy CRD
- **Sigma**: Rule conversion for endpoint telemetry (process_creation, file_event, etc.)

---

## Core Content

### 1. Modular Sysmon Configuration (v4+ Schema)

```xml
<!-- Sysmon Modular Config (Olaf Hartong style) -->
<Sysmon schemaversion="4.90">
  <!-- Global Options -->
  <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
  <ArchiveDirectory>C:\SysmonArchive</ArchiveDirectory>
  <ArchiveMaxSize>1024</ArchiveMaxSize> <!-- MB -->
  <ArchiveMaxAge>30</ArchiveMaxAge> <!-- Days -->

  <!-- Event Filtering: Include/Exclude per Event ID -->
  <!-- Process Creation (Event ID 1) -->
  <RuleGroup name="ProcessCreate">
    <ProcessCreate onmatch="include">
      <!-- Include suspicious parent-child relationships -->
      <ParentImage condition="is">C:\Windows\System32\wbem\WmiPrvSE.exe</ParentImage>
      <ParentImage condition="is">C:\Windows\System32\svchost.exe</ParentImage>
      <Image condition="image">*powershell.exe</Image>
      <Image condition="image">*cmd.exe</Image>
      <Image condition="image">*wscript.exe</Image>
      <Image condition="image">*cscript.exe</Image>
      <Image condition="image">*mshta.exe</Image>
      <Image condition="image">*regsvr32.exe</Image>
      <Image condition="image">*rundll32.exe</Image>
      <CommandLine condition="contains">-enc</CommandLine>
      <CommandLine condition="contains">-encodedcommand</CommandLine>
      <CommandLine condition="contains">iex</CommandLine>
      <CommandLine condition="contains">invoke-expression</CommandLine>
      <CommandLine condition="contains">downloadstring</CommandLine>
      <CommandLine condition="contains">net.webclient</CommandLine>
    </ProcessCreate>
    <ProcessCreate onmatch="exclude">
      <!-- Exclude known legitimate -->
      <Image condition="is">C:\Program Files\Microsoft Configuration Manager\ccmexec.exe</Image>
      <Image condition="is">C:\Program Files\Windows Defender\MsMpEng.exe</Image>
      <User condition="is">SYSTEM</User>
      <IntegrityLevel condition="is">System</IntegrityLevel>
    </ProcessCreate>
  </RuleGroup>

  <!-- Network Connection (Event ID 3) -->
  <RuleGroup name="NetworkConnect">
    <NetworkConnect onmatch="include">
      <DestinationPort condition="is">4444</DestinationPort>  <!-- Metasploit default -->
      <DestinationPort condition="is">1337</DestinationPort>
      <DestinationPort condition="is">6666</DestinationPort>
      <Image condition="image">*powershell.exe</Image>
      <Image condition="image">*cmd.exe</Image>
      <Image condition="image">*wscript.exe</Image>
      <DestinationIp condition="bitmask">10.0.0.0/8</DestinationIp>  <!-- Internal lateral -->
    </NetworkConnect>
  </RuleGroup>

  <!-- Image Load (Event ID 7) -->
  <RuleGroup name="ImageLoad">
    <ImageLoad onmatch="include">
      <Image condition="ends with">\mimikatz.exe</Image>
      <Image condition="ends with">\sekurlsa.dll</Image>
      <Image condition="ends with">\Invoke-Mimikatz.ps1</Image>
      <Image condition="ends with">\SharpHound.exe</Image>
      <Image condition="ends with">\BloodHound.exe</Image>
      <Image condition="ends with">\Rubeus.exe</Image>
      <Image condition="ends with">\Certify.exe</Image>
      <Signature condition="is">Unsigned</Signature>
      <SignatureStatus condition="is">Invalid</SignatureStatus>
    </ImageLoad>
  </RuleGroup>

  <!-- CreateRemoteThread (Event ID 8) -->
  <RuleGroup name="CreateRemoteThread">
    <CreateRemoteThread onmatch="include">
      <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
      <TargetImage condition="is">C:\Windows\System32\svchost.exe</TargetImage>
      <SourceImage condition="image">*powershell.exe</SourceImage>
      <SourceImage condition="image">*rundll32.exe</SourceImage>
    </CreateRemoteThread>
  </RuleGroup>

  <!-- Process Access (Event ID 10) -->
  <RuleGroup name="ProcessAccess">
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
      <GrantedAccess condition="bitmask">0x1fffff</GrantedAccess>  -- All access
      <SourceImage condition="image">*mimikatz*</SourceImage>
      <SourceImage condition="image">*sekurlsa*</SourceImage>
    </ProcessAccess>
  </RuleGroup>

  <!-- File Create (Event ID 11) -->
  <RuleGroup name="FileCreate">
    <FileCreate onmatch="include">
      <TargetFilename condition="ends with">.exe</TargetFilename>
      <TargetFilename condition="ends with">.dll</TargetFilename>
      <TargetFilename condition="ends with">.ps1</TargetFilename>
      <TargetFilename condition="ends with">.bat</TargetFilename>
      <TargetFilename condition="ends with">.vbs</TargetFilename>
      <Image condition="image">*powershell.exe</Image>
      <Image condition="image">*cmd.exe</Image>
      <Image condition="image">*wscript.exe</Image>
      <TargetFilename condition="contains">\Temp\</TargetFilename>
      <TargetFilename condition="contains">\AppData\</TargetFilename>
    </FileCreate>
  </RuleGroup>

  <!-- Registry (Event ID 12, 13, 14) -->
  <RuleGroup name="Registry">
    <RegistryEvent onmatch="include">
      <TargetObject condition="contains">\Run\</TargetObject>
      <TargetObject condition="contains">\RunOnce\</TargetObject>
      <TargetObject condition="contains">\Winlogon\</TargetObject>
      <TargetObject condition="contains">\Image File Execution Options\</TargetObject>
      <TargetObject condition="contains">\AppInit_DLLs\</TargetObject>
      <Details condition="contains">powershell</Details>
      <Details condition="contains">cmd.exe</Details>
    </RegistryEvent>
  </RuleGroup>

  <!-- Pipe Events (Event ID 17, 18) -->
  <RuleGroup name="PipeEvents">
    <PipeEvent onmatch="include">
      <PipeName condition="contains">mimikatz</PipeName>
      <PipeName condition="contains">cobaltstrike</PipeName>
      <PipeName condition="contains">metasploit</PipeName>
    </PipeEvent>
  </RuleGroup>

  <!-- WMI Event Subscription (Event ID 19, 20) -->
  <RuleGroup name="WmiEvent">
    <WmiEvent onmatch="include">
      <Filter condition="contains">CommandLine</Filter>
      <Filter condition="contains">PowerShell</Filter>
      <Filter condition="contains">cmd.exe</Filter>
      <Consumer condition="contains">ActiveScriptEventConsumer</Consumer>
      <Consumer condition="contains">CommandLineEventConsumer</Consumer>
    </WmiEvent>
  </RuleGroup>

  <!-- File Create Stream Hash (Event ID 15) -->
  <RuleGroup name="FileHash">
    <FileCreateStreamHash onmatch="include">
      <Image condition="image">*powershell.exe</Image>
      <Image condition="image">*cmd.exe</Image>
      <TargetFilename condition="ends with">.exe</TargetFilename>
      <TargetFilename condition="ends with">.dll</TargetFilename>
    </FileCreateStreamHash>
  </RuleGroup>
</Sysmon>
```

### 2. osquery/Fleet Deployment

```yaml
# osquery.flags
--config_plugin=filesystem
--config_path=/etc/osquery/osquery.conf
--logger_plugin=filesystem
--logger_path=/var/log/osquery
--disable_logging=false
--log_result_events=true
--schedule_splay_percent=10
--worker_threads=4
--enable_monitor=true
--audit_allow_config=true
--audit_allow_sockets=true
--audit_allow_process=true
```

```json
// osquery.conf (Scheduled Queries / Packs)
{
  "options": {
    "config_plugin": "filesystem",
    "logger_plugin": "filesystem",
    "utc": "true"
  },
  "schedule": {
    "process_events": {
      "query": "SELECT * FROM process_events;",
      "interval": 300,
      "description": "Process creation/termination events",
      "snapshot": false
    },
    "listening_ports": {
      "query": "SELECT * FROM listening_ports WHERE port NOT IN (22, 80, 443, 3389, 53, 123);",
      "interval": 3600,
      "description": "Non-standard listening ports"
    },
    "scheduled_tasks": {
      "query": "SELECT * FROM scheduled_tasks WHERE path NOT LIKE 'C:\\Windows\\System32\\Tasks\\Microsoft\\%';",
      "interval": 86400,
      "description": "Non-Microsoft scheduled tasks"
    },
    "services": {
      "query": "SELECT * FROM services WHERE status = 'RUNNING' AND start_type = 'AUTO_START';",
      "interval": 3600,
      "description": "Auto-start services"
    },
    "drivers": {
      "query": "SELECT * FROM drivers WHERE signed = 0;",
      "interval": 86400,
      "description": "Unsigned kernel drivers"
    },
    "patches": {
      "query": "SELECT * FROM patches WHERE hotfix_id NOT LIKE 'KB50%';",
      "interval": 86400,
      "description": "Missing security patches"
    },
    "vulnerabilities": {
      "query": "SELECT * FROM vulnerabilities WHERE cve LIKE 'CVE-2024-%' OR cve LIKE 'CVE-2025-%';",
      "interval": 3600,
      "description": "Recent CVEs"
    }
  },
  "packs": {
    "incident-response": "/usr/share/osquery/packs/incident-response.conf",
    "osquery-monitoring": "/usr/share/osquery/packs/osquery-monitoring.conf",
    "vuln-management": "/usr/share/osquery/packs/vuln-management.conf"
  }
}
```

```yaml
# FleetDM Enrollment (fleet.yml)
api_version: v1
kind: EnrollSecret
metadata:
  name: "production-endpoints"
spec:
  description: "Production endpoint enrollment"
  labels:
    environment: "production"
    team: "infrastructure"
---
api_version: v1
kind: Query
metadata:
  name: "suspicious-powershell"
spec:
  query: "SELECT * FROM process_events WHERE cmdline LIKE '%-enc%' OR cmdline LIKE '%invoke-expression%' OR cmdline LIKE '%downloadstring%';"
  interval: 300
  description: "Suspicious PowerShell commands"
  labels:
    mitre: "T1059.001"
---
api_version: v1
kind: Pack
metadata:
  name: "detection-pack"
spec:
  queries:
    - suspicious-powershell
    - suspicious-wmi
    - scheduled-tasks
    - registry-persistence
  targets:
    - label: "environment=production"
```

### 3. Velociraptor VQL (Advanced Hunting)

```vql
-- VQL: Hunt for Suspicious Scheduled Tasks
LET suspicious_tasks = SELECT 
    Name, 
    Path, 
    Actions, 
    Triggers, 
    UserId, 
    State 
FROM scheduled_tasks() 
WHERE 
    Path NOT LIKE 'C:\\Windows\\System32\\Tasks\\Microsoft\\%' 
    AND (
        Actions LIKE '%powershell%' 
        OR Actions LIKE '%cmd.exe%' 
        OR Actions LIKE '%wscript%' 
        OR Actions LIKE '%cscript%' 
        OR Actions LIKE '%mshta%' 
        OR Actions LIKE '%regsvr32%' 
        OR Actions LIKE '%rundll32%' 
        OR Actions LIKE '%certutil%' 
        OR Actions LIKE '%bitsadmin%'
    );

SELECT * FROM suspicious_tasks;

-- VQL: Hunt for Process Injection Indicators
LET injection_indicators = SELECT 
    pid, 
    ppid, 
    name, 
    cmdline, 
    'CreateRemoteThread' AS technique 
FROM pslist() 
WHERE 
    EXISTS (SELECT 1 FROM threads(pid=pid) WHERE start_address NOT IN (SELECT base FROM modules(pid=pid)))
    OR EXISTS (SELECT 1 FROM handles(pid=pid) WHERE type = 'Process' AND granted_access & 0x1FFFFF = 0x1FFFFF);

SELECT * FROM injection_indicators;

-- VQL: Collect Full Process Memory for Analysis
LET target_pid = 1234;
SELECT 
    pid, 
    name, 
    cmdline, 
    dump(pid=target_pid) AS memory_dump 
FROM pslist() 
WHERE pid = target_pid;

-- VQL: Artifact for Lateral Movement (SMB Admin Shares)
ARTIFACT: Windows.Network.SMBAdminShares
  description: "Check for SMB admin share connections"
  parameters:
    - name: timeframe
      default: "-24h"
  sources:
    - query: |
        SELECT 
            TimeGenerated, 
            Computer, 
            ShareName, 
            User, 
            ClientAddress 
        FROM wineventlog(
            channel="Security", 
            query="*[System[EventID=5140]]",
            timeframe=parameters.timeframe
        ) 
        WHERE ShareName IN ('ADMIN$', 'C$', 'IPC$');
```

### 4. Falco/Tetragon Runtime Security (Kubernetes)

```yaml
# Falco Rules (Custom)
- rule: Suspicious Process in Container
  desc: Detect suspicious processes in containers
  condition: >
    spawned_process and container
    and (proc.name in (shells) or proc.name in (powershell) or proc.name in (scripting))
    and not user_known_shell_activities
  output: "Suspicious process in container (user=%user.name container=%container.name proc=%proc.cmdline)"
  priority: WARNING
  tags: [container, mitre_execution]
  append: false

- rule: Kubernetes Exec into Container
  desc: Detect kubectl exec into containers
  condition: >
    k8s_audit
    and ka.verb = "create"
    and ka.resource = "pods/exec"
  output: "Kubernetes exec into container (user=%ka.user.name pod=%ka.target.resource.name)"
  priority: NOTICE
  tags: [kubernetes, mitre_execution]

- rule: Container Drift - New Binary
  desc: Detect new binaries in container
  condition: >
    container and open_read
    and fd.name endswith ".exe" or fd.name endswith ".so" or fd.name endswith ".sh"
    and not container_image_contains_file
  output: "New binary in container (container=%container.name file=%fd.name)"
  priority: WARNING
  tags: [container, mitre_persistence]
```

```yaml
# Tetragon TracingPolicy (eBPF)
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "detect-suspicious-process"
spec:
  kprobes:
    - call: "security_bprm_check"
      syscall: "execve"
      args:
        - index: 0
          type: "string"
      return: "int"
      selectors:
        - matchPIDs: []
          matchActions:
            - action: "Post"
              args: ["return", "filename", "argv"]
  podSelector:
    matchLabels:
      app: "production"
  matchNamespace: "production"
```

### 5. Detection Coverage Engineering

```text
MITRE ATT&CK Data Source Mapping (Endpoint):

| Data Source | Sysmon Event IDs | osquery Tables | Velociraptor Artifacts | Falco/Tetragon | MITRE DS ID |
|-------------|------------------|----------------|------------------------|----------------|-------------|
| Process Creation | 1 | process_events, processes | Windows.Processes, Windows.ScheduledTasks | spawn_process | DS0009 |
| Process Access | 8, 10 | - | Windows.Memory.Injection | - | DS0017 |
| Module Load | 7 | - | Windows.Modules | - | DS0011 |
| File Creation | 11, 15 | file_events | Windows.Files | open_read, open_write | DS0022 |
| Registry | 12, 13, 14 | registry | Windows.Registry | - | DS0024 |
| Network Connection | 3 | socket, listening_ports | Windows.Network.Connections | connect, accept | DS0029 |
| WMI | 19, 20 | wmi_subscriptions | Windows.WMI.Subscriptions | - | DS0003 |
| Scheduled Tasks | - | scheduled_tasks | Windows.ScheduledTasks | - | DS0028 |
| Services | - | services | Windows.Services | - | DS0026 |
| Drivers | 6 | drivers | Windows.Drivers | - | DS0010 |
| Authentication | - | logged_in_users | Windows.Logon | - | DS0002 |
| Command Execution | 1 (cmdline) | process_events | Windows.Processes | spawn_process | DS0018 |

Coverage Gap Analysis:
1. Map current telemetry to MITRE Data Sources
2. Identify missing DS (e.g., no DS0017 Process Access without Sysmon 8/10)
3. Prioritize by ATT&CK technique coverage
4. Deploy additional telemetry source

Example: Improve Credential Access Coverage
- Current: Sysmon 1 (Process Create) only
- Gap: No LSASS access (DS0017), No DCSync (DS0028)
- Action: Enable Sysmon 8 (CreateRemoteThread), 10 (ProcessAccess)
- Action: Add osquery windows_events for 4624/4625/4672
- Action: Deploy Velociraptor Windows.Memory.Injection artifact
```

### 6. Telemetry Volume Optimization

```text
Volume vs. Value Framework:

| Telemetry Source | Events/Day/Endpoint | Storage/Month | Detection Value | Optimization |
|----------------|---------------------|---------------|-----------------|--------------|
| Sysmon Full | 50,000 | 2 GB | High | Modular config (include/exclude) |
| Sysmon Modular | 5,000 | 200 MB | High | Targeted rules |
| osquery Scheduled | 1,000 | 50 MB | Medium | Interval tuning |
| osquery Events | 10,000 | 500 MB | High | Selective tables |
| Velociraptor Hunts | On-demand | Variable | Very High | Scheduled hunts |
| Falco (per node) | 100,000 | 5 GB | High | Rule tuning, sampling |
| Tetragon | 50,000 | 2 GB | High | Namespace selectors |

Optimization Strategies:
1. **Sysmod**: Use include/exclude rules (not collect-all)
2. **osquery**: Increase intervals, use snapshot=false, selective tables
3. **Velociraptor**: Hunt-based (not continuous), targeted artifacts
4. **Falco**: Disable noisy rules, use `not` conditions for known-good
5. **Sampling**: High-volume/low-value (DNS, NetFlow) → 1:100
6. **Enrichment at Query**: Don't enrich at collection (IP reputation, VT)
7. **Compression**: Enable compression in forwarders (GZIP, ZSTD)
```

---

## Validation

### Telemetry Quality
1. **Coverage**: MITRE Data Source coverage > 80% for critical tactics
2. **Completeness**: No gaps in critical event IDs (1, 3, 7, 8, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20)
3. **Fidelity**: Rule false positive rate < 5%
4. **Latency**: Event collection to SIEM < 5 minutes

### Deployment Health
1. **Agent Health**: > 99% endpoints reporting
2. **Config Drift**: Config version compliance > 95%
3. **Volume**: Within budget (alert at 80%)
4. **Parsing**: SIEM parse error rate < 1%

### Detection Validation
1. **Atomic Red Team**: Run T1059, T1053, T1003, T1021, T1546 → verify detection
2. **Red Team Exercise**: Annual, measure detection rate
3. **Purple Team**: Collaborative validation, update rules

---

## Best Practices

1. **Modular Configs** — Sysmon include/exclude, not collect-all
2. **Hunt-Based** — Velociraptor for deep dives, not continuous
3. **eBPF for Containers** — Falco/Tetragon over agent-based
4. **Sigma for Portability** — Write rules in Sigma, convert to platform
5. **Volume Budget** — Set per-endpoint budget, monitor daily
6. **Enrichment at Query** — Not at collection (flexibility, cost)
7. **Test with Atomic Red Team** — Validate every rule deployment
8. **Document Data Sources** — MITRE DS mapping for coverage gaps

---

## Related Skills

- `siem-engineering-sentinel-splunk-chronicle` — SIEM ingestion, parsing
- `detection-as-code-sigma-soar` — Sigma rules for endpoint telemetry
- `network-ids-nsm-zeek-suricata` — Network telemetry complement
- `enterprise-dfir-windows-cloud-linux` — DFIR uses same telemetry
- `purple-team-adversary-emulation` — Validation via emulation

---

## Limitations

- **Does not cover**: EDR vendor-specific APIs (use vendor SDKs)
- **Does not cover**: Mobile endpoint telemetry (iOS/Android)
- **Does not cover**: macOS telemetry (different tools: osquery, Santa, EndpointSecurity)
- **Tool caveats**:
  - Sysmon: Windows only; XML config complexity
  - osquery: High CPU if intervals too low; pack management
  - Velociraptor: VQL learning curve; server scaling
  - Falco/Tetragon: Kubernetes only; eBPF kernel version deps
  - Tetragon: Cilium dependency; CRD management
- **Scale**: 10,000+ endpoints requires Fleet/Velociraptor server clustering

---

### Example

**Scenario**: Deploy comprehensive endpoint telemetry for 5,000 Windows endpoints.

```bash
# 1. Sysmon Modular Config
# Deploy via Group Policy / Intune / SCCM
# Config: SwiftOnSecurity base + custom rules for org-specific threats
# Volume target: < 5,000 events/day/endpoint

# 2. osquery + Fleet
# Deploy osquery via FleetDM
# Packs: incident-response, vuln-management, osquery-monitoring
# Scheduled queries: 300s for process_events, 3600s for others
# Fleet labels: environment, department, criticality

# 3. Velociraptor
# Deploy Velociraptor client via Group Policy
# Server: 3-node cluster (HA)
# Artifacts: Windows.ScheduledTasks, Windows.Memory.Injection, Windows.WMI.Subscriptions
# Hunts: Weekly automated (suspicious tasks, WMI, injection)

# 4. SIEM Integration
# Sysmon → Winlogbeat → Kafka → Sentinel/Splunk
# osquery → Fleet → Kafka → Sentinel/Splunk (JSON)
# Velociraptor → Kafka → Sentinel/Splunk (VQL results)

# 5. Detection Rules (Sigma)
# Process Creation: T1059, T1053, T1003, T1021
# File Creation: T1547, T1105
# Registry: T1547, T1112
# Network: T1021, T1071
# Convert Sigma → Sentinel KQL / Splunk SPL / Chronicle YARA-L

# 6. Validation
# Atomic Red Team: Run all T1059.x, T1053.x, T1003.x
# Verify: Alerts generated, enriched, routed to SOAR
# Purple Team: Collaborative validation with Red Team

# 7. Monitoring
# Daily: Volume per endpoint, Agent health, Parse errors
# Weekly: FP rate, Coverage gaps, New MITRE techniques
```