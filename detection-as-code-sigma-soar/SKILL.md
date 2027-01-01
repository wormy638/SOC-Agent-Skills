---
name: detection-as-code-sigma-soar
description: Detection-as-Code with Sigma rules, CI/CD pipelines, ATT&CK coverage mapping, FP tuning, SOAR containment runbooks (replaces threat-hunting)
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
    - "Sigma rule repository (Git)"
    - "SIEM platform (Sentinel, Splunk, Chronicle, Elastic)"
    - "SOAR platform (Sentinel Logic Apps, Splunk SOAR, Chronicle SOAR, Cortex XSOAR, Tines)"
    - "MITRE ATT&CK knowledge"
    - "CI/CD pipeline (GitHub Actions, GitLab CI, Azure DevOps)"
  related_skills:
    - "siem-engineering-sentinel-splunk-chronicle"
    - "edr-endpoint-telemetry-engineering"
    - "network-ids-nsm-zeek-suricata"
    - "cti-stix-misp-opencti"
    - "purple-team-adversary-emulation"
    - "enterprise-dfir-windows-cloud-linux"
  tags:
    - "Detection as Code"
    - "Sigma"
    - "SOAR"
    - "CI/CD"
    - "ATT&CK"
    - "False Positive Tuning"
    - "Containment"
    - "Runbooks"
    - "Threat Hunting"
---

## When to Use

Use this skill when you need to:
- Implement Detection-as-Code workflow (Sigma → CI/CD → SIEM → SOAR)
- Write and maintain Sigma rules with MITRE ATT&CK mapping
- Build CI/CD pipelines for rule validation, testing, deployment
- Map detection coverage to MITRE ATT&CK (gap analysis)
- Tune false positives systematically (baseline, allowlists, enrichment)
- Develop SOAR playbooks for automated containment/response
- Replace ad-hoc threat hunting with systematic detection engineering
- Measure detection maturity (coverage, fidelity, latency)

**Do NOT use for:**
- One-off hunting queries (use SIEM hunting interface)
- SIEM platform administration (see `siem-engineering-sentinel-splunk-chronicle`)
- Threat intelligence ingestion (see `cti-stix-misp-opencti`)

---

## Prerequisites

### Access & Authorization
- **MUST HAVE** Write access to SIEM rule repository
- **MUST HAVE** SOAR playbook development permissions
- **MUST HAVE** CI/CD pipeline admin for deployment
- **MUST NOT** deploy rules without staging validation
- **MUST NOT** enable automated containment without human approval gate

### Technical Baseline
- **Sigma**: YAML rule format, logsource taxonomy, detection logic, modifiers
- **MITRE ATT&CK**: Enterprise matrix, techniques, sub-techniques, data sources
- **CI/CD**: Git, GitHub Actions/GitLab CI/Azure DevOps, testing frameworks
- **SOAR**: Playbook design, actions (block, isolate, enrich, notify), approval gates
- **FP Tuning**: Baseline establishment, allowlist management, enrichment correlation
- **Coverage Mapping**: ATT&CK Navigator layers, coverage percentages, gap prioritization

### Tooling
- **Sigma**: `sigma-cli`, `sigmac`, Sigma VS Code extension, Sigma Rule Manager
- **Conversion**: `sigma convert` (Splunk, Sentinel, Chronicle, Elastic, FortiSIEM, etc.)
- **Testing**: `sigma test`, custom test harnesses, attack simulation (Atomic Red Team)
- **Coverage**: `mitre-attack-navigator`, `attack-coverage` tools, custom dashboards
- **SOAR**: Platform-specific (Logic Apps, Splunk SOAR, Cortex XSOAR, Tines, Chronicle SOAR)
- **Enrichment**: VirusTotal, AbuseIPDB, GreyNoise, Shodan, internal CMDB

---

## Core Content

### 1. Sigma Rule Structure & Best Practices

```yaml
# Sigma Rule Template (Complete)
title: Suspicious PowerShell Download Cradle
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: stable
description: Detects PowerShell download cradles (IEX, Invoke-Expression, Net.WebClient)
references:
  - https://attack.mitre.org/techniques/T1059.001/
  - https://attack.mitre.org/techniques/T1105/
author: SOC Team
date: 2026-12-31
modified: 2026-12-31
logsource:
  category: process_creation
  product: windows
  service: powershell
detection:
  selection_iex:
    Image|endswith: '\powershell.exe'
    CommandLine|contains|all:
      - 'iex'
      - '('
  selection_iex_alias:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: 'iex ('
  selection_netwebclient:
    Image|endswith: '\powershell.exe'
    CommandLine|contains|all:
      - 'net.webclient'
      - 'download'
  selection_invokeexpression:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: 'invoke-expression'
  condition: 1 of selection_*
falsepositives:
  - Legitimate admin scripts using download cradles
  - Software deployment tools (SCCM, Chocolatey)
level: medium
tags:
  - attack.t1059.001
  - attack.t1105
  - attack.execution
  - attack.command_and_control
```

#### Sigma Best Practices
```text
1. **Use Modifiers**: `|contains|all`, `|startswith`, `|endswith`, `|re` for performance
2. **Group Selections**: Logical grouping (selection_*) for readability
3. **Condition Logic**: `1 of selection_*`, `all of them`, `selection and not filter`
3. **Field Consistency**: Use standard field names (Image, CommandLine, ParentImage)
4. **Logsource Specificity**: category + product + service for accurate conversion
5. **False Positive Documentation**: Always list known FPs with mitigation
6. **Level Calibration**: critical/high/medium/low based on fidelity + impact
7. **Tag Completeness**: MITRE ATT&CK tags (technique + tactic)
8. **Rule ID**: UUID v4, immutable once published
```

### 2. CI/CD Pipeline for Detection Rules

```yaml
# .github/workflows/detection-rules.yml
name: Detection Rules Pipeline

on:
  push:
    branches: [main]
    paths:
      - 'rules/**'
      - 'tests/**'
  pull_request:
    paths:
      - 'rules/**'
      - 'tests/**'

env:
  SIGMA_VERSION: "0.23.0"
  TARGET_SIEMS: "sentinel,splunk,chronicle,elastic"

jobs:
  lint:
    name: Lint Sigma Rules
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Setup Python
        uses: actions/setup-python@v5
        with: { python-version: '3.11' }
      - name: Install Sigma
        run: pip install sigma-cli==${{ env.SIGMA_VERSION }} yamllint
      - name: Validate YAML Syntax
        run: yamllint rules/
      - name: Validate Sigma Schema
        run: |
          for rule in rules/**/*.yml; do
            sigma validate --rule "$rule" || exit 1
          done
      - name: Check Required Fields
        run: python scripts/check_required_fields.py rules/

  convert:
    name: Convert to Target SIEMs
    needs: lint
    runs-on: ubuntu-latest
    strategy:
      matrix:
        siem: [sentinel, splunk, chronicle, elastic]
    steps:
      - uses: actions/checkout@v4
      - name: Setup Python
        uses: actions/setup-python@v5
        with: { python-version: '3.11' }
      - name: Install Sigma
        run: pip install sigma-cli==${{ env.SIGMA_VERSION }}
      - name: Convert Rules
        run: |
          mkdir -p output/${{ matrix.siem }}
          sigma convert -t ${{ matrix.siem }} -o output/${{ matrix.siem }}/ rules/
      - name: Upload Artifacts
        uses: actions/upload-artifact@v4
        with:
          name: converted-rules-${{ matrix.siem }}
          path: output/${{ matrix.siem }}/

  test:
    name: Test Rules Against Sample Data
    needs: convert
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Download Test Data
        run: |
          # Download sample logs (Windows, Linux, Network)
          wget -q https://github.com/SigmaHQ/sigma-test-data/releases/latest/download/test-data.zip
          unzip -q test-data.zip -d test-data/
      - name: Run Sigma Tests
        run: |
          sigma test -r rules/ -d test-data/ --format json > test-results.json
      - name: Parse Test Results
        run: python scripts/parse_test_results.py test-results.json
      - name: Fail on Critical Test Failures
        run: |
          FAILURES=$(jq '.failures | length' test-results.json)
          if [ "$FAILURES" -gt 0 ]; then exit 1; fi

  coverage:
    name: MITRE ATT&CK Coverage Analysis
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Generate Coverage Layer
        run: |
          python scripts/generate_coverage.py rules/ > coverage/coverage-layer.json
      - name: Upload Coverage
        uses: actions/upload-artifact@v4
        with:
          name: attack-coverage
          path: coverage/
      - name: Comment PR with Coverage
        if: github.event_name == 'pull_request'
        run: |
          python scripts/coverage_comment.py coverage/coverage-layer.json

  deploy-staging:
    name: Deploy to Staging SIEM
    needs: [convert, test]
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Deploy to Sentinel Staging
        run: |
          az sentinel analytics-rule create --resource-group ${{ secrets.STAGING_RG }} --workspace-name ${{ secrets.STAGING_WS }} --rules @output/sentinel/
      - name: Deploy to Splunk Staging
        run: |
          # Splunk REST API deployment
          python scripts/deploy_splunk.py output/splunk/ ${{ secrets.SPLUNK_STAGING_URL }} ${{ secrets.SPLUNK_TOKEN }}
      - name: Deploy to Chronicle Staging
        run: |
          # Chronicle API deployment
          python scripts/deploy_chronicle.py output/chronicle/ ${{ secrets.CHRONICLE_STAGING_PROJECT }}

  deploy-production:
    name: Deploy to Production SIEM
    needs: deploy-staging
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    environment: production
    steps:
      - name: Manual Approval
        uses: trstringer/manual-approval@v1
        with:
          approvers: soc-leads
          minimum-approvals: 2
      - name: Deploy to Production
        run: |
          # Deploy to production SIEMs with rollback capability
          python scripts/deploy_production.py --rules output/ --rollback-on-failure
```

### 3. MITRE ATT&CK Coverage Mapping

```python
# scripts/generate_coverage.py
import yaml, json, uuid
from collections import defaultdict

def parse_sigma_rules(rules_dir):
    """Parse all Sigma rules, extract MITRE tags"""
    coverage = defaultdict(set)  # technique -> set of rule_ids
    rule_metadata = {}
    
    for rule_file in glob.glob(f"{rules_dir}/**/*.yml", recursive=True):
        with open(rule_file) as f:
            rule = yaml.safe_load(f)
        
        rule_id = rule.get('id', str(uuid.uuid4()))
        tags = rule.get('tags', [])
        
        mitre_tags = [t for t in tags if t.startswith('attack.')]
        for tag in mitre_tags:
            # Normalize: attack.t1059.001 -> T1059.001
            technique = tag.replace('attack.', '').upper()
            coverage[technique].add(rule_id)
        
        rule_metadata[rule_id] = {
            'title': rule.get('title'),
            'level': rule.get('level'),
            'logsource': rule.get('logsource'),
            'techniques': list(coverage.keys())
        }
    
    return coverage, rule_metadata

def generate_navigator_layer(coverage, rule_metadata):
    """Generate MITRE ATT&CK Navigator Layer JSON"""
    techniques = []
    for tech_id, rule_ids in coverage.items():
        # Count rules per technique
        count = len(rule_ids)
        # Determine color intensity based on rule count
        score = min(count * 20, 100)  # Cap at 100
        
        techniques.append({
            "techniqueID": tech_id,
            "score": score,
            "comment": f"{count} rules: {', '.join([rule_metadata[rid]['title'] for rid in rule_ids])}",
            "enabled": True,
            "metadata": [
                {"name": "Rule Count", "value": str(count)},
                {"name": "Rules", "value": ", ".join([rule_metadata[rid]['title'] for rid in rule_ids])}
            ]
        })
    
    layer = {
        "version": "4.5",
        "name": "Sigma Detection Coverage",
        "description": f"Coverage from {len(rule_metadata)} Sigma rules",
        "domain": "mitre-enterprise",
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#ffeb3b", "#ff9800", "#f44336"],
            "minValue": 0,
            "maxValue": 100
        },
        "layout": {"layout": "side"},
        "filters": {"platforms": ["windows", "linux", "mac", "network", "cloud"]}
    }
    return layer

# Generate coverage matrix (Markdown)
def generate_coverage_matrix(coverage):
    # Load ATT&CK Enterprise techniques
    with open('data/enterprise-attack.json') as f:
        attack = json.load(f)
    
    matrix = "| Tactic | Technique | Sub-technique | Rules | Coverage |\n"
    matrix += "|--------|-----------|---------------|-------|----------|\n"
    
    for technique in attack['techniques']:
        tech_id = technique['external_references'][0]['external_id']
        tactic = technique.get('tactic', 'N/A')
        subtech = technique.get('name', '')
        
        rule_count = len(coverage.get(tech_id, set()))
        coverage_pct = "✅" if rule_count > 0 else "❌"
        
        matrix += f"| {tactic} | {tech_id} | {subtech} | {rule_count} | {coverage_pct} |\n"
    
    return matrix
```

### 4. False Positive Tuning Framework

```text
FP Tuning Lifecycle:
1. **Baseline Establishment** (30 days)
   - Deploy rule in "alert only" mode
   - Collect all alerts
   - Classify: True Positive / False Positive / Unknown

2. **Root Cause Analysis**
   - For each FP: Identify triggering condition
   - Categorize: Legitimate admin tool, Business app, Scheduled task, Legit script

3. **Mitigation Strategies** (Priority Order):
   a. **Rule Logic Refinement**: Add exclusions, tighten conditions
   b. **Allowlisting**: Entity-based (user, host, process hash, cert)
   c. **Enrichment Correlation**: Join with CMDB, Vuln data, Threat intel
   d. **Threshold Tuning**: Count, frequency, time windows
   e. **Severity Downgrade**: Reduce alert priority (not suppression)

4. **Allowlist Management**:
   - Centralized allowlist (Git-managed, versioned)
   - Entity types: User, Host, Process Hash, Certificate, Command Line Pattern
   - Expiration: All allowlists have TTL (max 90 days), require re-approval
   - Audit: Quarterly review of all allowlist entries

5. **Enrichment Sources**:
   - Internal: CMDB (host role, owner), Vuln Scanner (asset criticality), AD (user dept, title)
   - External: VirusTotal (file reputation), AbuseIPDB (IP reputation), GreyNoise (benign scanner)

FP Tuning Dashboard (KQL Example):
```kql
// FP Rate Tracking
SecurityAlert
| where AlertName == "Suspicious PowerShell Download Cradle"
| extend 
    Classification = case(
        Tags has "true-positive" ~ "TP",
        Tags has "false-positive" ~ "FP",
        Tags has "benign-positive" ~ "BP",
        "Unclassified"
    )
| summarize 
    Total = count(),
    TP = countif(Classification == "TP"),
    FP = countif(Classification == "FP"),
    BP = countif(Classification == "BP"),
    FP_Rate = round(countif(Classification == "FP") * 100.0 / count(), 1)
    by bin(TimeGenerated, 1d)
| render timechart
```

### 5. SOAR Playbook Development

```yaml
# SOAR Playbook: Contain Compromised Host (Sentinel Logic App / Splunk SOAR / Cortex XSOAR)
playbook:
  name: "Contain Compromised Host"
  id: "contain-host-v1"
  version: "1.0"
  description: "Automated host containment with approval gate"
  trigger:
    type: "alert"
    conditions:
      - severity: ["high", "critical"]
      - tags: ["containment-candidate"]
  
  parameters:
    - name: "host_entity_id"
      type: "entity"
      required: true
    - name: "approval_required"
      type: "boolean"
      default: true
  
  steps:
    - id: "enrich_host"
      name: "Enrich Host Context"
      type: "action"
      action: "get_host_details"
      inputs:
        entity_id: "{{host_entity_id}}"
      outputs:
        hostname: "Hostname"
        ip_address: "IPAddress"
        os: "OS"
        owner: "Owner"
        criticality: "Criticality"
    
    - id: "check_criticality"
      name: "Check Asset Criticality"
      type: "condition"
      condition: "{{criticality}} == 'Tier1'"
      true_branch: "require_director_approval"
      false_branch: "standard_approval"
    
    - id: "require_director_approval"
      name: "Director Approval Required"
      type: "approval"
      approvers: ["director-security"]
      timeout: "30m"
      on_approve: "execute_containment"
      on_reject: "close_alert"
    
    - id: "standard_approval"
      name: "Standard Approval"
      type: "approval"
      approvers: ["soc-lead"]
      timeout: "15m"
      on_approve: "execute_containment"
      on_reject: "close_alert"
    
    - id: "execute_containment"
      name: "Execute Containment"
      type: "parallel"
      branches:
        - name: "Network Isolation"
          steps:
            - action: "firewall_block_host"
              inputs:
                ip: "{{ip_address}}"
                duration: "24h"
                reason: "Automated containment - {{alert_id}}"
            - action: "edr_isolate_host"
              inputs:
                hostname: "{{hostname}}"
                reason: "Automated containment - {{alert_id}}"
        - name: "Account Containment"
          steps:
            - action: "ad_disable_user"
              inputs:
                username: "{{owner}}"
                reason: "Host containment - {{alert_id}}"
            - action: "aad_revoke_sessions"
              inputs:
                user: "{{owner}}"
    
    - id: "post_containment"
      name: "Post-Containment Actions"
      type: "sequential"
      steps:
        - action: "create_ticket"
          inputs:
            title: "Host Contained: {{hostname}}"
            description: "Automated containment executed. Alert: {{alert_id}}"
            priority: "High"
            assignee: "IR-Team"
        - action: "notify_stakeholders"
          inputs:
            channels: ["slack-ir", "email-ir"]
            template: "containment_notification"
        - action: "update_alert"
          inputs:
            alert_id: "{{alert_id}}"
            status: "In Progress"
            tags: ["contained"]
        - action: "schedule_review"
          inputs:
            delay: "4h"
            action: "review_containment"
```

### 6. Threat Hunting → Detection Engineering Migration

```text
Migration Process:
1. **Catalog Hunts**: Document all recurring hunts (query, frequency, findings)
2. **Classify**: 
   - Recurring + High Fidelity → Convert to Detection Rule
   - Ad-hoc / Exploratory → Keep as Hunt
   - Low Fidelity → Archive or Enrich
3. **Convert to Sigma**:
   - Extract detection logic
   - Write Sigma rule with MITRE tags
   - Add to CI/CD pipeline
4. **Validate**: Test against historical data
5. **Deploy**: Through CI/CD to SIEM
6. **Retire Hunt**: Remove from hunt schedule, link to detection rule

Hunt-to-Rule Conversion Template:
```markdown
# Hunt: Suspicious WMI Event Subscription
## Original Query (KQL)
EventLog("Microsoft-Windows-WMI-Activity/Operational")
| where EventID == 5860
| where Filter contains "CommandLine" or Filter contains "PowerShell"

## Sigma Rule
title: Suspicious WMI Event Subscription
id: ...
logsource:
  category: wmi_event_subscription
  product: windows
detection:
  selection:
    EventID: 5860
    Filter|contains|all:
      - "CommandLine"
      - "PowerShell"
  condition: selection
tags:
  - attack.t1546.003
```
```

---

## Validation

### Rule Quality Gates
1. **Schema Valid**: `sigma validate` passes
2. **Conversion Works**: All target SIEMs generate valid queries
3. **Tests Pass**: Sample data produces expected alerts
4. **Coverage Mapped**: MITRE tags present, Navigator layer generated
5. **FP Baseline**: < 5% FP rate after 30 days tuning

### Pipeline Health
1. **PR Validation**: All checks pass before merge
2. **Staging Deployment**: Successful, rules active
3. **Production Deployment**: Manual approval, rollback tested
3. **Rollback Time**: < 5 minutes to previous version

### SOAR Effectiveness
1. **Containment Time**: < 5 minutes from alert to isolation
2. **Approval Rate**: > 90% approvals within SLA
3. **False Containment**: 0 (approval gate prevents)
4. **Playbook Coverage**: Top 20 alerts have playbooks

---

## Best Practices

1. **Sigma First** — Write once, deploy everywhere
2. **Git Everything** — Rules, tests, playbooks, allowlists
3. **Test Before Deploy** — Staging validation mandatory
4. **MITRE Tag Everything** — Coverage analysis depends on it
5. **FP Tuning is Continuous** — Not one-time; monthly review
6. **Allowlists Expire** — Force re-evaluation
7. **SOAR with Gates** — Human approval for containment
8. **Measure What Matters** — Coverage, Fidelity, Latency, Containment Time

---

## Related Skills

- `siem-engineering-sentinel-splunk-chronicle` — SIEM platform specifics
- `edr-endpoint-telemetry-engineering` — EDR log sources for rules
- `network-ids-nsm-zeek-suricata` — Network rules (Zeek/Suricata → Sigma)
- `cti-stix-misp-opencti` — Threat intel enrichment for rules
- `purple-team-adversary-emulation` — Validation via emulation
- `enterprise-dfir-windows-cloud-linux` — DFIR queries as detection logic

---

## Limitations

- **Does not cover**: Behavioral/ML-based detections (platform-specific)
- **Does not cover**: Custom log source parsing (pre-requisite)
- **Does not cover**: SOAR platform administration
- **Tool caveats**:
  - Sigma: Not all SIEM features expressible; platform-specific extensions needed
  - Conversion: Some modifiers don't translate perfectly
  - SOAR: Platform-specific action libraries; playbooks not portable
  - Coverage: MITRE tags don't guarantee detection quality
- **Scale**: 1000+ rules requires dedicated detection engineering team

---

### Example

**Scenario**: Convert "Suspicious Scheduled Task" hunt to production detection + SOAR containment.

```bash
# 1. Hunt Query (KQL) - Running weekly, 5 FPs/week
# 2. Write Sigma Rule
#    - logsource: process_creation, windows
#    - detection: schtasks.exe /create with suspicious args
#    - tags: attack.t1053.005
# 3. CI/CD Pipeline
#    - PR: Lint → Convert → Test → Coverage
#    - Merge: Deploy to Staging Sentinel/Splunk
# 4. FP Tuning (2 weeks)
#    - Baseline: 5 FPs/week
#    - Allowlist: Admin accounts, SCCM server
#    - Enrichment: Join with CMDB (server role)
#    - Result: 0.5 FPs/week
# 4. SOAR Playbook
#    - Trigger: Alert with tag "containment-candidate"
#    - Approval: SOC Lead (Tier 2), Director (Tier 1)
#    - Actions: EDR isolate, Firewall block, AD disable
#    - Ticket: Auto-create in ServiceNow
# 5. Deploy Production
#    - Manual approval (2 SOC leads)
#    - Monitor: Containment time, FP rate
# 6. Retire Hunt
#    - Remove from hunt schedule
#    - Link hunt doc to detection rule
```