---
name: cti-stix-misp-opencti
description: Cyber Threat Intelligence — STIX 2.1, MISP/OpenCTI, Diamond Model/ACH, intel sharing, TTP mapping, enrichment, intel packages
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
    - "MISP or OpenCTI platform deployed"
    - "Threat intel feeds (commercial, ISAC, open source)"
    - "SIEM integration for enrichment"
    - "Analyst training (STIX, Diamond Model, ACH)"
  related_skills:
    - "siem-engineering-sentinel-splunk-chronicle"
    - "detection-as-code-sigma-soar"
    - "edr-endpoint-telemetry-engineering"
    - "network-ids-nsm-zeek-suricata"
    - "enterprise-dfir-windows-cloud-linux"
    - "purple-team-adversary-emulation"
  tags:
    - "CTI"
    - "Cyber Threat Intelligence"
    - "STIX"
    - "MISP"
    - "OpenCTI"
    - "Diamond Model"
    - "ACH"
    - "TTP Mapping"
    - "Intel Sharing"
    - "Enrichment"
---

## When to Use

Use this skill when you need to:
- Build and operate a CTI program with MISP or OpenCTI
- Structure threat intelligence using STIX 2.1 (SDOs, SCOs, SROs)
- Apply structured analytic techniques (Diamond Model, ACH)
- Map adversary TTPs to MITRE ATT&CK
- Enrich alerts/indicators with threat intelligence
- Share intelligence with partners (ISAC, ISAO, TLP)
- Produce intelligence packages (strategic, operational, tactical)
- Automate indicator lifecycle (ingestion, enrichment, scoring, expiration)

**Do NOT use for:**
- Basic IOC lists without context (use blocklists)
- Vulnerability management only (see `vulnerability-management-kev-epss-ssvc`)
- SIEM rule creation only (see `detection-as-code-sigma-soar`)

---

## Prerequisites

### Access & Authorization
- **MUST HAVE** MISP/OpenCTI admin access
- **MUST HAVE** Threat intel feed subscriptions (commercial, ISAC, OSINT)
- **MUST HAVE** SIEM/API integration for enrichment
- **MUST NOT** share intelligence beyond TLP marking
- **MUST NOT** act on single-source intelligence without corroboration

### Technical Baseline
- **STIX 2.1**: SDOs (Indicator, Malware, Tool, Attack-Pattern, Campaign, Intrusion-Set, Threat-Actor, Course-of-Action, Identity, Report, Opinion, Vulnerability), SCOs (File, IPv4/6-Address, Domain-Name, URL, Email-Message, Artifact, Mutex, Windows-Registry-Key, Process, Network-Traffic), SROs (Relationship, Sighting, Bundle, Marking-Definition, Language-Content)
- **MISP**: Events, Attributes, Objects, Galaxies, Tags, Taxonomies, Warninglists, Sightings, Sharing Groups, Sync
- **OpenCTI**: Entities (Knowledge, Observable, Indicator, TTP, Intrusion Set, Malware, Tool, Campaign, Threat Actor), Connectors, Playbooks, Deduplication
- **Diamond Model**: Adversary, Capability, Infrastructure, Victim, Meta-features (Timestamp, Phase, Result, Direction, Methodology)
- **ACH**: Analysis of Competing Hypotheses (Hypotheses, Evidence, Matrix, Inconsistency, Diagnosticity)
- **MITRE ATT&CK**: Enterprise, Mobile, ICS matrices, Navigator layers
- **TLP**: Traffic Light Protocol (Red, Amber, Green, Clear)

### Tooling
- **MISP**: MISP Project, PyMISP, MISP API, MISP-STIX, MISP-Galaxies
- **OpenCTI**: OpenCTI Platform, OpenCTI Python Client, OpenCTI Connectors (MISP, STIX, MITRE, AlienVault, etc.)
- **STIX**: stix2 (Python), STIX Validator, STIX Visualizer
- **Analysis**: Diamond Model templates, ACH matrices (Excel, Python), MITRE ATT&CK Navigator
- **Sharing**: TLP marking, ISAC/ISAO portals, MISP sharing groups, OpenCTI sharing
- **Enrichment**: VirusTotal, AbuseIPDB, GreyNoise, Shodan, Censys, PassiveTotal, internal CMDB

---

## Core Content

### 1. STIX 2.1 Object Model

```json
// STIX Bundle Example (Threat Actor + Malware + Infrastructure)
{
  "type": "bundle",
  "id": "bundle--a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "spec_version": "2.1",
  "objects": [
    {
      "type": "threat-actor",
      "spec_version": "2.1",
      "id": "threat-actor--12345678-1234-1234-1234-123456789012",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "name": "APT29 (Cozy Bear)",
      "description": "Russian SVR-affiliated threat group",
      "threat_actor_types": ["nation-state"],
      "aliases": ["Cozy Bear", "The Dukes", "NOBELIUM"],
      "goals": ["espionage", "credential-access"],
      "sophistication": "expert",
      "resource_level": "government",
      "primary_motivation": "espionage",
      "labels": ["apt"]
    },
    {
      "type": "malware",
      "spec_version": "2.1",
      "id": "malware--abcdefab-cdef-abcd-efab-cdefabcdefab",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "name": "SUNBURST",
      "description": "SolarWinds supply chain backdoor",
      "malware_types": ["backdoor", "trojan"],
      "is_family": true,
      "labels": ["apt", "supply-chain"]
    },
    {
      "type": "tool",
      "spec_version": "2.1",
      "id": "tool--fedcbafe-dcba-fedc-bafe-dcbafe",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "name": "Cobalt Strike",
      "description": "Adversary simulation framework",
      "tool_types": ["remote-access", "command-and-control"],
      "labels": ["c2", "post-exploitation"]
    },
    {
      "type": "infrastructure",
      "spec_version": "2.1",
      "id": "infrastructure--11111111-2222-3333-4444-555555555555",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "name": "C2 Infrastructure",
      "description": "Cobalt Strike C2 servers",
      "infrastructure_types": ["command-and-control"],
      "labels": ["c2"]
    },
    {
      "type": "relationship",
      "spec_version": "2.1",
      "id": "relationship--11111111-2222-3333-4444-555555555555",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "relationship_type": "uses",
      "source_ref": "threat-actor--12345678-1234-1234-1234-123456789012",
      "target_ref": "malware--abcdefab-cdef-abcd-efab-cdefabcdefab"
    },
    {
      "type": "relationship",
      "spec_version": "2.1",
      "id": "relationship--22222222-3333-4444-5555-666666666666",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "relationship_type": "uses",
      "source_ref": "threat-actor--12345678-1234-1234-1234-123456789012",
      "target_ref": "tool--fedcbafe-dcba-fedc-bafe-dcbafe"
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--33333333-4444-5555-6666-777777777777",
      "created": "2026-12-31T10:00:00.000Z",
      "modified": "2026-12-31T10:00:00.000Z",
      "name": "Cobalt Strike C2 IP",
      "description": "Known Cobalt Strike C2 server",
      "indicator_types": ["malicious-activity"],
      "pattern": "[ipv4-addr:value = '203.0.113.45']",
      "pattern_type": "stix",
      "valid_from": "2026-01-01T00:00:00.000Z",
      "labels": ["malicious-activity", "c2"]
    }
  ]
}
```

### 2. MISP Event & Object Structure

```json
// MISP Event (JSON)
{
  "Event": {
    "id": "12345",
    "org_id": "1",
    "date": "2026-12-31",
    "threat_level_id": "1",  // High
    "info": "APT29 Campaign - SUNBURST Supply Chain",
    "published": true,
    "analysis": "2",  // Completed
    "distribution": "3",  // Community
    "timestamp": "1703980800",
    "Attribute": [
      {
        "type": "ip-dst",
        "value": "203.0.113.45",
        "category": "Network activity",
        "comment": "Cobalt Strike C2",
        "to_ids": true,
        "tag": ["APT29", "Cobalt Strike", "C2"]
      },
      {
        "type": "domain",
        "value": "malicious-c2.example.com",
        "category": "Network activity",
        "to_ids": true,
        "tag": ["APT29", "C2"]
      },
      {
        "type": "sha256",
        "value": "a1b2c3d4e5f6...",
        "category": "Artifacts dropped",
        "comment": "SUNBURST payload",
        "to_ids": true,
        "tag": ["SUNBURST", "APT29"]
      }
    ],
    "Object": [
      {
        "name": "malware-sample",
        "meta-category": "file",
        "description": "SUNBURST Backdoor",
        "template_uuid": "malware-sample-template-uuid",
        "Attribute": [
          {"type": "sha256", "value": "a1b2c3d4e5f6...", "category": "Payload delivery"},
          {"type": "filename", "value": "SolarWinds.Orion.Core.BusinessLayer.dll", "category": "Artifacts dropped"},
          {"type": "malware-type", "value": "backdoor", "category": "Payload delivery"}
        ]
      },
      {
        "name": "threat-actor",
        "meta-category": "threat-actor",
        "description": "APT29",
        "Attribute": [
          {"type": "threat-actor", "value": "APT29", "category": "Attribution"},
          {"type": "text", "value": "Russian SVR", "category": "Attribution"}
        ]
      }
    ],
    "Galaxy": [
      {"type": "mitre-attack-pattern", "value": "T1195.001"},
      {"type": "mitre-attack-pattern", "value": "T1195.002"},
      {"type": "mitre-intrusion-set", "value": "APT29"}
    ],
    "Tag": [
      {"name": "tlp:amber"},
      {"name": "APT29"},
      {"name": "SUNBURST"},
      {"name": "supply-chain"}
    ]
  }
}
```

### 3. OpenCTI Entity Modeling

```python
# OpenCTI Python Client Example
from opencti_api_client import OpenCTIApiClient

client = OpenCTIApiClient("https://opencti.example.com", "API_TOKEN")

# Create Threat Actor (Intrusion Set)
apt29 = client.intrusion_set.create(
    name="APT29",
    description="Russian SVR-affiliated threat group",
    aliases=["Cozy Bear", "The Dukes", "NOBELIUM"],
    goals=["espionage", "credential-access"],
    resource_level="government",
    primary_motivation="espionage",
    labels=["apt"]
)

# Create Malware
sunburst = client.malware.create(
    name="SUNBURST",
    description="SolarWinds supply chain backdoor",
    malware_types=["backdoor", "trojan"],
    is_family=True,
    labels=["apt", "supply-chain"]
)

# Create Tool (Cobalt Strike)
cobalt_strike = client.tool.create(
    name="Cobalt Strike",
    description="Adversary simulation framework",
    tool_types=["remote-access", "command-and-control"],
    labels=["c2", "post-exploitation"]
)

# Create Infrastructure (C2)
c2_infra = client.infrastructure.create(
    name="Cobalt Strike C2",
    description="Cobalt Strike C2 servers",
    infrastructure_types=["command-and-control"],
    labels=["c2"]
)

# Create Indicator (C2 IP)
indicator = client.indicator.create(
    name="Cobalt Strike C2 IP",
    description="Known Cobalt Strike C2 server",
    pattern_type="stix",
    pattern="[ipv4-addr:value = '203.0.113.45']",
    valid_from="2026-01-01T00:00:00Z",
    labels=["malicious-activity", "c2"]
)

# Create Relationships
client.stix_core_relationship.create(
    fromType="Intrusion-Set",
    fromId=apt29["id"],
    toType="Malware",
    toId=sunburst["id"],
    relationship_type="uses"
)

client.stix_core_relationship.create(
    fromType="Intrusion-Set",
    fromId=apt29["id"],
    toType="Tool",
    toId=cobalt_strike["id"],
    relationship_type="uses"
)

client.stix_core_relationship.create(
    fromType="Tool",
    fromId=cobalt_strike["id"],
    toType="Infrastructure",
    toId=c2_infra["id"],
    relationship_type="hosted-on"
)

# MITRE ATT&CK Mapping
client.mitre_attack_relation.create(
    fromId=apt29["id"],
    toId="T1195.001",  # Supply Chain Compromise
    relationship_type="uses"
)
```

### 4. Diamond Model Analysis

```text
Diamond Model (APT29 SUNBURST Campaign):

ADVERSARY (A):
- Operator: APT29 (Cozy Bear, The Dukes, NOBELIUM)
- Affiliation: Russian SVR (Foreign Intelligence Service)
- Capability: High (Custom malware, 0-days, supply chain)
- Intent: Espionage, Long-term access, Credential theft

CAPABILITY (C):
- Malware: SUNBURST (SolarWinds Orion backdoor)
- Tools: Cobalt Strike, PowerShell, WMI, Custom loaders
- Techniques: Supply Chain (T1195.001/002), DLL Hijacking (T1574.001), 
  Token Theft (T1528), DCSync (T1003.006), Cloud Email (T1114.002)
- Infrastructure: Compromised SolarWinds build server, 
  C2 domains (avsvmcloud.com, deftsecurity.com), 
  Legitimate cloud services (Azure, AWS, M365)

INFRASTRUCTURE (I):
- Type: Compromised Software Supply Chain (SolarWinds)
- C2: Custom protocol over HTTPS, Domain Fronting (Azure/AWS)
- Domains: avsvmcloud.com, deftsecurity.com, freescanonline.com
- IPs: 203.0.113.45, 198.51.100.100, 192.0.2.200
- Hosting: Legitimate cloud (Azure, AWS), Compromised VPS
- Registration: Privacy-protected, Legitimate registrars

VICTIM (V):
- Targets: US Government (Treasury, Commerce, DHS, State, NIH),
  Tech Companies (Microsoft, FireEye, Malwarebytes, Cisco),
  Critical Infrastructure (Energy, Telecom), Global orgs (18,000+)
- Sector: Government, Technology, Security, Critical Infrastructure
- Geography: Global (US, Europe, Middle East, Asia)
- Profile: High-value targets, SolarWinds Orion users

META-FEATURES:
- Timestamp: March 2020 - December 2020 (Discovery)
- Phase: Initial Access → Persistence → Credential Access → Discovery → Collection → Exfiltration
- Result: Success (Long-term access, Data exfiltration)
- Direction: Victim → Adversary (Data exfil), Adversary → Victim (C2)
- Methodology: Supply Chain → DLL Search Order Hijack → Token Impersonation → Cloud Access
```

### 5. ACH (Analysis of Competing Hypotheses)

```text
ACH Matrix: Attribution of SolarWinds Attack

Hypotheses:
H1: APT29 (Russian SVR) - Primary hypothesis
H2: APT41 (Chinese MSS) - Alternative
H3: Criminal Group (Ransomware) - Alternative
H4: False Flag (Third party framing Russia) - Alternative

Evidence:
E1: Code similarities to known APT29 tools (WellMess, WellMail)
E2: Infrastructure overlaps with previous APT29 campaigns
E3: Targeting aligns with Russian intelligence priorities (US Gov, Tech)
E4: TTPs match APT29 playbook (Token theft, DCSync, Cloud access)
E5: Language artifacts (Russian strings, UTC+3 timezone)
E6: No ransom demand / No monetization (Not criminal)
E7: Supply chain sophistication exceeds known criminal capability
E8: US IC / Allies public attribution to Russian SVR

Matrix (Consistency: C=Consistent, N=Neutral, I=Inconsistent):
        | H1 (APT29) | H2 (APT41) | H3 (Criminal) | H4 (False Flag)
--------|------------|------------|---------------|--------------
E1      | C          | N          | I             | N
E2      | C          | I          | I             | N
E3      | C          | N          | I             | N
E4      | C          | I          | I             | N
E5      | C          | I          | I             | I
E6      | C          | N          | I             | N
E7      | C          | I          | I             | N
E8      | C          | I          | I             | N

Diagnosticity: E1, E2, E4, E8 highly diagnostic for H1
Conclusion: H1 (APT29) strongly supported; H2-H4 inconsistent with majority of evidence
Confidence: High (Multiple independent sources, diagnostic evidence)
```

### 6. Intelligence Sharing & Enrichment

```text
TLP (Traffic Light Protocol) Marking:
- TLP:RED - Not for disclosure, restricted to participants only
- TLP:AMBER - Limited disclosure, need-to-know within organization
- TLP:GREEN - Limited disclosure, community-wide
- TLP:CLEAR - Unlimited disclosure, public

MISP Sharing Groups:
- Internal: SOC, IR, Hunt, Vuln Mgmt (TLP:AMBER)
- ISAC/ISAO: Financial Services ISAC, Health ISAC, Energy ISAC (TLP:AMBER)
- Partners: Trusted vendors, MSSP, Law Enforcement (TLP:AMBER/RED)
- Community: MISP Community, OpenCTI Community (TLP:GREEN)

Enrichment Pipeline (Automated):
1. **Ingestion**: MISP/OpenCTI receives feed (STIX, MISP, CSV, API)
2. **Deduplication**: Hash-based (indicators), UUID-based (objects)
3. **Enrichment**:
   - Internal: CMDB (asset criticality, owner), Vuln Scanner (exploitability)
   - External: VirusTotal (maliciousness), AbuseIPDB (reputation), GreyNoise (benign), PassiveTotal (infrastructure)
   - Behavioral: MITRE ATT&CK mapping, Kill Chain phase
4. **Scoring**: Confidence (0-100), Severity (Critical/High/Medium/Low), TLP
5. **Tagging**: MITRE ATT&CK, Kill Chain, TLP, Source, Campaign
6. **Distribution**: Push to SIEM (blocklists), EDR (allow/block), Firewall, SOAR
7. **Expiration**: Auto-expire based on type (IP: 30d, Domain: 90d, Hash: 1yr)
8. **Sighting**: Track sightings in SIEM/EDR, update confidence

Enrichment API Example (Python):
```python
def enrich_indicator(indicator):
    # Internal
    asset = cmdb.lookup(indicator.value)
    vuln = vuln_scanner.check(indicator.value)
    
    # External
    vt = virustotal.lookup(indicator.value)
    abuseipdb = abuseipdb.lookup(indicator.value)
    greynoise = greynoise.lookup(indicator.value)
    
    # Scoring
    score = calculate_confidence(vt, abuseipdb, greynoise, asset, vuln)
    
    # Tagging
    tags = map_mitre_techniques(indicator)
    tags.append(f"tlp:{indicator.tlp}")
    
    return {
        "confidence": score,
        "tags": tags,
        "enrichment": {"vt": vt, "abuseipdb": abuseipdb, "greynoise": greynoise}
    }
```

### 7. Intelligence Products

```text
Intelligence Product Types:

1. **Strategic** (Executive/Board)
   - Frequency: Quarterly/Annual
   - Content: Threat landscape, Risk trends, Investment priorities
   - Format: Executive Summary (2-3 pages), Risk Heat Map
   - Audience: CISO, CRO, Board, CEO

2. **Operational** (SOC/IR/Hunt Managers)
   - Frequency: Weekly/Bi-weekly
   - Content: Active campaigns, New TTPs, Infrastructure changes, Campaign tracking
   - Format: Threat Bulletin (5-10 pages), ATT&CK Navigator Layer
   - Audience: SOC Lead, IR Lead, Hunt Lead, Vuln Mgmt

3. **Tactical** (Analysts/Engineers)
   - Frequency: Daily/Real-time
   - Content: New indicators, Rule updates, Enrichment results, Sightings
   - Format: Indicator Feed (STIX/CSV), Sigma Rules, SOAR Playbook Updates
   - Audience: SOC Analysts, Detection Engineers, SOAR Engineers

4. **Technical** (DFIR/Malware Analysts)
   - Frequency: Per Incident/Campaign
   - Content: Malware analysis, Infrastructure mapping, Attribution, YARA rules
   - Format: Technical Report, YARA Rules, STIX Bundle, PCAP
   - Audience: IR Team, Malware Analysts, Threat Hunters
```

---

## Validation

### CTI Program Maturity
1. **Feed Coverage**: > 10 sources (Commercial, ISAC, OSINT, Internal)
2. **Enrichment Rate**: > 90% indicators enriched within 1 hour
3. **Deduplication**: < 5% duplicate indicators
4. **Sharing**: Active participation in ≥ 2 ISAC/ISAO
5. **Integration**: SIEM/EDR/Firewall/SOAR consuming indicators

### Analysis Quality
1. **Structured Analytics**: Diamond Model/ACH used for major attributions
2. **MITRE Mapping**: > 90% indicators mapped to ATT&CK
3. **Confidence Scoring**: All indicators have confidence score
4. **TLP Compliance**: No TLP violations in sharing
5. **Feedback Loop**: Sightings update confidence, expiration respected

### Operational Metrics
1. **Time to Enrich**: < 15 minutes (automated)
2. **Time to Deploy**: < 1 hour (indicator → SIEM/EDR)
3. **False Positive Rate**: Enrichment reduces FP by > 50%
4. **Intel Utilization**: > 80% indicators generate sightings within 30 days

---

## Best Practices

1. **STIX First** — Structure all intel as STIX 2.1
2. **Diamond Model for Attribution** — Structured, repeatable
3. **ACH for Competing Hypotheses** — Avoid confirmation bias
4. **Automate Enrichment** — Internal + External, scored, tagged
5. **TLP Discipline** — Mark everything, enforce in sharing
6. **Feedback Loops** — Sightings → Confidence → Expiration
7. **Productize Output** — Strategic/Operational/Tactical/Technical
8. **Share Responsibly** — ISAC/ISAO, TLP, bilateral agreements

---

## Related Skills

- `siem-engineering-sentinel-splunk-chronicle` — SIEM enrichment
- `detection-as-code-sigma-soar` — Indicators → Rules → SOAR
- `edr-endpoint-telemetry-engineering` — EDR sightings
- `network-ids-nsm-zeek-suricata` — Network indicators
- `enterprise-dfir-windows-cloud-linux` — DFIR intel consumption
- `purple-team-adversary-emulation` — TTP validation

---

## Limitations

- **Does not cover**: Threat intel platform administration (MISP/OpenCTI ops)
- **Does not cover**: OSINT collection automation (separate skill)
- **Does not cover**: Malware analysis (static/dynamic) — separate skill
- **Tool caveats**:
  - MISP: PHP-based; performance at scale; sync conflicts
  - OpenCTI: GraphQL API; Elasticsearch dependency; resource intensive
  - STIX 2.1: Complex; not all tools fully compliant
  - Diamond Model/ACH: Analyst-intensive; not automated
  - Sharing: Legal/regulatory barriers (GDPR, CLOUD Act)
- **Scale**: 1M+ indicators requires dedicated platform, automation

---

### Example

**Scenario**: Process new APT29 campaign intel from commercial feed.

```bash
# 1. Ingestion (Automated)
# MISP: Pull STIX bundle from feed API → Create Event + Objects
# OpenCTI: Connector imports STIX → Creates Entities + Relations

# 2. Deduplication
# Hash-based: File hashes, IP addresses
# UUID-based: Threat Actor, Malware, Tool, Infrastructure

# 3. Enrichment (Parallel)
# Internal: CMDB (Is IP in our range?), Vuln Scanner (Exploitable?)
# External: VT (Malicious?), AbuseIPDB (Abuse?), GreyNoise (Benign scanner?)
# Behavioral: ATT&CK Mapping (T1195, T1505, T1574)

# 3. Scoring & Tagging
# Confidence: 85 (High - Multiple sources, known TTPs)
# Severity: Critical (Active campaign, Supply chain)
# TLP: AMBER (Need-to-know)
# Tags: APT29, SUNBURST, Supply-Chain, T1195.001, T1195.002

# 4. Distribution
# SIEM: Indicator feed (IP, Domain, Hash) → Blocklist/Alertlist
# EDR: Hash allow/block, Network indicator
# Firewall: IP/Domain block
# SOAR: Enrichment for alerts

# 5. Intelligence Products
# Tactical: Indicator feed (STIX/CSV) updated hourly
# Operational: Threat Bulletin (Weekly) - Campaign update
# Strategic: Quarterly Report - APT29 trends, Supply chain risk
# Technical: Malware Analysis Report - SUNBURST deep dive

# 6. Feedback
# Sightings: SIEM/EDR matches → Update confidence, Reset expiration
# Expiration: Auto-expire (IP 30d, Domain 90d, Hash 1yr)
# Sharing: Push to FS-ISAC, Energy ISAC (TLP:AMBER)
```