# SOC Agent Skills

Production-ready skill modules for Microsoft Sentinel, Splunk, and Google Chronicle SIEM engineering: detection-as-code, threat hunting, EDR telemetry, DFIR, CTI, OT/ICS defense, purple teaming, and vulnerability management.

<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"></path><path d="M14 2v4a2 2 0 0 0 2 2h4"></path><path d="M10 9v8"></path><path d="M14 9v8"></path><path d="M18 9v8"></path></svg>License: MIT | <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>10 Skills | <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>Sentinel | <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>Splunk | <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>Chronicle | <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>MITRE ATT&CK | <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; margin-right: 4px;"><circle cx="12" cy="12" r="10"></circle><path d="M9 12l2 2 4-4"></path></svg>Production

---

## Overview

This repository contains 10 modular, vendor-agnostic skill modules for Blue Team SOC operations across three major SIEM platforms. Each skill is a self-contained reference guide with:

- Prerequisites and access requirements: what you need before starting
- Core technical content: deep-dive modules with hands-on labs
- Production-ready code: KQL, SPL, YARA-L, Sigma, Python, PowerShell
- Validation criteria: measurable quality gates
- MITRE ATT&CK mapping: technique coverage per skill
- Cross-references: related skills for learning paths

Use case: onboard analysts, standardize detection engineering, build threat hunting programs, mature SOC capabilities.

---

## Skills Catalog

| # | Skill | Category | Risk | Description |
|---|-------|----------|------|-------------|
| 1 | [SIEM Engineering](siem-engineering-sentinel-splunk-chronicle) | SIEM Architecture | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #dc2626;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> Critical | Multi-platform SIEM architecture (Sentinel/Splunk/Chronicle), OCSF/ASIM/CIM/UDM normalization, detection-as-code CI/CD, log cost optimization |
| 2 | [Detection as Code & Sigma/SOAR](detection-as-code-sigma-soar) | Detection Engineering | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #dc2626;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> Critical | Sigma rule development, CI/CD pipelines, SOAR playbooks, MITRE coverage automation, rule testing frameworks |
| 3 | [EDR Endpoint Telemetry](edr-endpoint-telemetry-engineering) | Endpoint Security | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #dc2626;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> Critical | Sysmon, Elastic Defend, CrowdStrike, Defender for Endpoint, Velociraptor: collection, parsing, detection |
| 4 | [Enterprise DFIR](enterprise-dfir-windows-cloud-linux) | Incident Response | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #dc2626;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> Critical | Windows/Linux/Cloud forensics, timeline analysis, evidence handling, cloud investigation (AWS/Azure/GCP) |
| 5 | [CTI STIX/MISP/OpenCTI](cti-stix-misp-opencti) | Threat Intelligence | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #ea580c;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> High | STIX 2.1, MISP, OpenCTI, TAXII, intel enrichment, IOC sharing, threat modeling |
| 6 | [Network IDS/NSM](network-ids-nsm-zeek-suricata) | Network Security | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #ea580c;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> High | Zeek, Suricata, NetFlow, PCAP analysis, protocol parsing, encrypted traffic analysis |
| 7 | [Purple Team Adversary Emulation](purple-team-adversary-emulation) | Adversary Emulation | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #dc2626;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> Critical | BAS, Caldera, Atomic Red Team, Red Team collaboration, detection validation, ATT&CK mapping |
| 8 | [Vulnerability Management](vulnerability-management-kev-epss-ssvc) | Vuln Management | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #ea580c;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> High | KEV, EPSS, SSVC, risk-based prioritization, patch management, SLAs, reporting |
| 9 | [AD/Entra Hardening & PAM](ad-entra-defensive-hardening-pam) | Identity Security | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #dc2626;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> Critical | Tier 0/1/2 admin, AD CS PKI, BloodHound remediation, PAM (CyberArk/BeyondTrust/Teleport) |
| 10 | [IEC 62443 OT/ICS Defense](iec62443-ot-ics-defense) | OT/ICS Security | <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align: middle; color: #ea580c;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg> High | IEC 62443, Purdue model, OT network monitoring, ICS protocol analysis, safety systems |

---

## Quick Start

### Prerequisites

- Access to at least one SIEM platform (Sentinel, Splunk, or Chronicle)
- MITRE ATT&CK Navigator for coverage mapping
- Git for detection-as-code workflows
- Python 3.10+ for automation scripts

### Repository Structure

```
blue-team-soc/
├── siem-engineering-sentinel-splunk-chronicle/    # SIEM architecture & pipelines
├── detection-as-code-sigma-soar/                   # Sigma rules & SOAR
├── edr-endpoint-telemetry-engineering/             # EDR collection & detection
├── enterprise-dfir-windows-cloud-linux/            # DFIR across environments
├── cti-stix-misp-opencti/                          # Threat intel platforms
├── network-ids-nsm-zeek-suricata/                  # Network monitoring
├── purple-team-adversary-emulation/                # BAS & validation
├── vulnerability-management-kev-epss-ssvc/         # Risk-based vuln mgmt
├── ad-entra-defensive-hardening-pam/               # Identity hardening
└── iec62443-ot-ics-defense/                        # OT/ICS security
```

### Learning Paths

#### SOC analyst to detection engineer

1. SIEM Engineering (foundation)
2. Detection as Code & Sigma/SOAR
3. EDR Endpoint Telemetry
4. Purple Team Adversary Emulation

#### Incident responder to DFIR specialist

1. Enterprise DFIR
2. Network IDS/NSM
3. CTI STIX/MISP/OpenCTI
4. SIEM Engineering (query optimization)

#### Vulnerability manager to risk-based program

1. Vulnerability Management (KEV/EPSS/SSVC)
2. SIEM Engineering (vuln data ingestion)
3. Purple Team (exploit validation)
4. CTI (threat context)

#### OT/ICS security engineer

1. IEC 62443 OT/ICS Defense
2. Network IDS/NSM (OT protocols)
3. SIEM Engineering (OT log sources)
4. Purple Team (ICS adversary emulation)

---

## Platform Coverage Matrix

| Capability | Microsoft Sentinel | Splunk Enterprise | Google Chronicle |
|------------|-------------------|-------------------|------------------|
| Query Language | KQL | SPL | YARA-L 2.0 |
| Data Model | ASIM | CIM | UDM |
| Normalization | ASIM Parsers | CIM Add-ons | UDM Field Mapping |
| Detection Rules | Analytics Rules | Correlation Searches | Rules Engine |
| SOAR | Logic Apps/Playbooks | Splunk SOAR | Chronicle SOAR |
| Threat Intel | Built-in + STIX/TAXII | ES Threat Intel | Built-in + VirusTotal |
| Cost Model | Per GB ingested | Per GB/day indexed | Per GB ingested |
| Deployment | Azure-native | On-prem/Cloud/Hybrid | Cloud-native (GCP) |

All skills provide tri-platform implementations: write once (Sigma), deploy everywhere.

---

## Key Features

### Detection-as-Code First

Sigma rules as source of truth. GitHub Actions CI/CD for validation and conversion. Automated testing against SIEM staging environments. Version-controlled, peer-reviewed, rollback-ready.

### MITRE ATT&CK Native

Every detection tagged with technique IDs. Coverage layer generation (Navigator JSON). Gap analysis with priority scoring. Atomic Red Team validation per technique.

### Cost-Aware Engineering

Log tiering strategies (Hot/Warm/Cold/Archive). Parsing at ingest vs. query-time enrichment. Field reduction over 50% at ingestion. Daily ingestion budgeting with 80% alerts.

### Continuous Validation

Atomic Red Team test execution. SIEM detection verification post-test. False positive tracking dashboards. Detection rule performance SLAs (under 30s Sentinel, under 60s Splunk).

### Enterprise-Grade

RBAC-aware (admin/engineer/analyst roles). Multi-tenant and multi-environment support. Compliance mapping (NIST CSF, ISO 27001, SOC 2). Audit-ready documentation.

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-detection`)
3. Follow the skill template (see any existing skill)
4. Validate with CI/CD pipeline
5. Submit PR with MITRE technique mapping

### Skill Template Requirements

Each skill must include:

- YAML frontmatter (name, description, category, risk, metadata)
- When to Use / Prerequisites / Core Content / Validation / Best Practices / Related Skills / Limitations / Example
- MITRE ATT&CK technique mappings
- Hands-on labs table with difficulty ratings
- Tri-platform code examples (KQL/SPL/YARA-L or Sigma)

---

## Resources

### Official Documentation

- [Microsoft Sentinel Docs](https://learn.microsoft.com/azure/sentinel/)
- [Splunk Docs](https://docs.splunk.com/)
- [Google Chronicle Docs](https://cloud.google.com/chronicle/docs)
- [Sigma Specification](https://github.com/SigmaHQ/sigma/wiki)
- [MITRE ATT&CK](https://attack.mitre.org/)

### Community

- [Sigma Rules Repository](https://github.com/SigmaHQ/sigma)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Caldera](https://github.com/mitre/caldera)
- [Elastic Detection Rules](https://github.com/elastic/detection-rules)

### Training

- [Microsoft Sentinel Training](https://learn.microsoft.com/training/paths/microsoft-sentinel/)
- [Splunk Education](https://www.splunk.com/en_us/training.html)
- [SANS FOR508/SEC555](https://www.sans.org/)

---

## License

MIT License: see [LICENSE](LICENSE) for details.

Free for commercial use, modification, and distribution. Attribution appreciated but not required.

---

## Support

- Issues: [GitHub Issues](https://github.com/wormy638/SOC-Agent-Skills/issues)
- Discussions: [GitHub Discussions](https://github.com/wormy638/SOC-Agent-Skills/discussions)
- Security: Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/wormy638/SOC-Agent-Skills/security/advisories)

---

<div align="center">

Built by SOC practitioners, for SOC practitioners.

Last updated: December 2024 • 10 Skills • 3 Platforms • 1 Mission

</div>