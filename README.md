# 🛡️ SOC Agent Skills

> Agentic skills engineered for Microsoft Sentinel, Splunk, and Google Chronicle SIEM engineering: detection-as-code, threat hunting, EDR telemetry, DFIR, CTI, OT/ICS defense, purple teaming, and vulnerability management.  
> **10 Skills** · **3 SIEM Platforms** · **100+ MITRE ATT&CK Techniques** · **Production-Ready KQL/SPL/YARA-L/Sigma** · Authored to [SKILL.md](SKILL.md) standard

Every skill bundles:
- 📄 **`SKILL.md`** — Operating rules, prerequisites, core content, validation criteria, MITRE ATT&CK mappings, cross-references, and limitations.
- 📚 **`references/*.md`** — Deep-dive technical reference guides (zero docs-only stubs).
- 🐍 **`scripts/*.py`** — Python 3.10+ standard-library helper scripts with `--help` and offline `--demo` modes.

---

## 🚀 How to Use

### Option 1: Use Standalone (Any AI Coding Agent or CLI)

Each skill directory under `skills/<skill-name>/` is completely self-contained (`SKILL.md` + `references/` + `scripts/`) and works independently with any agent that supports the `SKILL.md` standard (Google Antigravity, Claude Code, Codex, Cursor, Gemini CLI, etc.).

1. **Clone this repository:**
   ```bash
   git clone https://github.com/wormy638/SOC-Agent-Skills.git
   cd SOC-Agent-Skills
   ```

2. **Install one or all skills into your agent's skills directory:**
   - **Google Antigravity (global):** copy `skills/<skill-name>` into `~/.gemini/config/skills/`
   - **Claude Code (global / project):** copy `skills/<skill-name>` into `~/.claude/skills/` or `.claude/skills/`
   - **Cursor / Codex / Gemini CLI:** copy `skills/<skill-name>` into your workspace's `.cursor/skills/` or `.agents/skills/` folder

   ```bash
   # Example: install a single skill globally for Antigravity
   cp -r skills/siem-engineering-sentinel-splunk-chronicle ~/.gemini/config/skills/

   # Example: install all 10 skills globally
   cp -r skills/* ~/.gemini/config/skills/
   ```

3. **Run any Python helper script directly (no `pip install` required):**
   Every helper script uses Python 3.10+ standard library only and includes an offline `--demo` mode:
   ```bash
   python3 skills/siem-engineering-sentinel-splunk-chronicle/scripts/log_cost_optimizer.py --demo
   python3 skills/detection-as-code-sigma-soar/scripts/sigma_validator.py --demo
   python3 skills/edr-endpoint-telemetry-engineering/scripts/sysmon_parser.py --demo
   ```

---

## 🌐 SOC Detection & Response Engineering (10 Skills)

| # | Skill | Platforms / Standards | What It Covers | Helper Scripts |
| :-: | :--- | :--- | :--- | :--- |
| 1 | 🏗️ **[siem-engineering-sentinel-splunk-chronicle](siem-engineering-sentinel-splunk-chronicle/SKILL.md)** | Microsoft Sentinel (KQL/ASIM), Splunk Enterprise (SPL/CIM), Google Chronicle (YARA-L 2.0/UDM) | Multi-platform SIEM architecture, OCSF/ASIM/CIM/UDM normalization, detection-as-code CI/CD pipelines, log tiering (Hot/Warm/Cold/Archive), parsing at ingest vs. query-time, field reduction >50%, daily ingestion budgeting, RBAC-aware roles, multi-tenant support, compliance mapping (NIST CSF, ISO 27001, SOC 2). | `log_cost_optimizer.py`<br>`asim_mapper.py` |
| 2 | 🎯 **[detection-as-code-sigma-soar](detection-as-code-sigma-soar/SKILL.md)** | Sigma, SOAR (Logic Apps, Splunk SOAR, Chronicle SOAR), GitHub Actions CI/CD | Sigma rule development lifecycle, rule testing frameworks, CI/CD validation & conversion pipelines, MITRE ATT&CK coverage automation, SOAR playbook authoring, false positive tracking, detection rule performance SLAs (<30s Sentinel, <60s Splunk), version-controlled peer-reviewed rollback-ready. | `sigma_validator.py`<br>`mitre_coverage.py` |
| 3 | 🖥️ **[edr-endpoint-telemetry-engineering](edr-endpoint-telemetry-engineering/SKILL.md)** | Sysmon, Elastic Defend, CrowdStrike, Defender for Endpoint, Velociraptor | EDR collection & parsing strategies, Sysmon event ID optimization, Elastic Defend policy tuning, CrowdStrike FDR/ZTA, Defender for Endpoint ATP, Velociraptor artifact collection, process tree reconstruction, command-line auditing, DLL hijack detection, living-off-the-land binary hunting. | `sysmon_parser.py`<br>`process_tree_builder.py` |
| 4 | 🔍 **[enterprise-dfir-windows-cloud-linux](enterprise-dfir-windows-cloud-linux/SKILL.md)** | Windows, Linux, AWS, Azure, GCP, KAPE, Velociraptor, Plaso, Hayabusa | Cross-platform forensics: Windows (EVTX, MFT, USN Jrnl, Prefetch, SRUM, Amcache), Linux (auditd, systemd, /var/log, ext4 inodes), Cloud (CloudTrail, Azure Activity Log, GCP Audit Logs), timeline analysis (Plaso/log2timeline), evidence handling & chain of custody, cloud investigation playbooks. | `timeline_correlator.py`<br>`cloud_evidence_collector.py` |
| 5 | 📡 **[cti-stix-misp-opencti](cti-stix-misp-opencti/SKILL.md)** | STIX 2.1, MISP, OpenCTI, TAXII 2.1, MITRE ATT&CK, STIX Patterning | Threat intel platform deployment, STIX 2.1 object modeling (SDOs/SCOs), MISP instance hardening, OpenCTI graph analytics, TAXII collection/pull, IOC enrichment pipelines, threat modeling (Diamond Model, Kill Chain), intel sharing communities, STIX patterning for detection. | `stix_bundle_validator.py`<br>`ioc_enricher.py` |
| 6 | 🌐 **[network-ids-nsm-zeek-suricata](network-ids-nsm-zeek-suricata/SKILL.md)** | Zeek, Suricata, NetFlow/IPFIX, PCAP, TLS 1.3, JA3/JA3S | Network protocol parsing (Zeek scripts), Suricata rule development (multi-threading, Hyperscan), encrypted traffic analysis (JA3 fingerprinting, SNI extraction), NetFlow/IPFIX collector design, PCAP triage workflows, protocol anomaly detection, east-west visibility, sensor placement strategy. | `zeek_log_parser.py`<br>`ja3_fingerprinter.py` |
| 7 | ⚔️ **[purple-team-adversary-emulation](purple-team-adversary-emulation/SKILL.md)** | BAS, Caldera, Atomic Red Team, MITRE ATT&CK, Red Team collaboration | Breach & Attack Simulation platforms, Caldera adversary profiles, Atomic Red Team test execution, detection validation methodology, ATT&CK technique mapping per test, Red/Blue collaboration workflows, continuous validation pipelines, false positive reduction, detection rule performance tracking. | `atomic_test_runner.py`<br>`detection_validator.py` |
| 8 | 📊 **[vulnerability-management-kev-epss-ssvc](vulnerability-management-kev-epss-ssvc/SKILL.md)** | CISA KEV, EPSS, SSVC, CVE, NVD, patch management | Risk-based prioritization: KEV exploitation evidence, EPSS probability scoring, SSVC decision trees (DECIDE/TAG/DEPLOY/TRACK), patch management SLAs, compensating controls, vulnerability reporting dashboards, asset criticality weighting, exception management workflows. | `kev_epss_correlator.py`<br>`ssvc_decision_tree.py` |
| 9 | 🔐 **[ad-entra-defensive-hardening-pam](ad-entra-defensive-hardening-pam/SKILL.md)** | AD Tier 0/1/2, AD CS PKI, Entra ID, BloodHound, CyberArk, BeyondTrust, Teleport | Tiered administration model, AD CS PKI hardening (ESC1-ESC11), Entra ID Conditional Access, BloodHound attack path remediation, PAM deployment (CyberArk/BeyondTrust/Teleport), Just-In-Time access, LAPS, tier isolation, Kerberos delegation hardening, Golden Ticket mitigation. | `bloodhound_path_analyzer.py`<br>`tier0_auditor.py` |
| 10 | ⚙️ **[iec62443-ot-ics-defense](iec62443-ot-ics-defense/SKILL.md)** | IEC 62443, Purdue Model, OT protocols (Modbus, DNP3, OPC UA, PROFINET), Safety systems | IEC 62443 SL/CL mapping, Purdue model segmentation (L0-L5), OT network monitoring (passive/active), ICS protocol deep packet inspection, safety system isolation (SIL), IT/OT convergence risks, historian/engineering workstation hardening, incident response in OT environments. | `purdue_mapper.py`<br>`ics_protocol_analyzer.py` |

---

## ✅ Security & Quality Assurance

- **Zero unsafe execution patterns** across all Python helper scripts (no `eval`/`exec`, `subprocess`/`shell=True`, `pickle`, or hardcoded credentials).
- **Hardened file & network handling:** Output path-traversal guards (`is_relative_to`), strict HTTPS origin validation on paginated API calls, XML `DOCTYPE`/`ENTITY` rejection against entity-expansion DoS.
- **Offline verification:** Every script compiles cleanly (`python -m py_compile`) and runs offline via `--help` and `--demo`.
- **MITRE ATT&CK native:** Every detection tagged with technique IDs; coverage layer generation (Navigator JSON); gap analysis with priority scoring; Atomic Red Team validation per technique.
- **Cost-aware engineering:** Log tiering strategies, parsing at ingest vs. query-time enrichment, field reduction >50% at ingestion, daily ingestion budgeting with 80% alert coverage.
- **Continuous validation:** Atomic Red Team test execution, SIEM detection verification post-test, false positive tracking dashboards, detection rule performance SLAs.

---

## 📚 Resources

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

## 📄 License

MIT License: see [LICENSE](LICENSE) for details.

Free for commercial use, modification, and distribution. Attribution appreciated but not required.

---

## 🆘 Support

- Issues: [GitHub Issues](https://github.com/wormy638/SOC-Agent-Skills/issues)
- Discussions: [GitHub Discussions](https://github.com/wormy638/SOC-Agent-Skills/discussions)
- Security: Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/wormy638/SOC-Agent-Skills/security/advisories)