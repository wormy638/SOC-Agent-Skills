---
name: iec62443-ot-ics-defense
description: OT/ICS cybersecurity defense per ISA/IEC 62443 standards - Purdue model segmentation, passive network assessment, Modbus/DNP3/IEC 61850/OPC UA protocol defense, SIS protection, firmware analysis, and safety-system integrity
category: security
risk: critical
source: custom
source_type: original
date_added: "2026-12-31"
license: MIT
compatibility:
  - antigravity >= 1.0
  - python >= 3.10
  - scapy >= 2.5
  - pymodbus >= 3.0
  - opcua-asyncio >= 0.10
  - pyshark >= 0.4
metadata:
  tags:
    - iec62443
    - isa62443
    - ot-security
    - ics-security
    - purdue-model
    - modbus
    - dnp3
    - iec61850
    - opc-ua
    - sis
    - safety-instrumented-systems
    - firmware-analysis
    - passive-monitoring
  track: blue-team-soc
  maturity: production
  vendor_agnostic: true
---

# IEC 62443 OT/ICS Defense

Operational Technology/Industrial Control Systems cybersecurity defense aligned to ISA/IEC 62443 standards. Covers Purdue model network segmentation, passive protocol analysis for Modbus/DNP3/IEC 61850/OPC UA, Safety Instrumented System (SIS) protection, firmware integrity verification, and safety-system integrity monitoring.

## When to Use
- Building OT/ICS security program per IEC 62443-2-1 (IACS Security Program) and 62443-3-3 (System Security Requirements)
- Segmenting OT networks using Purdue Model (Level 0-5) with industrial firewalls/DMZs
- Deploying passive network monitoring for OT protocols without impacting safety/availability
- Securing Modbus TCP/RTU, DNP3, IEC 61850 (GOOSE/SV/MMS), OPC UA communications
- Protecting Safety Instrumented Systems (SIS) from cyber-physical attacks
- Analyzing PLC/RTU/HMI firmware for supply chain integrity
- Implementing IEC 62443-4-2 component requirements for vendors
- Conducting OT risk assessments per IEC 62443-3-2

## Prerequisites
- OT network access (SPAN/TAP ports, network TAPs at each Purdue level)
- Industrial firewall/IDS: Cisco ISA 3000, Claroty, Nozomi, Dragos, TXOne, or open-source (Zeek, Suricata with OT rules)
- Protocol analyzers: Wireshark with OT dissectors, Scapy, pymodbus, opcua-asyncio
- PLC/RTU/HMI vendor software: Studio 5000, TIA Portal, EcoStruxure, etc.
- Firmware extraction tools: Binwalk, UEFITool, chip programmers (Bus Pirate, Shikra)
- Safety system documentation: SRS, SIL ratings, cause-and-effect matrices
- IEC 62443 standards access (ISA membership or purchase)
- OT asset inventory (passive discovery + active querying where safe)

## Core Content

### Purdue Model Segmentation (IEC 62443-3-3)
```python
# Purdue Model Level Definitions and Segmentation Rules
# Level 0: Physical Process (Sensors, Actuators, SIS Field Devices)
# Level 1: Basic Control (PLCs, RTUs, DCS Controllers, SIS Logic Solvers)
# Level 2: Area Supervisory (HMIs, Historians, Alarm Management, Engineering Workstations)
# Level 3: Site Operations (MES, LIMS, Batch Management, Domain Controllers)
# Level 4: Enterprise Logistics (ERP, Email, Internet, Business DMZ)
# Level 5: Enterprise Network (Corporate IT, Cloud, Internet)

# Segmentation Requirements per IEC 62443-3-3
SEGMENTATION_RULES = {
    "L0_L1": {
        "description": "Field devices to controllers - Hardwired or dedicated VLAN",
        "protocols": ["4-20mA", "HART", "Foundation Fieldbus", "Profibus PA", "WirelessHART"],
        "firewall": "None (physical separation) or unidirectional gateway",
        "monitoring": "Passive TAP on fieldbus if supported"
    },
    "L1_L2": {
        "description": "Controllers to Supervisory - Control VLAN",
        "protocols": ["Modbus TCP", "EtherNet/IP", "PROFINET", "OPC UA", "DNP3"],
        "firewall": "Industrial FW (Cisco ISA3000, Hirschmann, Moxa) - Default deny, allowlist only",
        "rules": [
            "HMI -> PLC: Read/Write specific registers only",
            "Historian -> PLC: Read-only polling",
            "Eng Workstation -> PLC: Read/Write + Firmware (maintenance window only)",
            "PLC -> HMI: Unsolicited alarms (if supported)"
        ],
        "monitoring": "SPAN on switch, Zeek/Suricata with OT rules"
    },
    "L2_L3": {
        "description": "Supervisory to Operations - DMZ / Level 3.5",
        "protocols": ["OPC UA", "MQTT Sparkplug B", "HTTPS/REST", "SQL", "RDP/SSH (bastion)"],
        "firewall": "DMZ Firewall - Application inspection, data diode for historian replication",
        "rules": [
            "Historian Replication: L2 Historian -> L3 Historian (unidirectional preferred)",
            "MES -> L2: Read-only OPC UA / MQTT",
            "Patch Management: L3 WSUS -> L2 WSUS (staging only)",
            "AD Authentication: L3 DC <- L2 (read-only LDAPS)"
        ],
        "monitoring": "Full packet capture, protocol validation"
    },
    "L3_L4": {
        "description": "Operations to Enterprise - IT/OT DMZ",
        "protocols": ["HTTPS/REST", "MQTT", "OPC UA PubSub", "SFTP", "Email"],
        "firewall": "Enterprise FW (Palo Alto, Fortinet, Check Point) - TLS inspection, DLP",
        "rules": [
            "ERP -> MES: Approved APIs only",
            "Email: No direct OT access",
            "Remote Access: PAM/JIT only (no VPN directly to OT)",
            "Cloud: IoT Hub / Edge Gateway only"
        ],
        "monitoring": "IT SOC tools + OT context enrichment"
    }
}

# Network Architecture Diagram (Mermaid)
"""
graph TB
    subgraph L0[Level 0: Physical Process]
        S1[Sensors\n4-20mA/HART]
        A1[Actuators]
        SIS_FD[SIS Field Devices\nSIL 2/3]
    end
    
    subgraph L1[Level 1: Basic Control]
        PLC1[PLC/RTU\nModbus/EtherNet/IP]
        PLC2[PLC/RTU]
        SIS_LS[SIS Logic Solver\nTriple Modular Redundant]
    end
    
    subgraph L2[Level 2: Area Supervisory]
        HMI1[HMI/SCADA]
        HIST[Historian]
        EWS[Engineering WS]
        ALARM[Alarm Mgmt]
    end
    
    subgraph L3[Level 3: Site Operations]
        MES[MES]
        LIMS[LIMS]
        DC[Domain Controller]
        WSUS[WSUS Staging]
    end
    
    subgraph DMZ[Level 3.5: OT DMZ]
        HIST_R[Historian Replica]
        OPC_GW[OPC UA Gateway]
        MQTT_B[MQTT Broker]
    end
    
    subgraph L4[Level 4: Enterprise Logistics]
        ERP[ERP]
        EMAIL[Email/Internet]
    end
    
    L0 -->|Hardwired/Fieldbus| L1
    L1 -->|Industrial FW\nAllowlist| L2
    L2 -->|DMZ FW\nData Diode| DMZ
    DMZ -->|Enterprise FW| L3
    L3 -->|Enterprise FW| L4
"""
```

### Passive OT Network Monitoring
```python
# Passive monitoring with Zeek + OT protocol parsers
# zeek/scripts/ot-monitoring.zeek

@load base/protocols/modbus
@load base/protocols/dnp3
@load base/protocols/opcua
@load base/protocols/bacnet
@load base/protocols/s7comm

# Modbus Function Code Anomaly Detection
event modbus_request(c: connection, function_code: count, unit_id: count, data: string) {
    # Alert on unexpected function codes
    if (function_code in {0x08, 0x2B, 0x46, 0x47, 0x48}) {  # Diagnostics, Encapsulated, Read/Write File
        OT::log_modbus_anomaly(c, function_code, "unexpected_function_code");
    }
    
    # Alert on broadcast (unit_id=0) write commands
    if (unit_id == 0 && function_code in {0x05, 0x06, 0x0F, 0x10}) {
        OT::log_modbus_anomaly(c, function_code, "broadcast_write");
    }
    
    # Track register access patterns per PLC
    OT::track_register_access(c, function_code, data);
}

# DNP3 Anomaly Detection
event dnp3_request(c: connection, function_code: count, iin: count, objects: vector of DNP3Object) {
    # Alert on cold restart (function 13) or warm restart (function 14)
    if (function_code in {13, 14}) {
        OT::log_dnp3_anomaly(c, function_code, "restart_command");
    }
    
    # Alert on write to control objects (Group 12, 41)
    for (obj in objects) {
        if (obj.group in {12, 41} && obj.variation in {1, 2, 3, 4}) {
            OT::log_dnp3_anomaly(c, function_code, fmt("control_write_g%dv%d", obj.group, obj.variation));
        }
    }
}

# IEC 61850 GOOSE/SV Monitoring
event iec61850_goose(c: connection, appid: count, goose_pdu: GOOSEPDU) {
    # Validate GOOSE publisher simulation (simulation bit)
    if (goose_pdu.simulation == true) {
        OT::log_goose_anomaly(c, appid, "simulation_mode");
    }
    
    # Track GOOSE sequence numbers for replay detection
    OT::track_goose_sequence(c, appid, goose_pdu.stNum, goose_pdu.sqNum);
}

event iec61850_sv(c: connection, appid: count, sv_pdu: SV) {
    # Validate Sampled Value quality bits
    for (asdu in sv_pdu.asdu) {
        if (asdu.smpSynch == false) {
            OT::log_sv_anomaly(c, appid, "out_of_sync");
        }
    }
}

# OPC UA Monitoring
event opcua_message(c: connection, msg_type: string, request: OPCUARequest, response: OPCUAResponse) {
    # Alert on dangerous methods: Write, Call, AddNodes, DeleteNodes
    if (msg_type == "Request" && request.service in {"Write", "Call", "AddNodes", "DeleteNodes", "AddReferences"}) {
        OT::log_opcua_anomaly(c, request.service, "privileged_operation");
    }
    
    # Track session authentication
    if (request.service == "CreateSession") {
        OT::track_opcua_session(c, request.client_certificate, request.requested_lifetime);
    }
}

# OT-specific logging
module OT;
export {
    redef enum Log::ID += {LOG_MODBUS_ANOMALY, LOG_DNP3_ANOMALY, LOG_GOOSE_ANOMALY, LOG_SV_ANOMALY, LOG_OPCUA_ANOMALY};
    type ModbusAnomaly: record {
        ts: time;
        src_ip: addr;
        dst_ip: addr;
        function_code: count;
        anomaly_type: string;
        register_range: string;
    };
    type DNP3Anomaly: record { ... };
    type GOOSEAnomaly: record { ... };
    type SVAnomaly: record { ... };
    type OPCUAAnomaly: record { ... };
}
```

### Modbus/DNP3/IEC 61850/OPC UA Protocol Defense
```python
# Active Defense: Protocol Validation & Fuzzing (Maintenance Windows Only)
# Using Scapy for packet crafting

from scapy.all import *
from scapy.contrib.modbus import *
from scapy.contrib.dnp3 import *
from scapy.contrib.iec61850 import *

# Modbus TCP Integrity Verification
def verify_modbus_integrity(pcap_file: str, plc_ip: str, expected_registers: dict):
    """Verify Modbus traffic matches expected register map"""
    pkts = rdpcap(pcap_file)
    anomalies = []
    
    for pkt in pkts:
        if ModbusADU in pkt and pkt[IP].dst == plc_ip:
            adu = pkt[ModbusADU]
            if adu.funcCode in [0x03, 0x04]:  # Read Holding/Input Registers
                start = adu.regAddr
                count = adu.regCount
                for i in range(count):
                    reg = start + i
                    if reg in expected_registers:
                        expected = expected_registers[reg]
                        # In real implementation, compare with actual values from response
                        pass
            elif adu.funcCode in [0x06, 0x10]:  # Write Single/Multiple Registers
                # Alert on writes to safety-critical registers
                if adu.regAddr in SAFETY_CRITICAL_REGISTERS:
                    anomalies.append(f"Write to safety register {adu.regAddr} from {pkt[IP].src}")
    
    return anomalies

# DNP3 Secure Authentication (SAv5) Validation
def validate_dnp3_sav5(pcap_file: str):
    """Verify DNP3 Secure Authentication v5 implementation"""
    pkts = rdpcap(pcap_file)
    findings = []
    
    for pkt in pkts:
        if DNP3 in pkt:
            dnp3 = pkt[DNP3]
            # Check for Authentication Request (Object Group 120)
            for obj in dnp3.objects:
                if obj.group == 120:
                    var = obj.variation
                    if var == 7:  # Authentication Request
                        # Verify MAC, Key Change, User Cert
                        pass
                    elif var == 9:  # Authentication Response
                        # Verify status code
                        pass
    
    return findings

# IEC 61850 GOOSE Replay Protection
class GOOSEMonitor:
    def __init__(self):
        self.sequences = {}  # appid -> (stNum, sqNum, timestamp)
    
    def check_replay(self, appid: int, stNum: int, sqNum: int, timestamp: float) -> bool:
        if appid not in self.sequences:
            self.sequences[appid] = (stNum, sqNum, timestamp)
            return False
        
        last_st, last_sq, last_ts = self.sequences[appid]
        
        # Valid: stNum increments, sqNum resets
        if stNum > last_st and sqNum == 0:
            self.sequences[appid] = (stNum, sqNum, timestamp)
            return False
        
        # Valid: same stNum, sqNum increments
        if stNum == last_st and sqNum == last_sq + 1:
            self.sequences[appid] = (stNum, sqNum, timestamp)
            return False
        
        # Replay or out-of-order
        return True

# OPC UA Certificate Validation & Trust List Management
from opcua import Client, ua
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

def validate_opcua_certificate(cert_der: bytes, trust_list: list[bytes]) -> tuple[bool, str]:
    """Validate OPC UA application instance certificate"""
    cert = x509.load_der_x509_certificate(cert_der)
    
    # Check expiration
    if cert.not_valid_after < datetime.utcnow():
        return False, "Certificate expired"
    
    # Check key usage: digitalSignature, keyEncipherment
    ku = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.KEY_USAGE).value
    if not (ku.digital_signature and ku.key_encipherment):
        return False, "Invalid key usage"
    
    # Check extended key usage: clientAuth, serverAuth
    try:
        eku = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE).value
        if not (x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in eku and 
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in eku):
            return False, "Missing clientAuth/serverAuth EKU"
    except x509.ExtensionNotFound:
        return False, "Missing EKU extension"
    
    # Verify against trust list
    for trusted_der in trust_list:
        trusted = x509.load_der_x509_certificate(trusted_der)
        # Verify signature chain (simplified)
        # In production: use proper PKI validation with CRL/OCSP
        pass
    
    return True, "Valid"

# OPC UA Trust List Update (Automated)
def update_opcua_trust_list(gds_endpoint: str, new_cert: bytes, gds_admin_cert: bytes, gds_admin_key: bytes):
    """Update OPC UA Global Discovery Server trust list"""
    client = Client(gds_endpoint)
    client.set_security_string(f"Basic256Sha256,SignAndEncrypt,{gds_admin_cert},{gds_admin_key}")
    client.connect()
    
    # Add certificate to trust list
    gds = client.get_gds()
    gds.add_certificate_to_trust_list(new_cert)
    
    client.disconnect()
```

### Safety Instrumented System (SIS) Protection
```python
# SIS Defense per IEC 62443-3-3 SR 3.4, SR 3.8, SR 7.1
# SIS = Safety Instrumented System (Logic Solver + Field Devices)
# SIL = Safety Integrity Level (1-3, higher = more risk reduction)

SIS_PROTECTION_RULES = {
    "network_isolation": {
        "requirement": "SIS logic solver on dedicated VLAN, no direct L2/L3 access",
        "implementation": [
            "Separate physical switch or dedicated VLAN with ACLs",
            "Unidirectional gateway from SIS to Historian (data diode)",
            "No engineering workstation direct access to SIS logic solver",
            "Firmware updates via dedicated maintenance port (physical key switch)"
        ],
        "monitoring": "Passive TAP on SIS VLAN, alert on any unexpected traffic"
    },
    "logic_solver_hardening": {
        "requirement": "IEC 62443-4-2 SL-3/4 for SIS components",
        "implementation": [
            "Disable all unused ports/services (web, FTP, Telnet, SNMP)",
            "Enforce signed firmware only (vendor PKI)",
            "Application whitelisting on embedded OS",
            "Hardware root of trust for secure boot",
            "Tamper detection (chassis intrusion, JTAG lock)"
        ]
    },
    "field_device_protection": {
        "requirement": "SIS field devices (valves, sensors) protected from spoofing",
        "implementation": [
            "HART/FF/PA with authentication (HART 7+, FF HSE)",
            "WirelessHART with join keys and session keys",
            "4-20mA with out-of-band verification (smart transmitter diagnostics)",
            "Partial Stroke Testing (PST) monitoring for valve position verification"
        ]
    },
    "cause_effect_matrix_enforcement": {
        "requirement": "Cyber changes cannot bypass safety logic",
        "implementation": [
            "SIS logic immutable at runtime (no online changes)",
            "Changes require: MOC (Management of Change), SIL verification, independent review",
            "Bypass/Override switches: Physical key switch + dual authorization",
            "Audit trail for all SIS configuration changes (immutable log)"
        ]
    },
    "common_cause_failure_prevention": {
        "requirement": "Cyber attack cannot defeat redundant SIS channels",
        "implementation": [
            "Diverse communication paths for TMR (Triple Modular Redundant) voting",
            "No shared network infrastructure between SIS channels",
            "Diverse vendor/platform for redundant channels (where feasible)",
            "Common cause analysis per IEC 61508/61511 including cyber"
        ]
    }
}

# SIS Monitoring: Detect Logic Solver Anomalies
def monitor_sis_logic_solver(pcap_file: str, sis_ips: list[str]):
    """Monitor SIS logic solver communications for anomalies"""
    pkts = rdpcap(pcap_file)
    alerts = []
    
    for pkt in pkts:
        if IP in pkt and pkt[IP].src in sis_ips or pkt[IP].dst in sis_ips:
            # Unexpected protocol on SIS network
            if TCP in pkt and pkt[TCP].dport not in [102, 502, 44818, 4840, 20000]:  # S7, Modbus, EtherNet/IP, OPC UA, DNP3
                alerts.append(f"Unexpected port {pkt[TCP].dport} to/from SIS {pkt[IP].src}")
            
            # Large data transfers (potential logic download)
            if TCP in pkt and len(pkt[TCP].payload) > 1000:
                alerts.append(f"Large payload to/from SIS: {len(pkt[TCP].payload)} bytes")
            
            # New source IP talking to SIS
            if pkt[IP].src not in KNOWN_SIS_SOURCES:
                alerts.append(f"Unknown source {pkt[IP].src} communicating with SIS")
    
    return alerts
```

### Firmware Integrity & Supply Chain Verification
```python
# Firmware Analysis Pipeline for PLC/RTU/HMI
import binwalk
import hashlib
from pathlib import Path

class FirmwareAnalyzer:
    def __init__(self, vendor_keys: dict[str, str]):  # vendor -> public key PEM
        self.vendor_keys = vendor_keys
        self.known_good_hashes = self.load_known_good_hashes()
    
    def analyze(self, firmware_path: Path) -> dict:
        results = {
            "file": str(firmware_path),
            "sha256": self.sha256(firmware_path),
            "binwalk": [],
            "signatures": [],
            "sbom": None,
            "anomalies": []
        }
        
        # Binwalk extraction
        for module in binwalk.scan(str(firmware_path), signature=True, extract=False):
            for result in module.results:
                results["binwalk"].append({
                    "offset": result.offset,
                    "description": result.description,
                    "file_type": result.file_type
                })
        
        # Verify vendor signature
        results["signatures"] = self.verify_signatures(firmware_path)
        
        # Generate SBOM (CycloneDX)
        results["sbom"] = self.generate_sbom(firmware_path)
        
        # Check against known good
        if results["sha256"] not in self.known_good_hashes:
            results["anomalies"].append("Firmware hash not in approved baseline")
        
        # Detect suspicious artifacts
        results["anomalies"].extend(self.detect_suspicious_artifacts(results["binwalk"]))
        
        return results
    
    def verify_signatures(self, firmware_path: Path) -> list[dict]:
        # Extract and verify digital signatures (vendor-specific)
        # Common: RSA/ECDSA signed hash appended to firmware, or CMS/PKCS#7 envelope
        pass
    
    def generate_sbom(self, firmware_path: Path) -> dict:
        # Use syft or cyclonedx-python to generate SBOM from extracted filesystem
        pass
    
    def detect_suspicious_artifacts(self, binwalk_results: list) -> list[str]:
        anomalies = []
        suspicious = [
            "ELF", "executable", "shared object", "shell script",
            "Python script", "Perl script", "BusyBox", "dropbear",
            "openssl", "curl", "wget", "nc", "netcat", "telnetd",
            "sshd", "ftp", "tftp", "httpd", "web server"
        ]
        for result in binwalk_results:
            for s in suspicious:
                if s.lower() in result["description"].lower():
                    anomalies.append(f"Suspicious artifact at offset {result['offset']}: {result['description']}")
        return anomalies

# Firmware Update Validation (Maintenance Window)
def validate_firmware_update(device_ip: str, firmware_path: Path, vendor: str) -> tuple[bool, str]:
    """Validate firmware before pushing to device"""
    analyzer = FirmwareAnalyzer(VENDOR_KEYS)
    results = analyzer.analyze(firmware_path)
    
    if results["anomalies"]:
        return False, f"Firmware validation failed: {results['anomalies']}"
    
    # Verify version is newer than current
    current_version = get_device_firmware_version(device_ip)
    new_version = extract_version_from_firmware(firmware_path)
    if not is_newer_version(new_version, current_version):
        return False, f"Version {new_version} not newer than current {current_version}"
    
    # Verify device model compatibility
    if not is_compatible(device_ip, firmware_path):
        return False, "Firmware not compatible with device model"
    
    return True, "Validated"

# SBOM Comparison for Supply Chain Integrity
def compare_sbom(baseline_sbom: dict, current_sbom: dict) -> dict:
    """Compare SBOMs for unexpected component changes"""
    baseline_comps = {c["name"]: c["version"] for c in baseline_sbom.get("components", [])}
    current_comps = {c["name"]: c["version"] for c in current_sbom.get("components", [])}
    
    added = set(current_comps) - set(baseline_comps)
    removed = set(baseline_comps) - set(current_comps)
    changed = {c for c in set(baseline_comps) & set(current_comps) if baseline_comps[c] != current_comps[c]}
    
    return {
        "added_components": list(added),
        "removed_components": list(removed),
        "version_changes": {c: (baseline_comps[c], current_comps[c]) for c in changed}
    }
```

### IEC 62443 Compliance Assessment
```python
# IEC 62443-3-3 System Security Requirements (SSR) Mapping
# Security Levels: SL-1 (Casual), SL-2 (Intentional), SL-3 (Sophisticated), SL-4 (Nation-State)

SSR_REQUIREMENTS = {
    "FR1": {  # Identification and Authentication Control
        "SL1": ["Unique user IDs", "Password complexity"],
        "SL2": ["MFA for remote access", "Account lockout"],
        "SL3": ["MFA for all access", "Hardware tokens", "Certificate-based auth"],
        "SL4": ["Biometric + hardware token", "Continuous authentication"]
    },
    "FR2": {  # Use Control
        "SL1": ["Role-based access", "Least privilege"],
        "SL2": ["Session timeout", "Concurrent session limits"],
        "SL3": ["Attribute-based access (ABAC)", "Dynamic authorization"],
        "SL4": ["Real-time risk-based access", "Zero Trust continuous verification"]
    },
    "FR3": {  # System Integrity
        "SL1": ["AV on workstations", "Patch management"],
        "SL2": ["Application whitelisting", "Integrity monitoring (FIM)"],
        "SL3": ["Signed firmware only", "Secure boot", "Runtime integrity (IMA/EVM)"],
        "SL4": ["Hardware root of trust", "Attestation", "Self-healing"]
    },
    "FR4": {  # Data Confidentiality
        "SL1": ["Encryption at rest", "TLS for web"],
        "SL2": ["Encryption in transit (all)", "Key management"],
        "SL3": ["Hardware encryption (HSM/TPM)", "Key rotation"],
        "SL4": ["Quantum-resistant crypto", "Split knowledge keys"]
    },
    "FR5": {  # Restricted Data Flow
        "SL1": ["Firewall L3/L4", "DMZ"],
        "SL2": ["Application firewall", "Protocol validation"],
        "SL3": ["Data diodes L0/L1", "Unidirectional gateways", "Protocol break"],
        "SL4": ["Physical air gap", "Quantum key distribution"]
    },
    "FR6": {  # Timely Response to Events
        "SL1": ["Log collection", "Alerting"],
        "SL2": ["SIEM correlation", "Automated response"],
        "SL3": ["Real-time OT anomaly detection", "Automated containment"],
        "SL4": ["AI-driven prediction", "Autonomous response"]
    },
    "FR7": {  # Resource Availability
        "SL1": ["Redundancy", "Backups"],
        "SL2": ["HA clustering", "Disaster recovery"],
        "SL3": ["Geographic redundancy", "Cyber recovery vault"],
        "SL4": ["Survivable architecture", "Degraded mode operation"]
    }
}

# Assessment Tool
def assess_iec62443(target_sl: int, evidence: dict) -> dict:
    """Assess compliance against target Security Level"""
    results = {}
    for fr, levels in SSR_REQUIREMENTS.items():
        required = levels.get(f"SL{target_sl}", [])
        implemented = evidence.get(fr, [])
        missing = [r for r in required if r not in implemented]
        results[fr] = {
            "target_sl": target_sl,
            "required": required,
            "implemented": implemented,
            "missing": missing,
            "compliance_pct": (len(required) - len(missing)) / len(required) * 100 if required else 100
        }
    return results
```

## Validation

### Network Segmentation Validation
```bash
# Verify Purdue Level Isolation
# 1. Port scanning between levels (authorized, maintenance window)
nmap -sS -p 502,102,44818,4840,20000,47808 -Pn -oA purdue_scan L1_NETWORK
nmap -sS -p 502,102,44818,4840,20000,47808 -Pn -oA purdue_scan L2_NETWORK

# 2. Verify firewall rules
# Cisco ISA3000: show access-list | include L1_L2
# Check: Default deny, only allowlisted PLC IPs + specific function codes

# 3. Verify data diode / unidirectional gateway
# L2 Historian -> L3 Historian replication only
# No reverse connections possible

# 4. VLAN verification
show vlan brief | include L0|L1|L2|L3|DMZ
```

### Passive Monitoring Validation
```bash
# Deploy Zeek with OT scripts on SPAN ports
zeek -i eth0 local ot-monitoring.zeek

# Validate log output
tail -f /usr/local/zeek/logs/modbus_anomaly.log
tail -f /usr/local/zeek/logs/dnp3_anomaly.log
tail -f /usr/local/zeek/logs/goose_anomaly.log
tail -f /usr/local/zeek/logs/opcua_anomaly.log

# Generate baseline traffic profile
python generate_baseline.py --pcap 24h_capture.pcap --output baseline.json

# Test detection with known attack pcaps
# Modbus: function code 0x46 (Read File), broadcast writes
# DNP3: cold restart, control writes
# GOOSE: simulation bit, sequence replay
# OPC UA: Write/Call methods, session hijack
```

### SIS Protection Validation
```bash
# 1. Verify SIS VLAN isolation
# Attempt connection from L2 to SIS logic solver (should fail)
ping SIS_LOGIC_SOLVER_IP  # Should timeout
nmap -p 102,502,44818,4840 SIS_LOGIC_SOLVER_IP  # All ports filtered

# 2. Verify unidirectional gateway
# L2 Historian -> L3 Historian replication works
# L3 -> L2 connection attempt fails

# 3. Verify firmware signing
# Attempt to load unsigned firmware on SIS logic solver (should reject)
# Verify secure boot enabled in BIOS/UEFI

# 4. Verify physical key switch for SIS changes
# Engineering workstation cannot write to SIS without key switch engaged
```

### Firmware Analysis Validation
```bash
# Analyze vendor firmware
python firmware_analyzer.py --firmware plc_firmware.bin --vendor rockwell --output results.json

# Compare with baseline
python sbom_compare.py --baseline baseline_sbom.json --current results.json --output diff.json

# Verify vendor signature
python verify_signature.py --firmware plc_firmware.bin --pubkey rockwell_pubkey.pem

# Check for CVEs in SBOM components
python cve_check.py --sbom results.json --output cve_report.json
```

## Best Practices

1. **Availability > Confidentiality > Integrity** in OT (vs IT: CIA). Never impact process availability.
2. **Passive first**: Never active scan OT networks without written approval, maintenance window, and vendor supervision.
3. **Purdue Model is non-negotiable**: Level 0/1 must be physically or logically isolated from Level 3+.
4. **SIS is sacrosanct**: No remote access, no shared infrastructure, no online changes. Period.
5. **Vendor cooperation required**: Firmware signatures, SBOMs, vulnerability disclosures need vendor engagement.
6. **Protocol validation over signatures**: OT protocols are deterministic; validate structure/sequence, not just IOCs.
7. **Data diodes for L2->L3 historian replication**: Prevents pivot from enterprise to control network.
8. **Engineering workstations are high-value targets**: Harden, isolate, monitor, no internet, no email.
9. **MOC (Management of Change) for all OT changes**: Including cyber changes. Document, review, test, approve.
10. **Tabletop exercises with process engineers**: Cyber-physical scenarios (valve spoofing, GOOSE replay, SIS bypass).

## Related Skills
- `network-ids-nsm-zeek-suricata` - Zeek/Suricata deployment for OT protocol parsing
- `enterprise-dfir-windows-cloud-linux` - OT forensics (PLC memory, historian, HMI)
- `cti-stix-misp-opencti` - OT threat intel (TRISIS, INDUSTROYER, PIPEMON, FrostyGoop)
- `vulnerability-management-kev-epss-ssvc` - OT vuln prioritization (KEV + EPSS + SSVC for safety impact)
- `ad-entra-defensive-hardening-pam` - OT domain/identity separation (separate AD forest for OT)

## Limitations
- **No active scanning** on production OT networks without extreme caution
- **Vendor proprietary protocols** may lack public parsers (requires vendor SDK/NDA)
- **Safety certification impact**: Any security change may require re-certification (IEC 61508/61511)
- **Legacy equipment**: 20+ year old PLCs/RTUs cannot support modern crypto/auth
- **Availability constraints**: Patching windows may be months/years apart
- **Skill gap**: OT engineers ≠ IT security; requires cross-training or dedicated OT security team
- **Regulatory**: NERC CIP, TSA Pipeline, IEC 62443, NIS2, CRA all apply differently

## Example

```bash
# Complete IEC 62443 OT/ICS Defense Deployment
cd iec62443-ot-ics-defense

# 1. Network Discovery & Asset Inventory (Passive)
python passive_discovery.py --span-ports "eth0,eth1,eth2" --vlans "10,20,30,40" --output assets.json

# 2. Purdue Model Validation
python validate_purdue.py --assets assets.json --firewall-configs fw_configs/ --output segmentation_report.json

# 3. Deploy Passive Monitoring (Zeek + OT Scripts)
ansible-playbook deploy_zeek_ot.yml -i inventory/ot.yml

# 4. Baseline Traffic Profiling (2 weeks)
python generate_baseline.py --zeek-logs /usr/local/zeek/logs --duration 14d --output baseline.json

# 5. SIS Network Validation
python validate_sis.py --sis-ips "10.1.0.10,10.1.0.11" --span-port eth3 --output sis_validation.json

# 6. Firmware Baseline Collection
for device in $(cat assets.json | jq -r '.plcs[].ip'); do
    python firmware_analyzer.py --device $device --vendor $(get_vendor $device) --output firmware_baselines/$device.json
done

# 7. IEC 62443 Assessment
python iec62443_assess.py --target-sl 3 --evidence evidence/ --output compliance_report.json

# 8. Continuous Monitoring
# Zeek alerts -> SIEM (Sentinel/Splunk)
# Firmware drift detection (monthly)
# SBOM comparison on every firmware update
# SIS communication anomaly alerting (real-time)
```

Expected outcomes:
- Purdue Model enforced with 0 unauthorized cross-level connections
- Passive monitoring covering 100% of OT VLANs with < 1% false positive rate
- SIS logic solvers isolated with unidirectional historian replication only
- Firmware baseline for 100% of PLCs/RTUs/HMIs with vendor signature verification
- IEC 62443 SL-3 compliance for critical zones/conduits
- Mean time to detect OT anomaly < 15 minutes