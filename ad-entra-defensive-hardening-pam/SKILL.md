---
name: ad-entra-defensive-hardening-pam
description: Active Directory and Microsoft Entra ID defensive hardening with Tier 0/1/2 administration, AD CS PKI security, BloodHound attack path remediation, and PAM integration (CyberArk, BeyondTrust, Teleport)
category: security
risk: critical
source: custom
source_type: original
date_added: "2026-12-31"
license: MIT
compatibility:
  - antigravity >= 1.0
  - powershell >= 5.1
  - rsat >= 10.0
  - bloodhound >= 4.2
  - microsoft-graph-sdk >= 2.0
metadata:
  tags:
    - active-directory
    - entra-id
    - azure-ad
    - tiered-administration
    - ad-cs
    - pki
    - bloodhound
    - pam
    - cyberark
    - beyondtrust
    - teleport
    - identity-security
  track: blue-team-soc
  maturity: production
  vendor_agnostic: false
---

# AD & Entra ID Defensive Hardening with PAM

Comprehensive identity security framework covering Active Directory Tier 0/1/2 administration model, AD Certificate Services (AD CS) PKI hardening, BloodHound attack path analysis and remediation, and Privileged Access Management integration with CyberArk, BeyondTrust, and Teleport.

## When to Use
- Hardening Active Directory and Entra ID (Azure AD) against identity-based attacks
- Implementing Tier 0/1/2 administrative model (Microsoft EA/ESAE reference architecture)
- Securing AD CS PKI against ESC1-ESC15 vulnerability classes
- Remediating BloodHound/SharpHound attack paths at scale
- Deploying PAM solutions for just-in-time (JIT) privileged access
- Migrating from legacy admin models to Zero Trust identity architecture
- Preparing for Microsoft Entra ID P2 / Microsoft 365 E5 security features

## Prerequisites
- Domain Admin / Enterprise Admin for initial Tier 0 setup
- Global Administrator / Privileged Role Administrator in Entra ID
- RSAT tools (Active Directory module, Group Policy Management)
- PowerShell 5.1+ / PowerShell 7+ with modules: `ActiveDirectory`, `ADCSAdministration`, `Microsoft.Graph`, `BloodHound`
- BloodHound CE or Enterprise with SharpHound collector
- PAM solution access: CyberArk PAS/CPM, BeyondTrust Privilege Management, or Teleport Enterprise
- AD CS Enterprise CA (Windows Server 2016+)
- Microsoft Defender for Identity / Azure ATP sensor deployed
- GPO management permissions (Domain Controller OU, Admin OUs)

## Core Content

### Tier 0/1/2 Administration Model
```powershell
# Tier 0: Domain Controllers, AD CS, Azure AD Connect, Entra ID Global Admin
# Tier 1: Member Servers, Applications, Tier 1 Admins
# Tier 2: Workstations, End Users, Helpdesk

# Create Tier 0 OU Structure
New-ADOrganizationalUnit -Name "Tier0" -Path "DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "Admins" -Path "OU=Tier0,DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "Servers" -Path "OU=Tier0,DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "ServiceAccounts" -Path "OU=Tier0,DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true

# Tier 0 Admin Groups (no nesting across tiers)
New-ADGroup -Name "Tier0-Admins" -GroupScope DomainLocal -Path "OU=Admins,OU=Tier0,DC=corp,DC=example,DC=com" -Description "Tier 0 Administrators - Domain Controllers, AD CS, Azure AD Connect"
New-ADGroup -Name "Tier0-ServiceAccounts" -GroupScope DomainLocal -Path "OU=ServiceAccounts,OU=Tier0,DC=corp,DC=example,DC=com" -Description "Tier 0 Service Accounts"

# Tier 1 Structure
New-ADOrganizationalUnit -Name "Tier1" -Path "DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "Admins" -Path "OU=Tier1,DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADGroup -Name "Tier1-Admins" -GroupScope DomainLocal -Path "OU=Admins,OU=Tier1,DC=corp,DC=example,DC=com" -Description "Tier 1 Administrators - Member Servers, Apps"

# Tier 2 Structure
New-ADOrganizationalUnit -Name "Tier2" -Path "DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADOrganizationalUnit -Name "Admins" -Path "OU=Tier2,DC=corp,DC=example,DC=com" -ProtectedFromAccidentalDeletion $true
New-ADGroup -Name "Tier2-Admins" -GroupScope DomainLocal -Path "OU=Admins,OU=Tier2,DC=corp,DC=example,DC=com" -Description "Tier 2 Administrators - Workstations, Helpdesk"

# Enforce Tier Separation via GPO
# Tier 0 GPO: Deny logon to Tier 1/2, Restricted Groups, Authentication Policies
# Tier 1 GPO: Deny logon to Tier 0/2
# Tier 2 GPO: Deny logon to Tier 0/1
```

### Authentication Policies & Silos (Windows Server 2012 R2+)
```powershell
# Create Authentication Policy for Tier 0
New-ADAuthenticationPolicy -Name "Tier0-AuthPolicy" -Description "Tier 0 Authentication Policy" `
  -AllowedToAuthenticateFrom "Domain Controllers" `
  -EnforceAuthenticationPolicy $true `
  -UserAllowedToAuthenticateFrom (Get-ADComputer -Filter "Name -like 'DC*'" | Select-Object -ExpandProperty DistinguishedName)

# Create Authentication Policy Silo
New-ADAuthenticationPolicySilo -Name "Tier0-Silo" -Description "Tier 0 Authentication Policy Silo" `
  -AuthenticationPolicy "Tier0-AuthPolicy" `
  -EnforceAuthenticationPolicy $true

# Assign Tier 0 accounts to Silo
Set-ADAccount -Identity "Tier0-Admins" -AuthenticationPolicySilo "Tier0-Silo"
Set-ADAccount -Identity "Tier0-ServiceAccounts" -AuthenticationPolicySilo "Tier0-Silo"

# Configure Kerberos Armoring (FAST) for Tier 0
Set-ADDomain -Identity corp.example.com -KerberosSupportedEncryptionTypes AES256,AES128,RC4
```

### Protected Users Group & Tier 0 Hardening
```powershell
# Add Tier 0 admins to Protected Users group (automatic restrictions)
Add-ADGroupMember -Identity "Protected Users" -Members "Tier0-Admins"

# Protected Users restrictions applied:
# - No NTLM authentication
# - No DES/RC4 Kerberos encryption
# - No delegation (constrained or unconstrained)
# - TGT lifetime = 4 hours (configurable via msDS-MaximumLifetime)
# - No credential caching (WDigest disabled)

# Verify Protected Users membership
Get-ADGroupMember -Identity "Protected Users" | Select-Object Name, SamAccountName

# Additional Tier 0 hardening via GPO:
# Computer Configuration -> Policies -> Windows Settings -> Security Settings -> Local Policies -> Security Options
# - Network security: Allow PKU2U authentication requests -> Disabled
# - Network security: Do not store LAN Manager hash value on next password change -> Enabled
# - Network security: LAN Manager authentication level -> Send NTLMv2 response only\refuse LM & NTLM
# - System: Use Certificate Rules on Windows Executables for Software Restriction Policies -> Enabled
```

### AD CS PKI Hardening (ESC1-ESC15 Mitigation)
```powershell
# ESC1: Enrollment Agent Templates - Restrict enrollment agents
# ESC2: Any Purpose / Client Authentication - Remove from user templates
# ESC3: Certificate Request Agent - Restrict enrollment agents
# ESC4: Vulnerable Template Access Control - Fix DACLs
# ESC5-ESC15: Various template misconfigurations

# Audit all certificate templates
Get-CATemplate | ForEach-Object {
    $template = $_
    $dacl = $template.GetSecurityDescriptor("DACL").GetSecurityDescriptorSddlForm("All")
    [PSCustomObject]@{
        Name = $template.Name
        DisplayName = $template.DisplayName
        EnrollmentFlags = $template.EnrollmentFlags
        GeneralFlags = $template.GeneralFlags
        RequiresManagerApproval = $template.RequiresManagerApproval
        AuthorizedSignaturesRequired = $template.AuthorizedSignaturesRequired
        ValidPeriod = $template.ValidityPeriod
        RenewalPeriod = $template.RenewalPeriod
        DACL = $dacl
        EKU = ($template.PolicySchema.Extensions | Where-Object {$_.Oid -eq "2.5.29.37"}).Value
    }
} | Export-Csv -Path "CATemplateAudit.csv" -NoTypeInformation

# Remediate ESC1: Remove "Enroll" permission from low-priv groups on sensitive templates
$template = Get-CATemplate -Name "User"
$acl = $template.GetSecurityDescriptor("DACL")
# Remove Domain Users Enroll permission
$aceToRemove = $acl.Access | Where-Object {$_.IdentityReference -eq "CORP\Domain Users" -and $_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]"ExtendedRight" -and $_.ObjectType -eq [Guid]"0e10c968-78fb-11d2-90d4-00c04f79dc55"}
if ($aceToRemove) { $acl.RemoveAccessRule($aceToRemove) }
$template.SetSecurityDescriptor("DACL", $acl)

# Remediate ESC2: Remove Client Authentication EKU from user templates
$template = Get-CATemplate -Name "User"
$ekuExtension = $template.PolicySchema.Extensions | Where-Object {$_.Oid -eq "2.5.29.37"}
if ($ekuExtension.Value -contains "1.3.6.1.5.5.7.3.2") {  # Client Auth OID
    $ekuExtension.Value = $ekuExtension.Value | Where-Object {$_ -ne "1.3.6.1.5.5.7.3.2"}
    $template.PolicySchema.Extensions.Item($ekuExtension.Oid) = $ekuExtension
    $template.Commit()
}

# Enable CA Auditing
certutil -setreg CA\AuditFilter 127  # Audit all events
Restart-Service CertSvc

# Configure CA Key Recovery Agent (KRA) with MFA
# Use Hardware Security Module (HSM) for CA keys
# Implement CA cross-certification for offline root
```

### BloodHound Attack Path Analysis & Remediation
```powershell
# Collect BloodHound data with SharpHound
# Run on Tier 2 workstation with Domain User context
.\SharpHound.exe -c All --domain corp.example.com --output bloodhound.zip

# Or use BloodHound.py for Linux collection
bloodhound-python -d corp.example.com -u user -p 'pass' -c All -ns dc01.corp.example.com

# Analyze attack paths in BloodHound GUI or via API
# Key queries for Tier 0 exposure:
# MATCH p=(u:User {tier:0})<-[:MemberOf*1..]-(g:Group) WHERE g.tier IN [1,2] RETURN p
# MATCH p=(c:Computer {tier:0})<-[:HasSession*1..]-(u:User) WHERE u.tier IN [1,2] RETURN p
# MATCH p=(u:User {tier:0})<-[:AdminTo*1..]-(c:Computer) WHERE c.tier IN [1,2] RETURN p

# Automated remediation script for common findings
param(
    [string]$BloodHoundZip = "bloodhound.zip",
    [string]$OutputCsv = "remediation_plan.csv"
)

# Parse BloodHound data
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($BloodHoundZip, "bh_data")

$users = Get-Content "bh_data/users.json" | ConvertFrom-Json
$groups = Get-Content "bh_data/groups.json" | ConvertFrom-Json
$computers = Get-Content "bh_data/computers.json" | ConvertFrom-Json
$sessions = Get-Content "bh_data/sessions.json" | ConvertFrom-Json

# Find Tier 0 users with sessions on Tier 1/2 computers
$tier0Users = $users | Where-Object {$_.properties.tier -eq 0} | Select-Object -ExpandProperty id
$tier12Computers = $computers | Where-Object {$_.properties.tier -in @(1,2)} | Select-Object -ExpandProperty id

$riskySessions = $sessions | Where-Object {
    $tier0Users -contains $_.source -and $tier12Computers -contains $_.target
}

$riskySessions | ForEach-Object {
    $user = $users | Where-Object {$_.id -eq $_.source} | Select-Object -First 1
    $comp = $computers | Where-Object {$_.id -eq $_.target} | Select-Object -First 1
    [PSCustomObject]@{
        Finding = "Tier 0 User Session on Tier 1/2 Computer"
        User = $user.properties.name
        Computer = $comp.properties.name
        Risk = "Critical"
        Remediation = "Move user to PAW; restrict logon via GPO; investigate compromise"
    }
} | Export-Csv -Path $OutputCsv -NoTypeInformation -Append

# Find nested group membership crossing tiers
# (Tier 0 group contains Tier 1/2 group)
$tier0Groups = $groups | Where-Object {$_.properties.tier -eq 0} | Select-Object -ExpandProperty id
$tier12Groups = $groups | Where-Object {$_.properties.tier -in @(1,2)} | Select-Object -ExpandProperty id

# Query group membership edges from BloodHound
$edges = Get-Content "bh_data/edges.json" | ConvertFrom-Json
$crossTierMembership = $edges | Where-Object {
    $tier0Groups -contains $_.target -and $tier12Groups -contains $_.source -and $_.label -eq "MemberOf"
}

$crossTierMembership | ForEach-Object {
    $child = $groups | Where-Object {$_.id -eq $_.source} | Select-Object -First 1
    $parent = $groups | Where-Object {$_.id -eq $_.target} | Select-Object -First 1
    [PSCustomObject]@{
        Finding = "Cross-Tier Group Nesting"
        ChildGroup = $child.properties.name
        ParentGroup = $parent.properties.name
        Risk = "High"
        Remediation = "Remove cross-tier nesting; implement tier-separated group structure"
    }
} | Export-Csv -Path $OutputCsv -NoTypeInformation -Append
```

### PAM Integration: CyberArk PAS
```powershell
# CyberArk PAS Integration for JIT Access
# Requires CyberArk PAS 12.6+ with CPM and PVWA

# 1. Create CyberArk Safe for Tier 0 credentials
# PVWA -> Safes -> Add Safe: "Tier0-Credentials"
# Set Safe permissions: Tier0-Admins = "List, Retrieve, Add, Update, Delete, Initiate CPM"

# 2. Configure CPM for AD Domain
# CPM -> Policies -> Password Management -> Add Policy
# Target: corp.example.com
# Account Type: Domain Admin
# Reconcile: Daily
# Change: Every 30 days (Tier 0) / 90 days (Tier 1)

# 3. PSM (Privileged Session Management) for RDP/SSH
# PVWA -> PSM -> Configure PSM Server
# Enable recording, keystroke logging, command filtering

# 4. Just-In-Time Access via CyberArk API
$cyberarkUrl = "https://pvwa.corp.example.com"
$session = Invoke-RestMethod -Uri "$cyberarkUrl/api/auth/logon" -Method Post -Body @{
    username = "svc_cyberark_api"
    password = (Get-Secret "cyberark-api-password")
    concurrentSession = $false
} -ContentType "application/json"

function Request-JITAccess {
    param(
        [string]$SafeName,
        [string]$AccountName,
        [string]$Reason,
        [int]$DurationMinutes = 60
    )
    $headers = @{Authorization = "Bearer $($session.token)"}
    $body = @{
        safeName = $SafeName
        accountName = $AccountName
        reason = $Reason
        ticketNumber = "CHG-$(Get-Random -Minimum 100000 -Maximum 999999)"
        expiryTime = (Get-Date).AddMinutes($DurationMinutes).ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    Invoke-RestMethod -Uri "$cyberarkUrl/api/accounts/$AccountName/checkout" -Method Post -Headers $headers -Body ($body | ConvertTo-Json) -ContentType "application/json"
}

# 5. Automatic Check-in via Scheduled Task
# Create scheduled task on admin workstation to check-in after 60 min
```

### PAM Integration: BeyondTrust Privilege Management
```powershell
# BeyondTrust Privilege Management (PM) for Endpoint Privilege Management
# BeyondTrust Privileged Remote Access (PRA) for JIT

# 1. Deploy BeyondTrust Agent via GPO/SCCM
# Computer Configuration -> Policies -> Software Settings -> Software Installation
# Assign BeyondTrust Agent MSI

# 2. Configure Privilege Management Policies
# BeyondTrust Console -> Policies -> Windows Policies
# Rule: Elevate "Active Directory Users and Computers" for Tier1-Admins
#   Match: Path = "C:\Windows\System32\dsa.msc"
#   Requestor: Tier1-Admins group
#   Action: Elevate with UAC prompt + MFA
#   Logging: Full command capture

# Rule: Block "Run as Administrator" for non-admin users
#   Match: All executables
#   Requestor: Everyone except Tier0-Admins, Tier1-Admins
#   Action: Block with message "Contact IT for elevation"

# 3. PRA JIT Access for Tier 0
# BeyondTrust Console -> Privileged Remote Access -> Jump Policies
# Create Jump Policy: "Tier0-DC-Access"
#   Target: Domain Controllers (DC01, DC02)
#   Protocol: RDP
#   Allowed Users: Tier0-Admins
#   Require Approval: Yes (Dual approval for Tier 0)
#   Max Duration: 4 hours
#   Recording: Full session recording

# 4. API Integration for Automation
$btUrl = "https://beyondtrust.corp.example.com"
$apiToken = Get-Secret "beyondtrust-api-token"

function Request-BTJITAccess {
    param([string]$JumpPolicy, [string]$Target, [string]$Reason)
    $headers = @{Authorization = "Bearer $apiToken"}
    $body = @{
        jumpPolicy = $JumpPolicy
        target = $Target
        reason = $Reason
        duration = 240  # 4 hours
    }
    Invoke-RestMethod -Uri "$btUrl/api/v1/jit/requests" -Method Post -Headers $headers -Body ($body | ConvertTo-Json)
}
```

### PAM Integration: Teleport
```yaml
# Teleport Enterprise Configuration for AD/Entra ID JIT
# teleport.yaml
teleport:
  nodename: teleport-proxy.corp.example.com
  auth_token: /var/lib/teleport/token
  data_dir: /var/lib/teleport
  log:
    output: stderr
    severity: INFO

auth_service:
  authentication:
    type: oidc
    oidc:
      - name: "entra-id"
        client_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        client_secret: "/run/secrets/teleport_entra_secret"
        issuer_url: "https://login.microsoftonline.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx/v2.0"
        redirect_url: "https://teleport-proxy.corp.example.com:443/v1/webapi/oidc/callback"
        claims_to_roles:
          - claim: "groups"
            value: "Tier0-Admins"
            roles: ["tier0-admin"]
          - claim: "groups"
            value: "Tier1-Admins"
            roles: ["tier1-admin"]
  cluster_name: corp.example.com
  license_file: /var/lib/teleport/license.pem

proxy_service:
  enabled: true
  web_listen_addr: ":443"
  public_addr: teleport-proxy.corp.example.com:443
  acme:
    enabled: true
    email: security@corp.example.com

ssh_service:
  enabled: true
  labels:
    env: prod
    tier: "0"

windows_desktop_service:
  enabled: true
  # RDP access to Domain Controllers via Teleport
  # Requires Teleport Windows Desktop Service on DCs
```

```bash
# Teleport CLI for JIT Access
# User requests access via CLI or Web UI
tsh login --proxy=teleport-proxy.corp.example.com --auth=entra-id

# Request Tier 0 access (requires approval)
tsh request create --roles=tier0-admin --reason="Emergency DC patching" --duration=4h

# Once approved, connect to DC
tsh rdp --cluster=corp.example.com dc01.corp.example.com

# Audit trail in Teleport Audit Log
# SIEM integration: Teleport -> Splunk/Sentinel via Syslog/HTTP
```

### Entra ID (Azure AD) Hardening
```powershell
# Requires Microsoft Graph PowerShell SDK
Import-Module Microsoft.Graph.Identity.SignIns
Import-Module Microsoft.Graph.Identity.DirectoryManagement
Connect-MgGraph -Scopes "Directory.ReadWrite.All", "Policy.ReadWrite.AuthenticationFlows", "RoleManagement.ReadWrite.Directory"

# 1. Enable MFA for all admins (Entra ID P2)
# Conditional Access Policy: "Require MFA for Admin Roles"
$caPolicy = @{
    displayName = "Require MFA for Admin Roles"
    state = "enabled"
    conditions = @{
        userRoles = @(
            "Global Administrator", "Privileged Role Administrator", 
            "Security Administrator", "User Administrator",
            "Exchange Administrator", "SharePoint Administrator",
            "Teams Administrator", "Application Administrator"
        )
    }
    grantControls = @{
        operator = "OR"
        builtInControls = @("mfa")
    }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $caPolicy

# 2. Configure Privileged Identity Management (PIM)
# Enable PIM for all admin roles
$roles = @(
    "Global Administrator", "Privileged Role Administrator",
    "Security Administrator", "User Administrator",
    "Exchange Administrator", "SharePoint Administrator"
)
foreach ($role in $roles) {
    $roleDef = Get-MgDirectoryRole -Filter "DisplayName eq '$role'"
    Update-MgDirectoryRole -DirectoryRoleId $roleDef.Id -BodyParameter @{
        roleSettings = @{
            isMfaOnEnable = $true
            isJustificationRequiredOnEnable = $true
            maxEligibilityDuration = "P365D"
            maxActivationDuration = "PT8H"
            approvalOnEnable = $true
            approverIds = @("approver-group-id")
        }
    }
}

# 3. Block Legacy Authentication
$legacyAuthPolicy = @{
    displayName = "Block Legacy Authentication"
    state = "enabled"
    conditions = @{
        clientAppTypes = @("exchangeActiveSync", "other")
    }
    grantControls = @{
        operator = "OR"
        builtInControls = @("block")
    }
}
New-MgIdentityConditionalAccessPolicy -BodyParameter $legacyAuthPolicy

# 4. Configure Named Locations (Trusted IPs)
$namedLocation = @{
    displayName = "Corporate Network"
    "@odata.type" = "#microsoft.graph.ipNamedLocation"
    ipRanges = @(@{"@odata.type" = "#microsoft.graph.ipv4CidrRange"; cidrAddress = "10.0.0.0/8"})
}
New-MgIdentityConditionalAccessNamedLocation -BodyParameter $namedLocation

# 5. Enable Identity Protection Risk Policies
# Sign-in Risk Policy: High risk -> Require MFA / Block
# User Risk Policy: High risk -> Require password change
```

### Monitoring & Detection
```powershell
# Key Event IDs for AD/Entra ID Monitoring
# Forward to SIEM (Sentinel/Splunk/Chronicle)

# AD Security Events (Domain Controllers)
$criticalEventIds = @(
    4624,  # Logon (Type 3=Network, 10=RemoteInteractive)
    4625,  # Logon Failure
    4672,  # Special Privileges Assigned (Admin logon)
    4720,  # User Account Created
    4722,  # User Account Enabled
    4723,  # Password Change Attempt
    4724,  # Password Reset
    4728,  # User Added to Global Group
    4732,  # User Added to Domain Local Group
    4756,  # User Added to Universal Group
    4768,  # Kerberos TGT Request
    4769,  # Kerberos Service Ticket Request
    4770,  # Kerberos Ticket Renewal
    4771,  # Kerberos Pre-Auth Failed
    4776,  # NTLM Authentication (Domain Controller)
    4782,  # Password Hash Accessed (DCSync indicator)
    4946,  # Firewall Rule Added (GPO change)
    5136,  # Directory Service Object Modified (ACL changes)
    5137,  # Directory Service Object Created
    5141,  # Directory Service Object Deleted
)

# Entra ID Sign-in Logs (via Graph API)
# Filter: riskLevel ne 'none', status/errorCode ne 0
# Key fields: userPrincipalName, appDisplayName, ipAddress, location, riskLevel, conditionalAccessStatus

# AD CS Events (CA Server)
$caEventIds = @(
    4886,  # Certificate Request Received
    4887,  # Certificate Issued
    4888,  # Certificate Revoked
    4889,  # Certificate Request Denied
    4890,  # Certificate Template Modified
)

# PAM Events
# CyberArk: Safe access, checkout/checkin, PSM sessions
# BeyondTrust: Policy matches, elevation requests, JIT approvals
# Teleport: Access requests, session starts, certificate issuance
```

## Validation

### Tier Model Validation
```powershell
# Verify no cross-tier group membership
$tier0Groups = Get-ADGroup -Filter "Name -like 'Tier0-*'" | Select-Object -ExpandProperty DistinguishedName
$tier1Groups = Get-ADGroup -Filter "Name -like 'Tier1-*'" | Select-Object -ExpandProperty DistinguishedName
$tier2Groups = Get-ADGroup -Filter "Name -like 'Tier2-*'" | Select-Object -ExpandProperty DistinguishedName

# Check Tier 0 groups for Tier 1/2 members
foreach ($g in $tier0Groups) {
    $members = Get-ADGroupMember -Identity $g -Recursive
    $crossTier = $members | Where-Object {
        $_.DistinguishedName -like "*OU=Tier1*" -or $_.DistinguishedName -like "*OU=Tier2*"
    }
    if ($crossTier) {
        Write-Warning "CROSS-TIER VIOLATION: $g contains Tier 1/2 members: $($crossTier.Name -join ', ')"
    }
}

# Verify Authentication Policy Silos enforced
Get-ADAuthenticationPolicySilo -Filter * | ForEach-Object {
    $accounts = Get-ADUser -LDAPFilter "(msDS-AuthenticationPolicySilo=$($_.DistinguishedName))"
    Write-Host "Silo: $($_.Name) - Accounts: $($accounts.Count)"
}
```

### AD CS Validation
```powershell
# Run Certify or PSPKIAudit for ESC detection
.\Certify.exe find /vulnerable /currentuser
# Or
.\PSPKIAudit.ps1 -OutputFile "pkiaudit.html"

# Verify CA Auditing enabled
$auditFilter = certutil -getreg CA\AuditFilter
if ($auditFilter -ne 127) { Write-Warning "CA AuditFilter not set to 127 (all events)" }

# Verify HSM usage for CA keys
certutil -csp "Microsoft Strong Cryptographic Provider" -key | Select-String "HSM"
```

### BloodHound Validation
```powershell
# Query BloodHound API for remaining high-risk paths
$bhApi = "https://bloodhound.corp.example.com/api/v2"
$token = Get-Secret "bloodhound-api-token"

$queries = @(
    "MATCH p=(u:User {tier:0})<-[:MemberOf*1..]-(g:Group) WHERE g.tier IN [1,2] RETURN count(p)",
    "MATCH p=(c:Computer {tier:0})<-[:HasSession*1..]-(u:User) WHERE u.tier IN [1,2] RETURN count(p)",
    "MATCH p=(u:User {tier:0})<-[:AdminTo*1..]-(c:Computer) WHERE c.tier IN [1,2] RETURN count(p)",
    "MATCH (u:User {tier:0}) WHERE u.hasmfa=false RETURN count(u)"
)

foreach ($q in $queries) {
    $result = Invoke-RestMethod -Uri "$bhApi/graphql" -Method Post -Headers @{Authorization="Bearer $token"} -Body (@{query=$q} | ConvertTo-Json)
    Write-Host "Query result: $($result.data)"
}
```

### PAM Validation
```powershell
# CyberArk: Verify all Tier 0 accounts managed
$unmanaged = Get-ADUser -Filter "MemberOf -eq 'CN=Tier0-Admins,OU=Admins,OU=Tier0,DC=corp,DC=example,DC=com'" | 
    Where-Object { -not (Test-CyberArkAccount -SamAccountName $_.SamAccountName) }
if ($unmanaged) { Write-Warning "Unmanaged Tier 0 accounts: $($unmanaged.SamAccountName -join ', ')" }

# BeyondTrust: Verify policy coverage
# Teleport: Verify all DCs enrolled
$enrolledDCs = tsh ls --format=json | ConvertFrom-Json | Where-Object {$_.labels.tier -eq "0"}
$allDCs = Get-ADComputer -Filter "OperatingSystem -like '*Server*' -and Name -like 'DC*'" | Select-Object -ExpandProperty Name
$missing = $allDCs | Where-Object {$_ -notin $enrolledDCs.name}
if ($missing) { Write-Warning "DCs not enrolled in Teleport: $($missing -join ', ')" }
```

## Best Practices

1. **Start with Tier 0**: Secure the crown jewels first (DCs, AD CS, Azure AD Connect, Entra ID Global Admin)
2. **PAWs for all Tier 0/1 admins**: Privileged Access Workstations - no email, no browsing, no internet
3. **No cross-tier group nesting**: Ever. Use separate group hierarchies per tier.
4. **AD CS is critical infrastructure**: Treat CA compromise as domain compromise. HSM-backed keys, offline root.
5. **BloodHound is continuous**: Run SharpHound weekly; remediate paths before attackers find them.
6. **PAM = JIT + Recording + Approval**: No standing privileged access. Every session recorded, approved, time-limited.
6. **Entra ID P2 features are mandatory**: PIM, Identity Protection, Conditional Access, Access Reviews.
7. **Test break-glass accounts**: Document, secure, monitor, and test quarterly.
8. **Automate remediation**: GPO for tier separation, scripts for BloodHound findings, PAM APIs for provisioning.

## Related Skills
- `enterprise-dfir-windows-cloud-linux` - Forensic investigation of identity compromise
- `siem-engineering-sentinel-splunk-chronicle` - AD/Entra ID log ingestion and detection
- `detection-as-code-sigma-soar` - Sigma rules for AD CS abuse, Kerberos delegation, Golden Ticket
- `cti-stix-misp-opencti` - Threat intel on identity-based threat actors (APT29, FIN7, etc.)
- `network-ids-nsm-zeek-suricata` - Network detection of DCERPC, LDAP, Kerberos anomalies

## Limitations
- Tier model requires organizational commitment; cannot be enforced purely technically
- AD CS hardening may break legacy applications using certificate templates
- BloodHound data is point-in-time; attack paths change with every group membership modification
- PAM solutions add latency to admin workflows; balance security vs productivity
- Entra ID P2 licensing required for PIM, Identity Protection, Access Reviews
- Break-glass accounts create residual risk; must be rigorously controlled
- Cross-forest trusts complicate tier model; each forest needs independent tier structure

## Example

```bash
# Complete AD/Entra ID Hardening Deployment
cd ad-entra-defensive-hardening-pam

# 1. Deploy Tier 0/1/2 OU Structure and Groups
powershell -ExecutionPolicy Bypass -File deploy_tier_model.ps1 -Domain corp.example.com

# 2. Configure Authentication Policies and Silos
powershell -ExecutionPolicy Bypass -File configure_auth_policies.ps1

# 3. Harden AD CS (Run on CA Server)
powershell -ExecutionPolicy Bypass -File harden_adcs.ps1 -CAName "CORP-CA"

# 4. Run BloodHound Collection and Generate Remediation Plan
.\SharpHound.exe -c All --domain corp.example.com --output bh_initial.zip
powershell -ExecutionPolicy Bypass -File analyze_bloodhound.ps1 -Input bh_initial.zip -Output remediation.csv

# 5. Deploy CyberArk PAM for Tier 0
# (Manual: Create Safe, configure CPM, onboard accounts via PVWA)
powershell -ExecutionPolicy Bypass -File onboard_cyberark.ps1 -Safe Tier0-Credentials -Group Tier0-Admins

# 6. Configure Entra ID Conditional Access & PIM
powershell -ExecutionPolicy Bypass -File configure_entra_id.ps1 -TenantId xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx

# 7. Deploy Teleport for JIT RDP to DCs
# (On Teleport cluster)
teleport configure --output=file > teleport.yaml
# Edit teleport.yaml with Entra ID OIDC config
systemctl restart teleport

# 8. Validate Deployment
powershell -ExecutionPolicy Bypass -File validate_hardening.ps1 -Domain corp.example.com

# 9. Schedule Continuous Monitoring
# BloodHound: Weekly SharpHound collection via scheduled task
# PAM: Daily API audit of checked-out credentials
# Entra ID: Continuous sign-in log streaming to Sentinel
```

Expected outcomes:
- Zero standing Tier 0/1 admin access (all JIT via PAM)
- All AD CS templates remediated for ESC1-ESC15
- BloodHound attack paths to Tier 0 reduced to < 5 (from typically 50+)
- Entra ID MFA enforcement 100% for admin roles
- Mean time to detect identity compromise < 1 hour