# IncidentCommander

<div align="center">

```
  ___            _     _         _    ____                                          _
 |_ _|_ __   ___(_) __| | ___ _ __ | |/ ___|___  _ __ ___  _ __ ___   __ _ _ __   __| | ___ _ __
  | || '_ \ / __| |/ _` |/ _ \ '_ \| | |   / _ \| '_ ` _ \| '_ ` _ \ / _` | '_ \ / _` |/ _ \ '__|
  | || | | | (__| | (_| |  __/ | | | | |__| (_) | | | | | | | | | | | (_| | | | | (_| |  __/ |
 |___|_| |_|\___|_|\__,_|\___|_| |_|_|\____\___/|_| |_| |_|_| |_| |_|\__,_|_| |_|\__,_|\___|_|
```

**Windows Incident Response & Forensic Triage Toolkit**

[![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell&logoColor=white)](https://github.com/PowerShell/PowerShell)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Server%202016%2B-0078D6?logo=windows&logoColor=white)](https://docs.microsoft.com/windows)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![No Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)](README.md)
[![DFIR](https://img.shields.io/badge/DFIR-Forensic%20Triage-red)](README.md)

*Rapid forensic triage for Windows systems suspected of compromise. Collects volatile data, enumerates persistence mechanisms, and generates a structured incident response report — in minutes, not hours.*

</div>

---

## Overview

IncidentCommander is a PowerShell-native Windows incident response toolkit built for the **first 30 minutes** of a DFIR engagement. When a Windows workstation or server is suspected of compromise, an analyst runs IncidentCommander to systematically collect volatile forensic artifacts, detect common attacker techniques, and generate a prioritized findings report — before any volatile data is lost.

Built with zero external dependencies: no Pester, no third-party modules, no internet access required. Pure PowerShell 5.1 using built-in cmdlets and .NET.

### Why IncidentCommander?

The DFIR community has coined the phrase "order of volatility" — some forensic data (running processes, network connections, ARP cache) disappears the moment a machine is rebooted or a process terminates. IncidentCommander is designed to:

1. **Collect the most volatile data first** — processes, connections, logged-in users
2. **Apply heuristic detection** to identify anomalies without requiring IOC feeds
3. **Document everything** in a chain-of-custody-ready report
4. **Degrade gracefully** without admin rights, noting what was skipped
5. **Require nothing** — no installs, no modules, no configuration

---

## Feature Matrix

| Module | What It Collects | Key Detection Capabilities |
|--------|-----------------|---------------------------|
| **Get-SystemInfo** | OS version, build, uptime, hotfixes, installed software, Defender status, environment variables | Patch gap analysis, disabled AV/RTP detection, suspicious PATH entries |
| **Get-ProcessAudit** | All processes with PID, path, cmdline, parent, user, start time, hash, signature | Process name masquerading, encoding/obfuscation, LOLBas execution, unsigned binaries, execution from temp paths |
| **Get-NetworkAudit** | TCP/UDP connections with process mapping, DNS cache, ARP table, adapter config, SMB shares | Known C2/bad ports, scripting engines making HTTP connections, beaconing patterns, DGA domain detection |
| **Get-PersistenceCheck** | Run keys, startup folders, scheduled tasks, services, WMI subscriptions, IFEO, Winlogon | Suspicious autorun commands, non-baseline services in temp paths, WMI event filter persistence, IFEO debugger hijacking |
| **Get-UserAudit** | Local accounts, group memberships, logged-in sessions, Security event log (4624/4625/4634/4648) | Recently created accounts, brute force detection, pass-the-hash indicators, RDP access history |
| **Get-FileAudit** | Executables in temp dirs, recently modified system files, large staging archives, ADS, double extensions | Double-extension spoofing, timestomping detection, data staging indicators, alternate data streams |
| **Get-RegistryAudit** | Run keys, AppInit_DLLs, Winlogon, IFEO, WDigest, UAC config, firewall settings, LSASS protection | WDigest re-enablement, UAC disabled, LSASS PPL missing, AppInit_DLL injection, Defender exclusions |
| **New-ForensicReport** | Aggregates all module outputs | HTML/JSON/CSV report, severity-coded findings, MITRE ATT&CK mapping, integrity hashing |

---

## Requirements

- **OS:** Windows 10, Windows 11, Windows Server 2016, 2019, or 2022
- **PowerShell:** 5.1 or higher (built-in on all modern Windows)
- **Permissions:** Standard user for most collections; Administrator for full depth
- **Dependencies:** None — uses only built-in PowerShell cmdlets and .NET
- **Storage:** ~5–50 MB for a typical collection output

---

## Installation

```powershell
# Clone the repository
git clone https://github.com/yourusername/IncidentCommander.git
cd IncidentCommander

# Allow script execution for this session (does not persist)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Verify files are present
Get-ChildItem -Recurse | Select-Object FullName
```

No additional setup required. IncidentCommander uses only built-in PowerShell functionality.

---

## Usage

### Quick Start

```powershell
# Full incident response triage (run as Administrator for complete collection)
.\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Full

# Quick triage — key modules only (~2 min vs ~10 min for Full)
.\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Quick

# Specific modules only
.\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Modules Process,Network,Persistence

# Full collection with case metadata embedded in report
.\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Full -CaseNumber "IR-2026-042" -Analyst "E. Marez"

# Generate all report formats (HTML + JSON + CSV)
.\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Full -Format All

# Preview what would be collected without touching the system
.\IncidentCommander.ps1 -Full -WhatIf
```

### Parameters

| Parameter | Type | Description | Default |
|-----------|------|-------------|---------|
| `-OutputPath` | String | Directory for all output artifacts | `.\IR_<ComputerName>_<Timestamp>` |
| `-Full` | Switch | Run all modules with full depth | Off |
| `-Quick` | Switch | Run key modules only (SystemInfo, Process, Network, Persistence) | Off |
| `-Modules` | String[] | Specific modules to run | All |
| `-Format` | String | Report format: `HTML`, `JSON`, `CSV`, `All` | `HTML` |
| `-CaseNumber` | String | Case/incident number for report metadata | `N/A` |
| `-Analyst` | String | Analyst name for report | Current username |
| `-WhatIf` | Switch | Preview without executing | Off |

### Sample Output

```
  ___            _     _         _    ____                                          _
 |_ _|_ __   ___(_) __| | ___ _ __ | |/ ___|___  _ __ ___  _ __ ___   __ _ _ __   __| | ___ _ __
  ...

  Windows Incident Response & Forensic Triage Toolkit  |  v1.0.0
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  Target System  : WORKSTATION-04
  Collection Time: 2026-03-15 14:23:07 UTC-05:00
  Analyst        : E. Marez
  Case Number    : IR-2026-042
  ─────────────────────────────────────────────────────────────────────────────────────────────────

  ► Pre-Flight Checks
     [OK]      Running as Administrator — full collection enabled
     [INFO]    PowerShell version  →  5.1.19041.5007
     [INFO]    Execution policy (process scope)  →  Bypass

  ► Running Module: SystemInfo
     [OK]      Module completed in 4.2s  →  2 finding(s)

  ► Running Module: Process
     [OK]      Module completed in 12.1s  →  4 finding(s)

  ► Running Module: Network
     [OK]      Module completed in 3.7s  →  3 finding(s)

  ═══════════════════════════════════════════════════════
   COLLECTION COMPLETE  |  47.3 seconds
  ═══════════════════════════════════════════════════════

   Findings Summary:
     HIGH     : 6
     MEDIUM   : 8
     LOW      : 4
     INFO     : 2

   Output saved to: C:\IR\Case001
```

---

## Output Structure

After a full run, the output directory contains:

```
C:\IR\Case001\
├── IncidentCommander_Report_WORKSTATION-04_20260315_142307.html   # Primary report
├── IncidentCommander_Report_WORKSTATION-04_20260315_142307.json   # Machine-readable
├── IncidentCommander_Findings_WORKSTATION-04_20260315_142307.csv  # Findings export
├── session_metadata.json                                           # Collection metadata
├── report_integrity.txt                                            # SHA256 hashes of all files
├── artifacts/
│   ├── system_info.json           # Complete system configuration
│   ├── installed_software.csv     # All installed applications
│   ├── process_list.csv           # All running processes
│   ├── process_tree.txt           # Visual process tree (suspicious flagged)
│   ├── network_connections.csv    # TCP/UDP with process attribution
│   ├── dns_cache.csv              # DNS client cache
│   ├── smb_shares.csv             # Network shares
│   ├── persistence_entries.csv    # All persistence mechanisms found
│   ├── scheduled_tasks.csv        # All scheduled tasks
│   ├── local_users.csv            # Local user accounts
│   ├── failed_logons.csv          # Failed authentication events
│   ├── logon_events.csv           # Successful logon history
│   ├── suspicious_files.csv       # Files flagged as suspicious
│   ├── recent_system_files.csv    # Recently modified system files
│   ├── registry_findings.csv      # Registry audit results
│   └── run_keys.csv               # All Run/RunOnce registry entries
└── hashes/
    ├── process_hashes.csv         # SHA256 of all process executables
    └── suspicious_file_hashes.csv # SHA256 of flagged files
```

---

## What Gets Collected

### System Information
- OS version, build number, architecture, installation date
- Domain/workgroup membership (affects scope of lateral movement)
- Last boot time and uptime (short uptime may indicate evidence destruction)
- Complete Windows hotfix and patch history with patch gap calculation
- All installed software (flags remote access tools, hacking utilities)
- PowerShell version, execution policy, and logging configuration
- Windows Defender status, real-time protection state, signature currency
- All environment variables (flags malicious PATH modifications)
- Timezone and locale (critical for multi-region log correlation)

### Process Analysis
- Every running process: PID, name, path, command line, parent PID, user, start time
- SHA256 hash of each process executable for integrity verification
- Authenticode signature status (unsigned system-path binaries are high risk)
- Detection rules applied to every process:
  - Execution from temp, AppData, Downloads, or Public directories
  - Process name typosquatting (svch0st, lsas, crss, etc.)
  - Legitimate processes running from unexpected paths
  - PowerShell/cmd with encoded commands or hidden windows
  - LOLBas binaries (certutil, regsvr32, mshta, bitsadmin, etc.)
  - Processes with no executable path (possible fileless malware)
- Text-based indented process tree with suspicious process flagging

### Network State
- All TCP connections: local/remote endpoints, state, owning process name and path
- All UDP listeners with owning process
- Cross-referenced with suspicious_ports.json (C2 frameworks, backdoor ports)
- DNS client cache with DGA (Domain Generation Algorithm) detection
- ARP table for network topology mapping
- Network adapter configuration (IP, MAC, gateway, DNS servers)
- SMB network shares (flags unauthorized shares used for lateral movement)

### Persistence Mechanisms
Every common Windows persistence technique:
- `HKLM\SOFTWARE\...\Run`, `RunOnce`, `RunServices` (all hives)
- `HKCU\SOFTWARE\...\Run`, `RunOnce`, `RunServices`
- Startup folders: `%APPDATA%\...\Startup`, `%ProgramData%\...\StartUp`
- All scheduled tasks with full action command lines and triggers
- All Windows services vs. known-good baseline
- WMI event subscriptions (EventFilter, CommandLineConsumer, ScriptConsumer)
- IFEO Debugger key hijacking
- Winlogon Shell and Userinit values

### User Activity
- All local accounts: enabled state, last logon, password age, groups
- Administrators group membership (flags unauthorized admin accounts)
- Remote Desktop Users group
- Currently logged-in users and active sessions
- Security event log analysis (last 7 days, up to 1000 events):
  - Event 4624: Successful logons with type and source IP
  - Event 4625: Failed logons (brute force detection)
  - Event 4634: Logoff events
  - Event 4648: Explicit credential use (pass-the-hash indicator)
  - Event 4672: Special privilege assignment (admin logon)
- RDP connection history from registry

### File System Analysis
- Executables and scripts in: `%TEMP%`, `%APPDATA%`, `Downloads`, `Desktop`, `C:\Public`, `C:\ProgramData`
- Double-extension files (invoice.pdf.exe) in user-accessible directories
- Recently modified executables in: `System32`, `SysWOW64`, `drivers`, `Tasks`, Startup folders
- Large archives (>100 MB) in staging locations (data exfiltration prep indicators)
- Alternate Data Streams on files in user directories (NTFS-level hiding)
- Timestomping detection (created timestamp after modified timestamp)

### Registry Audit
- All Run/RunOnce/RunServices keys across HKLM and HKCU
- AppInit_DLLs (DLL injection into every user-mode process)
- Winlogon Shell and Userinit integrity
- WDigest UseLogonCredential (cleartext password caching — Mimikatz prep)
- LSASS RunAsPPL (Protected Process Light status)
- UAC EnableLUA and ConsentPromptBehaviorAdmin
- Windows Firewall per-profile enable status
- LocalAccountTokenFilterPolicy (pass-the-hash enablement)
- Windows Defender extension exclusions (AMSI bypass indicators)
- Known DLLs for unauthorized additions

---

## Incident Response Concepts

### What is Forensic Triage?

Forensic triage is the rapid, structured collection of key indicators from a potentially compromised system to determine the scope of an incident and guide deeper investigation. Triage prioritizes breadth over depth — the goal is to quickly answer:

1. **Is this system actually compromised?** (or is it a false alarm?)
2. **What persistence has the attacker established?** (what survives reboot?)
3. **How did they get in and when?** (initial access vector and timeline)
4. **What did they do?** (lateral movement, data access, exfiltration)
5. **Are there other affected systems?** (C2 infrastructure, lateral movement targets)

### Order of Volatility

DFIR practitioners collect data in order from most to least volatile — data that disappears first must be captured first:

| Priority | Data Type | Volatility | IncidentCommander Module |
|----------|-----------|------------|--------------------------|
| 1 | CPU registers, cache | Immediate (collection changes them) | — |
| 2 | **Running processes, network connections** | Lost on process termination/reboot | ProcessAudit, NetworkAudit |
| 3 | **Memory contents** | Lost on reboot (partial: pagefile) | ProcessAudit (hashes, cmdlines) |
| 4 | **Windows Registry (in-memory hive)** | Lost on reboot | RegistryAudit |
| 5 | **Temp files, prefetch, event logs** | Rotated, overwritten over time | FileAudit, UserAudit |
| 6 | **File system (disk)** | Persists until overwritten | FileAudit, PersistenceCheck |
| 7 | Remote logs, backups | Stable | — |

IncidentCommander's module execution order follows this principle.

### Chain of Custody

In formal incident response (especially those involving legal proceedings), chain of custody documentation is required to establish that collected evidence has not been tampered with. IncidentCommander supports this with:

- **Timestamping:** All collections are timestamped at the moment of capture
- **Integrity hashing:** `report_integrity.txt` contains SHA256 hashes of all generated files
- **Session metadata:** `session_metadata.json` records analyst, case number, admin status, and PS version
- **Read-only operation:** The toolkit makes no modifications to the target system

For formal legal cases, supplement IncidentCommander with:
- A write-blocked disk image (FTK Imager, dc3dd)
- Memory acquisition (WinPmem, Magnet RAM Capture)
- Commercial chain-of-custody documentation

### MITRE ATT&CK Framework

IncidentCommander findings are cross-referenced with the [MITRE ATT&CK](https://attack.mitre.org) framework — the industry-standard taxonomy for adversary tactics, techniques, and procedures. Each finding includes the relevant technique ID (e.g., `T1059.001` for PowerShell execution) to facilitate:

- Threat actor attribution
- Detection gap analysis
- Communication with stakeholders unfamiliar with technical indicators

---

## Permissions

### Without Administrator Rights

IncidentCommander runs with reduced functionality as a standard user. The following are **skipped** and noted in the report:

- Security Event Log analysis (requires admin or specific audit rights)
- Full HKLM registry hive access (some keys require elevation)
- WMI event subscription enumeration
- Service binary path verification via SCM
- Process memory details (handles, loaded modules)
- Some System32 directory file operations

### With Administrator Rights (Recommended)

Full collection is enabled. Run PowerShell as Administrator:

```powershell
# Open elevated PowerShell, then run:
.\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Full
```

---

## Use Cases

### Compromised Workstation Triage

An employee reports unusual system behavior — slow performance, unexpected pop-ups, disabled AV:

```powershell
.\IncidentCommander.ps1 -OutputPath C:\IR\Ticket-1234 -Full -CaseNumber "Ticket-1234" -Analyst "SOC-L1"
```

Review the HTML report. Focus on **High** findings first. Look for:
- Processes running from `%TEMP%` or `AppData`
- Disabled Windows Defender
- Unknown Run key entries
- Scheduled tasks with encoded PowerShell

### Active Malware Investigation

Antivirus alerted on a binary but may not have caught everything:

```powershell
# Quick initial assessment
.\IncidentCommander.ps1 -OutputPath C:\IR\MAL-042 -Quick -CaseNumber "MAL-042"

# After reviewing quick results, run targeted follow-up
.\IncidentCommander.ps1 -OutputPath C:\IR\MAL-042-Deep -Modules Persistence,Registry,File -Full
```

### Insider Threat Response

Suspected unauthorized data access or exfiltration:

```powershell
.\IncidentCommander.ps1 -OutputPath C:\IR\HR-2026 -Full -Format All -CaseNumber "HR-2026"
```

Focus modules: **UserAudit** (logon history, RDP), **FileAudit** (large archives, staging), **NetworkAudit** (external connections).

### Post-Incident Verification

Verify a system is clean after remediation:

```powershell
.\IncidentCommander.ps1 -OutputPath C:\IR\Verify-001 -Modules Persistence,Registry -CaseNumber "VERIFY-001"
```

---

## Testing

IncidentCommander includes a comprehensive test suite in `tests/Test-IncidentCommander.ps1`.

```powershell
# Run with the built-in test runner (no dependencies required)
.\tests\Test-IncidentCommander.ps1 -RunBuiltIn

# Run with Pester 5+ (if installed)
Install-Module Pester -MinimumVersion 5.0 -Force
Invoke-Pester .\tests\Test-IncidentCommander.ps1 -Output Detailed
```

The test suite validates:
- All required files are present
- All JSON config files parse correctly
- All PowerShell module files have no syntax errors
- All module functions are available after dot-sourcing
- Detection logic correctly identifies suspicious patterns
- Detection logic does not generate false positives on clean input
- README documentation completeness

See [tests/README.md](tests/README.md) for detailed test documentation.

---

## Project Structure

```
IncidentCommander/
├── IncidentCommander.ps1           # Main orchestrator — run this
├── modules/
│   ├── Get-SystemInfo.ps1          # OS, patches, AV, environment
│   ├── Get-ProcessAudit.ps1        # Running processes, heuristic analysis
│   ├── Get-NetworkAudit.ps1        # Connections, DNS, ARP, shares
│   ├── Get-PersistenceCheck.ps1    # Run keys, tasks, services, WMI, IFEO
│   ├── Get-UserAudit.ps1           # Accounts, logon events, brute force
│   ├── Get-FileAudit.ps1           # Suspicious files, ADS, timestomping
│   ├── Get-RegistryAudit.ps1       # Registry integrity and config checks
│   └── New-ForensicReport.ps1      # HTML/JSON/CSV report generation
├── config/
│   ├── suspicious_ports.json       # C2 framework and malware ports
│   ├── suspicious_paths.json       # Malware drop locations, LOLBas
│   └── baseline_services.json      # Known-good Windows service list
├── sample_output/
│   └── README.md                   # Sample output documentation
├── tests/
│   ├── Test-IncidentCommander.ps1  # Full test suite (Pester + built-in runner)
│   └── README.md                   # Testing documentation
├── LICENSE                         # MIT License
└── README.md                       # This file
```

---

## Extending IncidentCommander

### Adding a New Module

1. Create `modules/Get-YourModule.ps1` following the existing module structure:
   - Function named `Get-YourModule` accepting `[Parameter(Mandatory)][string]$OutputPath`
   - Returns `[PSCustomObject]` with `ModuleName`, `Status`, `Findings`, `Data`
   - Add findings via the internal `Add-Finding` helper function

2. Register the module in `IncidentCommander.ps1`:
   ```powershell
   # In $moduleMap hashtable:
   'YourModule' = Join-Path $Script:ScriptRoot 'modules\Get-YourModule.ps1'

   # In $allModules array:
   $allModules = @('SystemInfo', 'Process', ..., 'YourModule')
   ```

3. Add test cases to `tests/Test-IncidentCommander.ps1`

### Updating Config Files

The JSON config files in `config/` are designed to be maintained independently:

- **suspicious_ports.json** — Update with new C2 framework ports from threat intelligence
- **suspicious_paths.json** — Add new LOLBas entries or malware drop paths
- **baseline_services.json** — Customize for your environment's expected services

---

## Contributing

Contributions welcome. Please:

1. Fork the repository and create a feature branch
2. Write or update tests for any new functionality
3. Ensure all tests pass: `.\tests\Test-IncidentCommander.ps1 -RunBuiltIn`
4. Submit a pull request with a clear description of changes
5. Follow PowerShell best practices: Verb-Noun naming, comment-based help, proper error handling

Issues and feature requests should be filed through GitHub Issues.

---

## Disclaimer

IncidentCommander is provided for **authorized incident response and security research only**. Only run this tool on systems you own or have explicit written authorization to investigate. The authors assume no liability for unauthorized use.

This tool performs read-only operations and does not modify system state. However, for formal legal proceedings, evidence should be collected using validated commercial tools with documented chain-of-custody procedures.

---

## License

MIT License — see [LICENSE](LICENSE) for full text.

---

## References & Further Reading

- [MITRE ATT&CK Framework](https://attack.mitre.org) — Adversary tactics, techniques, and procedures
- [SANS DFIR Posters](https://www.sans.org/posters/) — Windows Forensic Analysis and Malware Analysis cheat sheets
- [Malware Archaeology Cheat Sheets](https://www.malwarearchaeology.com/cheat-sheets) — Windows logging and event ID reference
- [Living Off the Land Binaries (LOLBAS)](https://lolbas-project.github.io) — Legitimate Windows tools abused by attackers
- [NIST SP 800-61](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final) — Computer Security Incident Handling Guide
- [Volatility Framework](https://www.volatilityfoundation.org) — Memory forensics (complement to IncidentCommander)
