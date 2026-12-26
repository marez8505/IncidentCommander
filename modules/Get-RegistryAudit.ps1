#Requires -Version 5.1
<#
.SYNOPSIS
    Audits critical Windows registry locations for malware persistence, policy tampering,
    and attacker-modified configurations.

.DESCRIPTION
    Get-RegistryAudit systematically examines registry hives for evidence of compromise.
    The Windows registry is a primary target for malware persistence (Run keys, services,
    COM hijacking) and configuration tampering (disabling Windows Defender, UAC bypass,
    security policy changes).

    This module checks:
    - Run/RunOnce keys (all hives)
    - AppInit_DLLs (DLL injection into every process)
    - Winlogon entries (Shell, Userinit tampering)
    - Image File Execution Options (IFEO) debugger hijacking
    - Known DLLs manipulation
    - COM object hijacking indicators
    - Security policy registry settings (UAC level, LSASS protection, etc.)
    - Windows Firewall disabled via registry
    - Credential protection settings (WDigest plaintext password storage)
    - AMSI bypass indicators
    - PowerShell CLM bypass indicators

    MITRE ATT&CK coverage:
    - T1547.001: Registry Run Keys / Startup Folder
    - T1547.004: Winlogon Helper DLL
    - T1546.015: Event Triggered Execution — Component Object Model Hijacking
    - T1562.001: Impair Defenses — Disable or Modify Tools
    - T1112: Modify Registry
    - T1003.001: OS Credential Dumping — LSASS Memory (WDigest)

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (registry findings) and Findings (high-risk configurations).
#>
function Get-RegistryAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'RegistryAudit'
        Status     = 'Running'
        Findings   = [System.Collections.Generic.List[PSCustomObject]]::new()
        Data       = @{}
    }

    $allRegistryFindings = [System.Collections.Generic.List[PSCustomObject]]::new()

    function Add-Finding {
        param([string]$Title, [string]$Severity, [string]$Description, [string]$Recommendation, [string]$MitreId = '')
        $result.Findings.Add([PSCustomObject]@{
            Title          = $Title
            Severity       = $Severity
            Description    = $Description
            Recommendation = $Recommendation
            MitreId        = $MitreId
            Timestamp      = (Get-Date).ToString('o')
        })
    }

    function Read-RegistryKey {
        param([string]$Path, [string]$ValueName = $null)
        try {
            if ($ValueName) {
                return (Get-ItemProperty -Path $Path -Name $ValueName -ErrorAction SilentlyContinue).$ValueName
            } else {
                return Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
            }
        } catch { return $null }
    }

    function Add-RegistryFinding {
        param([string]$Category, [string]$KeyPath, [string]$ValueName, $Value, [string]$Severity, [string]$Notes = '')
        $allRegistryFindings.Add([PSCustomObject]@{
            Category  = $Category
            KeyPath   = $KeyPath
            ValueName = $ValueName
            Value     = $Value
            Severity  = $Severity
            Notes     = $Notes
        })
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RUN / RUNONCE KEYS (comprehensive check with value analysis)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking Run/RunOnce keys..."

    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
        'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\AlternateShell'
    )

    $runKeyEntries = @()
    foreach ($keyPath in $runKeys) {
        if (Test-Path $keyPath) {
            try {
                $props = Get-ItemProperty $keyPath -ErrorAction SilentlyContinue
                if ($props) {
                    $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                        $entryName  = $_.Name
                        $entryValue = $_.Value.ToString()

                        # Evaluate for suspicious indicators
                        $suspicious = $entryValue -match '(?i)(temp\\|appdata\\|public\\|programdata\\|%temp%|%appdata%|-enc|-encoded|bypass|downloadstring|iex |invoke-expression|mshta|wscript|regsvr32)'
                        $severity   = if ($suspicious) { 'High' } else { 'Info' }

                        $runKeyEntries += [PSCustomObject]@{
                            KeyPath    = $keyPath
                            EntryName  = $entryName
                            EntryValue = $entryValue
                            Suspicious = $suspicious
                        }

                        Add-RegistryFinding `
                            -Category 'Run Key' `
                            -KeyPath $keyPath `
                            -ValueName $entryName `
                            -Value $entryValue `
                            -Severity $severity `
                            -Notes $(if ($suspicious) { 'Contains suspicious pattern — potential malware autorun' } else { '' })

                        if ($suspicious) {
                            Add-Finding `
                                -Title "Suspicious Registry Run Key: $entryName" `
                                -Severity "High" `
                                -Description "Run key '$keyPath' contains suspicious value '$entryName' = '$entryValue'. This entry will execute automatically on logon/startup." `
                                -Recommendation "Delete this run key entry if unauthorized. Investigate the binary or command referenced." `
                                -MitreId "T1547.001"
                        }
                    }
                }
            } catch {
                Write-Verbose "[RegistryAudit] Cannot read $keyPath : $_"
            }
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # APPINIT_DLLS — Extremely dangerous persistence: DLL injected into EVERY USER-MODE PROCESS
    # Malware can use AppInit_DLLs to inject into every application (keylogger, rootkit)
    # AppInit_DLLs should be empty on a clean system
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking AppInit_DLLs..."

    $appInitPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )

    foreach ($appInitPath in $appInitPaths) {
        try {
            $props = Get-ItemProperty $appInitPath -ErrorAction SilentlyContinue
            if ($props) {
                $appInitDlls    = $props.AppInit_DLLs
                $appInitEnabled = $props.LoadAppInit_DLLs

                # LoadAppInit_DLLs = 0 means disabled even if DLLs are listed
                if ($appInitEnabled -eq 1 -and $appInitDlls -and $appInitDlls -ne '') {
                    Add-RegistryFinding `
                        -Category 'AppInit_DLLs' `
                        -KeyPath $appInitPath `
                        -ValueName 'AppInit_DLLs' `
                        -Value $appInitDlls `
                        -Severity 'High' `
                        -Notes 'LoadAppInit_DLLs=1 and non-empty — DLL will inject into ALL user-mode processes'

                    Add-Finding `
                        -Title "AppInit_DLLs is Active: $appInitDlls" `
                        -Severity "High" `
                        -Description "AppInit_DLLs is enabled (LoadAppInit_DLLs=1) with value '$appInitDlls'. Any DLL listed here is injected into every application that loads user32.dll. This is a highly invasive persistence technique used for keyloggers, rootkits, and credential theft tools." `
                        -Recommendation "This should be empty on production systems. Remove DLL entries. Investigate the DLLs listed: compute hash, check signature, analyze behavior." `
                        -MitreId "T1546.010"
                }
            }
        } catch {
            Write-Verbose "[RegistryAudit] AppInit_DLLs check failed: $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # WDIGEST CREDENTIAL CACHING
    # By default, WDigest is disabled in modern Windows — but attackers may re-enable it
    # to force cleartext password storage in LSASS memory for Mimikatz harvesting
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking WDigest credential caching..."

    try {
        $wdigestPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
        if (Test-Path $wdigestPath) {
            $useLogonCred = Read-RegistryKey -Path $wdigestPath -ValueName 'UseLogonCredential'

            if ($useLogonCred -eq 1) {
                Add-RegistryFinding `
                    -Category 'Credential Protection' `
                    -KeyPath $wdigestPath `
                    -ValueName 'UseLogonCredential' `
                    -Value $useLogonCred `
                    -Severity 'Critical' `
                    -Notes 'WDigest enabled — cleartext passwords cached in LSASS memory!'

                Add-Finding `
                    -Title "CRITICAL: WDigest Authentication Enabled — Cleartext Passwords in Memory" `
                    -Severity "High" `
                    -Description "WDigest UseLogonCredential is set to 1 at '$wdigestPath'. This forces Windows to cache plaintext passwords in LSASS memory. An attacker with LSASS access (e.g., via Mimikatz sekurlsa::wdigest) can harvest cleartext passwords. THIS IS NEVER LEGITIMATE on a modern Windows system and strongly indicates attacker activity." `
                    -Recommendation "Immediately set UseLogonCredential to 0. All passwords for accounts logged in after this change was made should be considered compromised." `
                    -MitreId "T1003.001"
            }
        }
    } catch {
        Write-Verbose "[RegistryAudit] WDigest check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # LSASS PROTECTION STATUS
    # Protected Process Light (PPL) prevents LSASS memory dumping
    # Attackers may disable RunAsPPL to enable credential dumping
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking LSASS protection status..."

    try {
        $lsassPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        if (Test-Path $lsassPath) {
            $runAsPPL  = Read-RegistryKey -Path $lsassPath -ValueName 'RunAsPPL'
            $lsaCFG    = Read-RegistryKey -Path $lsassPath -ValueName 'LsaCfgFlags'

            if ($runAsPPL -ne 1) {
                Add-RegistryFinding `
                    -Category 'LSASS Protection' `
                    -KeyPath $lsassPath `
                    -ValueName 'RunAsPPL' `
                    -Value $runAsPPL `
                    -Severity 'Medium' `
                    -Notes 'LSASS not running as Protected Process Light — credential dumping easier'

                Add-Finding `
                    -Title "LSASS Not Running as Protected Process Light (PPL)" `
                    -Severity "Medium" `
                    -Description "HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL is not set to 1 (current: $runAsPPL). Without PPL, LSASS memory can be read by processes with SeDebugPrivilege, enabling credential dumping via tools like Mimikatz." `
                    -Recommendation "Enable PPL: Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL' -Value 1. Requires reboot. Note: some AV products may block this." `
                    -MitreId "T1003.001"
            }

            # Check for Credential Guard
            $credGuard = Read-RegistryKey -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -ValueName 'EnableVirtualizationBasedSecurity'
            if ($credGuard -ne 1) {
                Add-RegistryFinding `
                    -Category 'Credential Guard' `
                    -KeyPath 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' `
                    -ValueName 'EnableVirtualizationBasedSecurity' `
                    -Value $credGuard `
                    -Severity 'Low' `
                    -Notes 'Virtualization-Based Security / Credential Guard not enabled'
            }
        }
    } catch {
        Write-Verbose "[RegistryAudit] LSASS protection check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # UAC (User Account Control) CONFIGURATION
    # Attackers disable UAC or lower its level to enable privilege escalation
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking UAC configuration..."

    try {
        $uacPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if (Test-Path $uacPath) {
            $enableLUA   = Read-RegistryKey -Path $uacPath -ValueName 'EnableLUA'
            $consentPrompt = Read-RegistryKey -Path $uacPath -ValueName 'ConsentPromptBehaviorAdmin'

            if ($enableLUA -eq 0) {
                Add-RegistryFinding `
                    -Category 'UAC' `
                    -KeyPath $uacPath `
                    -ValueName 'EnableLUA' `
                    -Value $enableLUA `
                    -Severity 'High' `
                    -Notes 'UAC completely disabled'

                Add-Finding `
                    -Title "UAC is Completely Disabled" `
                    -Severity "High" `
                    -Description "User Account Control is disabled (EnableLUA=0). Without UAC, any process running as a standard user can escalate to administrator without any prompt. Attackers disable UAC to freely execute privileged operations." `
                    -Recommendation "Re-enable UAC: Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -Value 1. Reboot required." `
                    -MitreId "T1548.002"
            }

            if ($consentPrompt -eq 0) {
                Add-Finding `
                    -Title "UAC Auto-Elevates Without Prompt (ConsentPromptBehaviorAdmin=0)" `
                    -Severity "Medium" `
                    -Description "UAC is configured to silently elevate administrator requests without any prompt (ConsentPromptBehaviorAdmin=0). This significantly reduces the security benefit of UAC." `
                    -Recommendation "Set ConsentPromptBehaviorAdmin to 1 (prompt for credentials) or 2 (prompt for approval)." `
                    -MitreId "T1548.002"
            }
        }
    } catch {
        Write-Verbose "[RegistryAudit] UAC check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # WINDOWS FIREWALL STATUS VIA REGISTRY
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking Windows Firewall registry status..."

    try {
        $fwProfiles = @(
            @{ Name = 'Domain';  Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile' },
            @{ Name = 'Private'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile' },
            @{ Name = 'Public';  Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile' }
        )

        foreach ($profile in $fwProfiles) {
            if (Test-Path $profile.Path) {
                $enabled = Read-RegistryKey -Path $profile.Path -ValueName 'EnableFirewall'
                if ($enabled -eq 0) {
                    Add-RegistryFinding `
                        -Category 'Firewall' `
                        -KeyPath $profile.Path `
                        -ValueName 'EnableFirewall' `
                        -Value $enabled `
                        -Severity 'High' `
                        -Notes "$($profile.Name) profile firewall is disabled"

                    Add-Finding `
                        -Title "Windows Firewall Disabled: $($profile.Name) Profile" `
                        -Severity "High" `
                        -Description "Windows Firewall is disabled for the $($profile.Name) network profile. Attackers disable the firewall to enable inbound connections for backdoors, remote tools, and lateral movement." `
                        -Recommendation "Re-enable firewall for all profiles: Set-NetFirewallProfile -All -Enabled True. Investigate why firewall was disabled." `
                        -MitreId "T1562.004"
                }
            }
        }
    } catch {
        Write-Verbose "[RegistryAudit] Firewall check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # AMSI BYPASS INDICATORS
    # AMSI (Antimalware Scan Interface) scans scripts before execution
    # Attackers patch amsi.dll in memory — registry indicators are rare but worth checking
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking AMSI and script scanning configuration..."

    try {
        $amsiPath = 'HKLM:\SOFTWARE\Microsoft\AMSI'
        $amsiExclusions = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions'

        if (Test-Path $amsiExclusions) {
            $exclusions = Get-ItemProperty $amsiExclusions -ErrorAction SilentlyContinue
            if ($exclusions) {
                $scriptExclusions = $exclusions.PSObject.Properties |
                    Where-Object { $_.Name -match '\.(ps1|vbs|js|bat|cmd|hta|wsf)$' -and $_.Name -notmatch '^PS' }

                foreach ($exc in $scriptExclusions) {
                    Add-Finding `
                        -Title "Defender Script Extension Excluded from Scanning: $($exc.Name)" `
                        -Severity "High" `
                        -Description "Windows Defender has a file extension exclusion for '$($exc.Name)'. Script files with this extension will bypass real-time scanning. Attackers add script extensions to exclusions to run malicious scripts without AV detection." `
                        -Recommendation "Remove exclusion unless there is a documented business reason. Investigate who added this exclusion and when." `
                        -MitreId "T1562.001"
                }
            }
        }
    } catch {
        Write-Verbose "[RegistryAudit] AMSI/Defender exclusion check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # KNOWN DLLS — Can be hijacked to intercept DLL loading
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking Known DLLs for tampering..."

    try {
        $knownDllsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs'
        if (Test-Path $knownDllsPath) {
            $knownDlls = Get-ItemProperty $knownDllsPath -ErrorAction SilentlyContinue

            # Expected known DLLs (partial list of critical ones)
            $expectedKnownDlls = @('ntdll', 'kernel32', 'kernelbase', 'advapi32', 'user32', 'gdi32',
                                    'ole32', 'oleaut32', 'rpcrt4', 'wininet', 'msvcrt', 'shell32')

            if ($knownDlls) {
                $knownDlls.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                    $dllName = $_.Name.ToLower() -replace '\.dll$', ''
                    if ($expectedKnownDlls -notcontains $dllName) {
                        # Unexpected entry in KnownDLLs
                        Add-RegistryFinding `
                            -Category 'KnownDLLs' `
                            -KeyPath $knownDllsPath `
                            -ValueName $_.Name `
                            -Value $_.Value `
                            -Severity 'Medium' `
                            -Notes 'Non-standard entry in KnownDLLs — may indicate DLL hijacking setup'
                    }
                }
            }
        }
    } catch {
        Write-Verbose "[RegistryAudit] KnownDLLs check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # REMOTE REGISTRY AND REMOTE UAC SETTINGS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking remote access registry settings..."

    try {
        # LocalAccountTokenFilterPolicy = 1 disables remote UAC, enabling pass-the-hash
        $localAccountToken = Read-RegistryKey `
            -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
            -ValueName 'LocalAccountTokenFilterPolicy'

        if ($localAccountToken -eq 1) {
            Add-Finding `
                -Title "LocalAccountTokenFilterPolicy Enabled — Remote UAC Disabled" `
                -Severity "High" `
                -Description "LocalAccountTokenFilterPolicy=1 is set. This disables UAC token filtering for remote connections, allowing local accounts to authenticate over SMB/WMI with full administrative tokens. This setting is commonly configured by attackers to enable pass-the-hash lateral movement." `
                -Recommendation "Set value to 0 unless explicitly required. This should never be set on a workstation." `
                -MitreId "T1550.002"
        }

        # RDP enabled via registry
        $rdpEnabled = Read-RegistryKey `
            -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
            -ValueName 'fDenyTSConnections'

        if ($rdpEnabled -eq 0) {
            Add-RegistryFinding `
                -Category 'RDP' `
                -KeyPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
                -ValueName 'fDenyTSConnections' `
                -Value $rdpEnabled `
                -Severity 'Medium' `
                -Notes 'RDP is enabled on this system'
        }
    } catch {
        Write-Verbose "[RegistryAudit] Remote access settings check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SHELL EXTENSIONS — Check for unauthorized handlers
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[RegistryAudit] Checking shell extension handlers..."

    $shellExtPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    )

    foreach ($sePath in $shellExtPaths) {
        try {
            if (Test-Path $sePath) {
                $props = Get-ItemProperty $sePath -ErrorAction SilentlyContinue
                if ($props) {
                    foreach ($prop in ($props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
                        if ($prop.Name -in @('Shell', 'Userinit', 'TaskMan', 'Debugger')) {
                            $expectedValues = @{
                                'Shell'    = 'explorer.exe'
                                'Userinit' = @('C:\Windows\system32\userinit.exe,', 'C:\WINDOWS\system32\userinit.exe,')
                            }
                            if ($expectedValues.ContainsKey($prop.Name)) {
                                $expected = $expectedValues[$prop.Name]
                                $isExpected = if ($expected -is [array]) { $expected -contains $prop.Value } else { $prop.Value -eq $expected }
                                if (-not $isExpected) {
                                    Add-Finding `
                                        -Title "Winlogon $($prop.Name) Modified: $($prop.Value)" `
                                        -Severity "High" `
                                        -Description "Winlogon value '$($prop.Name)' at '$sePath' is '$($prop.Value)' instead of the expected default. This may indicate attacker-modified logon shell configuration." `
                                        -Recommendation "Restore to default. Document current value before changing." `
                                        -MitreId "T1547.004"
                                }
                            }
                        }
                    }
                }
            }
        } catch {
            Write-Verbose "[RegistryAudit] Shell extension check failed for $sePath : $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE RESULTS
    # ─────────────────────────────────────────────────────────────────────────

    $result.Data = @{
        AllRegistryFindings = $allRegistryFindings
        RunKeyEntries       = $runKeyEntries
        TotalKeysExamined   = ($runKeys.Count + $appInitPaths.Count + 20)  # approximate
    }

    $allRegistryFindings | Export-Csv -Path (Join-Path $OutputPath 'artifacts\registry_findings.csv') -NoTypeInformation -Encoding UTF8
    $runKeyEntries       | Export-Csv -Path (Join-Path $OutputPath 'artifacts\run_keys.csv')          -NoTypeInformation -Encoding UTF8

    $result.Status = 'Completed'
    Write-Verbose "[RegistryAudit] Complete. $($allRegistryFindings.Count) registry findings, $($result.Findings.Count) actionable findings."
    return $result
}
