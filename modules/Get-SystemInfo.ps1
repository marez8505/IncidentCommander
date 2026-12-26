#Requires -Version 5.1
<#
.SYNOPSIS
    Collects comprehensive system information and configuration for incident response triage.

.DESCRIPTION
    Get-SystemInfo is the foundational module of IncidentCommander. It gathers static and
    semi-static system information that establishes the baseline context for the investigation:
    who owns this machine, what OS version, how long has it been up, what's patched, and
    what security controls are in place.

    From a forensic perspective, this data helps answer:
    - Was this system already outdated/unpatched before compromise?
    - Is Windows Defender active, or was it disabled by the attacker?
    - What domain is this machine on (affects lateral movement scope)?
    - What software is installed that could be a vector or tool?

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (collected system info) and Findings (anomalies/risks detected).
#>
function Get-SystemInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'SystemInfo'
        Status     = 'Running'
        Findings   = [System.Collections.Generic.List[PSCustomObject]]::new()
        Data       = @{}
    }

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

    # ─────────────────────────────────────────────────────────────────────────
    # OS AND MACHINE IDENTITY
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Collecting OS and machine identity..."

    $osInfo = $null
    try {
        $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    } catch {
        Write-Warning "[SystemInfo] Could not query Win32_OperatingSystem: $_"
    }

    $computerSystem = $null
    try {
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    } catch {
        Write-Warning "[SystemInfo] Could not query Win32_ComputerSystem: $_"
    }

    $systemIdentity = [PSCustomObject]@{
        ComputerName        = $env:COMPUTERNAME
        Domain              = if ($computerSystem) { $computerSystem.Domain } else { 'Unknown' }
        DomainJoined        = if ($computerSystem) { $computerSystem.PartOfDomain } else { $false }
        Workgroup           = if ($computerSystem) { $computerSystem.Workgroup } else { 'Unknown' }
        Manufacturer        = if ($computerSystem) { $computerSystem.Manufacturer } else { 'Unknown' }
        Model               = if ($computerSystem) { $computerSystem.Model } else { 'Unknown' }
        OSCaption           = if ($osInfo) { $osInfo.Caption } else { $env:OS }
        OSVersion           = if ($osInfo) { $osInfo.Version } else { [System.Environment]::OSVersion.Version.ToString() }
        OSBuildNumber       = if ($osInfo) { $osInfo.BuildNumber } else { [System.Environment]::OSVersion.Version.Build.ToString() }
        OSArchitecture      = if ($osInfo) { $osInfo.OSArchitecture } else { $env:PROCESSOR_ARCHITECTURE }
        ServicePack         = if ($osInfo) { $osInfo.ServicePackMajorVersion } else { 0 }
        InstallDate         = if ($osInfo) { $osInfo.InstallDate } else { $null }
        LastBootTime        = if ($osInfo) { $osInfo.LastBootUpTime } else { $null }
        UptimeHours         = if ($osInfo) { [math]::Round(((Get-Date) - $osInfo.LastBootUpTime).TotalHours, 1) } else { 0 }
        TotalRAM_GB         = if ($computerSystem) { [math]::Round($computerSystem.TotalPhysicalMemory / 1GB, 2) } else { 0 }
        LogicalProcessors   = if ($computerSystem) { $computerSystem.NumberOfLogicalProcessors } else { 0 }
    }

    # Forensic significance: Very short uptime may indicate recent reboot to clear volatile data
    if ($systemIdentity.UptimeHours -lt 0.5) {
        Add-Finding `
            -Title "Very Recent System Reboot" `
            -Severity "Medium" `
            -Description "System was booted less than 30 minutes ago (uptime: $($systemIdentity.UptimeHours) hours). Recent reboots destroy volatile forensic artifacts including network connections, process memory, and Windows prefetch data." `
            -Recommendation "Check Windows Event Log for shutdown/reboot events (Event ID 1074, 6006). Prioritize volatile data collection immediately." `
            -MitreId "T1529"
    } elseif ($systemIdentity.UptimeHours -lt 2) {
        Add-Finding `
            -Title "Recent System Reboot" `
            -Severity "Low" `
            -Description "System was booted $($systemIdentity.UptimeHours) hours ago. Some volatile artifacts may be lost." `
            -Recommendation "Review reboot events in Event Log (Event ID 1074, 6006) to determine if reboot was authorized."
    }

    $result.Data['SystemIdentity'] = $systemIdentity

    # ─────────────────────────────────────────────────────────────────────────
    # POWERSHELL VERSION AND EXECUTION POLICY
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Collecting PowerShell configuration..."

    $psConfig = [PSCustomObject]@{
        PSVersion        = $PSVersionTable.PSVersion.ToString()
        PSEdition        = $PSVersionTable.PSEdition
        ExecutionPolicies = (Get-ExecutionPolicy -List | ForEach-Object {
            [PSCustomObject]@{ Scope = $_.Scope.ToString(); Policy = $_.ExecutionPolicy.ToString() }
        })
        PSLoggingEnabled          = $false
        ScriptBlockLoggingEnabled = $false
        ModuleLoggingEnabled      = $false
        TranscriptionEnabled      = $false
    }

    # Check PowerShell logging configuration (critical for IR — attackers often disable this)
    try {
        $psLoggingPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
        if (Test-Path $psLoggingPath) {
            $scriptBlockKey = Join-Path $psLoggingPath 'ScriptBlockLogging'
            $moduleLogKey   = Join-Path $psLoggingPath 'ModuleLogging'
            $transcriptKey  = Join-Path $psLoggingPath 'Transcription'

            if (Test-Path $scriptBlockKey) {
                $sbl = Get-ItemProperty $scriptBlockKey -ErrorAction SilentlyContinue
                $psConfig.ScriptBlockLoggingEnabled = ($sbl.EnableScriptBlockLogging -eq 1)
            }
            if (Test-Path $moduleLogKey) {
                $ml = Get-ItemProperty $moduleLogKey -ErrorAction SilentlyContinue
                $psConfig.ModuleLoggingEnabled = ($ml.EnableModuleLogging -eq 1)
            }
            if (Test-Path $transcriptKey) {
                $tr = Get-ItemProperty $transcriptKey -ErrorAction SilentlyContinue
                $psConfig.TranscriptionEnabled = ($tr.EnableTranscripting -eq 1)
            }
        }
    } catch {
        Write-Verbose "[SystemInfo] Could not check PS logging registry keys: $_"
    }

    # PowerShell logging is critical for detecting malicious PS activity
    if (-not $psConfig.ScriptBlockLoggingEnabled) {
        Add-Finding `
            -Title "PowerShell Script Block Logging Disabled" `
            -Severity "Medium" `
            -Description "Script Block Logging is not enabled. This means PowerShell command execution is not being logged to the event log (Event ID 4104), limiting post-incident investigation capabilities." `
            -Recommendation "Enable via GPO: Computer Config > Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging" `
            -MitreId "T1562.002"
    }

    if (-not $psConfig.ModuleLoggingEnabled) {
        Add-Finding `
            -Title "PowerShell Module Logging Disabled" `
            -Severity "Low" `
            -Description "Module Logging is not enabled. Cmdlet usage is not being recorded." `
            -Recommendation "Enable Module Logging via GPO to improve detection of malicious PowerShell usage."
    }

    $result.Data['PowerShellConfig'] = $psConfig

    # ─────────────────────────────────────────────────────────────────────────
    # PATCH LEVEL AND HOTFIXES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Collecting patch/hotfix information..."

    $hotfixes = @()
    try {
        $hotfixes = Get-HotFix -ErrorAction Stop |
            Sort-Object -Property InstalledOn -Descending |
            Select-Object -Property HotFixID, Description, InstalledOn, InstalledBy
    } catch {
        Write-Warning "[SystemInfo] Could not retrieve hotfix list: $_"
    }

    $lastPatchDate = if ($hotfixes.Count -gt 0 -and $hotfixes[0].InstalledOn) {
        $hotfixes[0].InstalledOn
    } else { $null }

    $daysSinceLastPatch = if ($lastPatchDate) {
        [math]::Round(((Get-Date) - $lastPatchDate).TotalDays, 0)
    } else { 999 }

    # Systems unpatched for >90 days are significantly exposed
    if ($daysSinceLastPatch -gt 180) {
        Add-Finding `
            -Title "Critical Patch Gap: System Unpatched for $daysSinceLastPatch Days" `
            -Severity "High" `
            -Description "Last Windows update was installed $daysSinceLastPatch days ago ($(if ($lastPatchDate) { $lastPatchDate.ToString('yyyy-MM-dd') } else { 'unknown' })). Systems with extended patch gaps are at significantly higher risk of exploitation via known vulnerabilities." `
            -Recommendation "Investigate why patching has been delayed. Cross-reference patch gap with known CVEs (e.g., ProxyLogon, EternalBlue, ZeroLogon) active during this period." `
            -MitreId "T1190"
    } elseif ($daysSinceLastPatch -gt 90) {
        Add-Finding `
            -Title "Notable Patch Gap: System Unpatched for $daysSinceLastPatch Days" `
            -Severity "Medium" `
            -Description "Last Windows update was $daysSinceLastPatch days ago. Consider reviewing relevant CVEs from the patch gap period." `
            -Recommendation "Apply pending patches after forensic investigation. Review vulnerability databases for the patch gap window." `
            -MitreId "T1190"
    }

    $result.Data['Hotfixes'] = [PSCustomObject]@{
        TotalHotfixes      = $hotfixes.Count
        LastPatchDate      = $lastPatchDate
        DaysSinceLastPatch = $daysSinceLastPatch
        RecentHotfixes     = ($hotfixes | Select-Object -First 10)
        AllHotfixes        = $hotfixes
    }

    # ─────────────────────────────────────────────────────────────────────────
    # INSTALLED SOFTWARE
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Enumerating installed software..."

    $installedSoftware = @()
    $uninstallPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($path in $uninstallPaths) {
        try {
            $items = Get-ItemProperty $path -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName } |
                Select-Object -Property @(
                    @{ N='Name';      E={ $_.DisplayName } },
                    @{ N='Version';   E={ $_.DisplayVersion } },
                    @{ N='Publisher'; E={ $_.Publisher } },
                    @{ N='InstallDate'; E={ $_.InstallDate } },
                    @{ N='InstallLocation'; E={ $_.InstallLocation } }
                )
            if ($items) { $installedSoftware += $items }
        } catch {
            Write-Verbose "[SystemInfo] Could not read uninstall key at ${path}: $_"
        }
    }

    $installedSoftware = $installedSoftware | Sort-Object Name -Unique

    # Flag remote access and hacking tools that may have been installed by attacker
    $suspiciousSoftware = @(
        'nmap', 'wireshark', 'metasploit', 'burp suite', 'netcat', 'ncat',
        'mimikatz', 'lazagne', 'meterpreter', 'cobalt strike', 'empire',
        'anydesk', 'ultraviewer', 'teamviewer', 'radmin', 'logmein',
        'ngrok', 'frp', 'chisel', 'plink', 'putty'
    )

    foreach ($sw in $installedSoftware) {
        $swName = $sw.Name.ToLower()
        foreach ($suspect in $suspiciousSoftware) {
            if ($swName -like "*$suspect*") {
                Add-Finding `
                    -Title "Potentially Suspicious Software Installed: $($sw.Name)" `
                    -Severity "Medium" `
                    -Description "Software '$($sw.Name)' (Publisher: $($sw.Publisher)) is installed. This may be a legitimate administration tool or may have been installed by an attacker for remote access, tunneling, or credential theft." `
                    -Recommendation "Verify whether this software is authorized. Check Event Log for installation time and user account. If unauthorized, collect binary for malware analysis." `
                    -MitreId "T1219"
                break
            }
        }
    }

    $result.Data['InstalledSoftware'] = $installedSoftware
    $installedSoftware | Export-Csv -Path (Join-Path $OutputPath 'artifacts\installed_software.csv') -NoTypeInformation -Encoding UTF8

    # ─────────────────────────────────────────────────────────────────────────
    # WINDOWS DEFENDER STATUS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Checking Windows Defender status..."

    $defenderStatus = [PSCustomObject]@{
        Available           = $false
        Enabled             = $false
        RealTimeProtection  = $false
        AntivirusEnabled    = $false
        AntispywareEnabled  = $false
        SignatureDate       = $null
        SignatureVersion    = $null
        EngineVersion       = $null
        AMServiceEnabled    = $false
        IsTamperProtected   = $false
    }

    try {
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop
        $defenderStatus.Available          = $true
        $defenderStatus.Enabled            = $mpStatus.AntivirusEnabled
        $defenderStatus.RealTimeProtection = $mpStatus.RealTimeProtectionEnabled
        $defenderStatus.AntivirusEnabled   = $mpStatus.AntivirusEnabled
        $defenderStatus.AntispywareEnabled = $mpStatus.AntispywareEnabled
        $defenderStatus.SignatureDate      = $mpStatus.AntivirusSignatureLastUpdated
        $defenderStatus.SignatureVersion   = $mpStatus.AntivirusSignatureVersion
        $defenderStatus.EngineVersion      = $mpStatus.AMEngineVersion
        $defenderStatus.AMServiceEnabled   = $mpStatus.AMServiceEnabled
        $defenderStatus.IsTamperProtected  = $mpStatus.IsTamperProtected

        # Disabled Defender is a major red flag — attackers frequently disable AV
        if (-not $mpStatus.AntivirusEnabled) {
            Add-Finding `
                -Title "Windows Defender Antivirus is DISABLED" `
                -Severity "High" `
                -Description "Windows Defender Antivirus is not enabled. This is a strong indicator of attacker activity, as malware and threat actors commonly disable AV to enable malware execution without detection." `
                -Recommendation "Investigate Event Log for AV disable events (Event IDs 5001, 5004, 5010, 5012). Determine whether disabled via GPO, tamper protection bypass, or manual action. Re-enable immediately after forensic collection." `
                -MitreId "T1562.001"
        }

        if (-not $mpStatus.RealTimeProtectionEnabled) {
            Add-Finding `
                -Title "Windows Defender Real-Time Protection Disabled" `
                -Severity "High" `
                -Description "Real-Time Protection is disabled. Files can be written and executed without AV scanning." `
                -Recommendation "Check Windows Security event logs for the time and method of disablement. Review for exclusion paths that may have been added." `
                -MitreId "T1562.001"
        }

        if ($mpStatus.AntivirusSignatureLastUpdated) {
            $sigAge = [math]::Round(((Get-Date) - $mpStatus.AntivirusSignatureLastUpdated).TotalDays, 0)
            if ($sigAge -gt 7) {
                Add-Finding `
                    -Title "Windows Defender Signatures Outdated ($sigAge days)" `
                    -Severity "Medium" `
                    -Description "Defender signature database is $sigAge days old. Outdated signatures reduce detection effectiveness against recent malware families." `
                    -Recommendation "Update Defender signatures: Update-MpSignature. Investigate why automatic updates failed."
            }
        }

    } catch {
        Write-Verbose "[SystemInfo] Could not query Windows Defender status: $_"
        $defenderStatus.Available = $false
        Add-Finding `
            -Title "Windows Defender Status Unavailable" `
            -Severity "Medium" `
            -Description "Unable to query Windows Defender status via Get-MpComputerStatus. Defender may be completely disabled, removed, or replaced by a third-party AV." `
            -Recommendation "Manually verify AV status. Check for third-party security products via installed software list." `
            -MitreId "T1562.001"
    }

    $result.Data['DefenderStatus'] = $defenderStatus

    # ─────────────────────────────────────────────────────────────────────────
    # ENVIRONMENT VARIABLES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Collecting environment variables..."

    $envVars = [System.Environment]::GetEnvironmentVariables([System.EnvironmentVariableTarget]::Machine)
    $userEnvVars = [System.Environment]::GetEnvironmentVariables([System.EnvironmentVariableTarget]::User)

    # Check for suspicious PATH modifications — common malware persistence technique
    $pathValue = $envVars['Path']
    $suspiciousPathEntries = @()
    if ($pathValue) {
        $pathEntries = $pathValue -split ';' | Where-Object { $_ -ne '' }
        foreach ($entry in $pathEntries) {
            # PATH entries in user-writable directories enable DLL search order hijacking
            if ($entry -match '(?i)(appdata|temp|tmp|public|downloads|desktop|documents)') {
                $suspiciousPathEntries += $entry
            }
        }
    }

    if ($suspiciousPathEntries.Count -gt 0) {
        Add-Finding `
            -Title "Suspicious Entries in System PATH" `
            -Severity "Medium" `
            -Description "System PATH contains entries in user-writable or temporary directories: $($suspiciousPathEntries -join '; '). Attackers add directories to PATH for DLL hijacking or to ensure malicious binaries are found before legitimate ones." `
            -Recommendation "Audit each PATH entry. Remove any unauthorized entries immediately." `
            -MitreId "T1574.007"
    }

    $result.Data['EnvironmentVariables'] = [PSCustomObject]@{
        SystemVariables      = ($envVars.GetEnumerator() | Sort-Object Key | ForEach-Object { [PSCustomObject]@{ Name = $_.Key; Value = $_.Value } })
        UserVariables        = ($userEnvVars.GetEnumerator() | Sort-Object Key | ForEach-Object { [PSCustomObject]@{ Name = $_.Key; Value = $_.Value } })
        SuspiciousPathEntries = $suspiciousPathEntries
    }

    # ─────────────────────────────────────────────────────────────────────────
    # TIMEZONE AND LOCALE (important for correlating timestamps from logs)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[SystemInfo] Collecting timezone and locale settings..."

    $tz = [System.TimeZoneInfo]::Local
    $result.Data['TimezoneLocale'] = [PSCustomObject]@{
        TimeZone      = $tz.Id
        DisplayName   = $tz.DisplayName
        UtcOffset     = $tz.BaseUtcOffset.ToString()
        IsDST         = $tz.IsDaylightSavingTime((Get-Date))
        SystemLocale  = (Get-Culture).Name
        UILanguage    = (Get-Culture).DisplayName
        # Collect current UTC time for timestamp correlation in investigation
        CurrentUTC    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        CurrentLocal  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    }

    # ─────────────────────────────────────────────────────────────────────────
    # FINALIZE AND SAVE
    # ─────────────────────────────────────────────────────────────────────────

    $result.Status = 'Completed'

    # Save all system info to JSON artifact
    $result.Data | ConvertTo-Json -Depth 8 | Out-File (Join-Path $OutputPath 'artifacts\system_info.json') -Encoding UTF8

    Write-Verbose "[SystemInfo] Collection complete. $($result.Findings.Count) finding(s)."
    return $result
}
