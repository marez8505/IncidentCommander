#Requires -Version 5.1
<#
.SYNOPSIS
    IncidentCommander - Windows Incident Response and Forensic Triage Toolkit

.DESCRIPTION
    IncidentCommander is a comprehensive PowerShell-based incident response toolkit designed
    for rapid triage of potentially compromised Windows systems. It orchestrates multiple
    forensic collection modules to gather volatile data, system artifacts, and suspicious
    indicators, then consolidates findings into a structured triage report.

    This tool follows the DFIR principle of "order of volatility" — collecting the most
    ephemeral data first (running processes, network connections) before moving to
    less volatile data (files, registry). All collections are timestamped and the
    toolkit generates a chain-of-custody-ready report.

    IMPORTANT: Run as Administrator for full data collection. The tool degrades gracefully
    when run without elevation, noting skipped collections in the report.

.PARAMETER OutputPath
    Directory where all collected artifacts and the final report will be saved.
    Created automatically if it does not exist.
    Default: .\IR_<ComputerName>_<Timestamp>

.PARAMETER Modules
    Comma-separated list of specific modules to run. Valid values:
    SystemInfo, Process, Network, Persistence, User, File, Registry
    If omitted, all modules run.

.PARAMETER Quick
    Switch to enable fast triage mode. Runs SystemInfo, Process, Network, and Persistence
    modules only. Suitable for initial rapid assessment.

.PARAMETER Full
    Switch to enable full collection mode. Runs all modules with extended depth scanning.
    May take significantly longer than Quick mode.

.PARAMETER Format
    Output report format. Valid values: HTML, JSON, CSV, All
    Default: HTML

.PARAMETER CaseNumber
    Optional case or incident number for report metadata (e.g., "IR-2026-042").
    Included in the report header for chain-of-custody documentation.

.PARAMETER Analyst
    Name of the analyst running the collection. Included in report metadata.

.PARAMETER WhatIf
    Preview what modules and collections will run without executing any collection.

.EXAMPLE
    .\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Full
    Runs complete forensic triage and saves all artifacts to C:\IR\Case001

.EXAMPLE
    .\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Quick
    Runs fast triage (SystemInfo, Process, Network, Persistence) only

.EXAMPLE
    .\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Modules Process,Network,Persistence
    Runs only the specified modules

.EXAMPLE
    .\IncidentCommander.ps1 -OutputPath C:\IR\Case001 -Full -CaseNumber "IR-2026-042" -Analyst "E. Marez"
    Full collection with case metadata embedded in report

.EXAMPLE
    .\IncidentCommander.ps1 -Full -WhatIf
    Preview all modules and collections without executing any collection

.NOTES
    Name:       IncidentCommander
    Version:    1.0.0
    Author:     IR Toolkit Project
    License:    MIT
    Requires:   PowerShell 5.1 or higher
    OS:         Windows 10/11, Windows Server 2016+

    FORENSIC INTEGRITY NOTE:
    This tool is designed for READ-ONLY collection. It does not modify, delete, or
    alter any system data. All operations are non-destructive. For formal legal
    proceedings, consider running this alongside a validated commercial tool and
    maintain strict chain of custody documentation.
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Full')]
param(
    [Parameter(Position = 0, HelpMessage = "Output directory for collected artifacts and report")]
    [string]$OutputPath = ".\IR_$($env:COMPUTERNAME)_$(Get-Date -Format 'yyyyMMdd_HHmmss')",

    [Parameter(ParameterSetName = 'Selective', HelpMessage = "Specific modules to run")]
    [ValidateSet('SystemInfo', 'Process', 'Network', 'Persistence', 'User', 'File', 'Registry')]
    [string[]]$Modules,

    [Parameter(ParameterSetName = 'Quick', HelpMessage = "Run fast triage (key modules only)")]
    [switch]$Quick,

    [Parameter(ParameterSetName = 'Full', HelpMessage = "Run complete collection (all modules)")]
    [switch]$Full,

    [Parameter(HelpMessage = "Report output format")]
    [ValidateSet('HTML', 'JSON', 'CSV', 'All')]
    [string]$Format = 'HTML',

    [Parameter(HelpMessage = "Case or incident number for report metadata")]
    [string]$CaseNumber = 'N/A',

    [Parameter(HelpMessage = "Analyst name for report metadata")]
    [string]$Analyst = $env:USERNAME
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

# ─────────────────────────────────────────────────────────────────────────────
# BANNER AND INITIALIZATION
# ─────────────────────────────────────────────────────────────────────────────

$Script:Version = '1.0.0'
$Script:StartTime = Get-Date
$Script:CollectionResults = @{}
$Script:Findings = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:ScriptRoot = $PSScriptRoot

function Write-Banner {
    $banner = @"

  ___            _     _         _    ____                                          _
 |_ _|_ __   ___(_) __| | ___ _ __ | |/ ___|___  _ __ ___  _ __ ___   __ _ _ __   __| | ___ _ __
  | || '_ \ / __| |/ _` |/ _ \ '_ \| | |   / _ \| '_ ` _ \| '_ ` _ \ / _` | '_ \ / _` |/ _ \ '__|
  | || | | | (__| | (_| |  __/ | | | | |__| (_) | | | | | | | | | | | (_| | | | | (_| |  __/ |
 |___|_| |_|\___|_|\__,_|\___|_| |_|_|\____\___/|_| |_| |_|_| |_| |_|\__,_|_| |_|\__,_|\___|_|

  Windows Incident Response & Forensic Triage Toolkit  |  v$Script:Version
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  Target System  : $($env:COMPUTERNAME)
  Collection Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC$(([System.TimeZoneInfo]::Local).BaseUtcOffset.ToString())
  Analyst        : $Analyst
  Case Number    : $CaseNumber
  ─────────────────────────────────────────────────────────────────────────────────────────────────
"@
    Write-Host $banner -ForegroundColor Cyan
}

function Write-SectionHeader {
    param([string]$Title, [string]$Icon = "►")
    Write-Host "`n  $Icon  $Title" -ForegroundColor Yellow
    Write-Host "     $('─' * ($Title.Length + 5))" -ForegroundColor DarkGray
}

function Write-StatusLine {
    param([string]$Status, [string]$Message, [string]$Detail = '')
    $color = switch ($Status) {
        'OK'   { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        'INFO' { 'Cyan' }
        'SKIP' { 'DarkGray' }
        default { 'White' }
    }
    $statusPad = "[$Status]".PadRight(8)
    Write-Host "     $statusPad " -ForegroundColor $color -NoNewline
    Write-Host $Message -ForegroundColor White -NoNewline
    if ($Detail) {
        Write-Host "  →  $Detail" -ForegroundColor DarkGray
    } else {
        Write-Host ""
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# PRIVILEGE AND ENVIRONMENT CHECKS
# ─────────────────────────────────────────────────────────────────────────────

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Tests whether the current session has administrator privileges.
    .OUTPUTS
        [bool] True if running as administrator.
    #>
    $currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ExecutionPolicy {
    <#
    .SYNOPSIS
        Evaluates the current PowerShell execution policy.
    .OUTPUTS
        [PSCustomObject] Policy name and risk assessment.
    #>
    $policy = Get-ExecutionPolicy -Scope Process
    $machinePolicy = Get-ExecutionPolicy -Scope LocalMachine
    $userPolicy = Get-ExecutionPolicy -Scope CurrentUser

    return [PSCustomObject]@{
        ProcessPolicy = $policy.ToString()
        MachinePolicy = $machinePolicy.ToString()
        UserPolicy    = $userPolicy.ToString()
        # Unrestricted/Bypass policies may indicate policy tampering by attackers
        PotentiallyTampered = ($machinePolicy -eq 'Unrestricted' -or $machinePolicy -eq 'Bypass')
    }
}

function Initialize-OutputDirectory {
    <#
    .SYNOPSIS
        Creates the output directory structure for artifact collection.
    .PARAMETER Path
        Root path for all output artifacts.
    #>
    param([string]$Path)

    $subdirs = @('artifacts', 'logs', 'hashes')
    foreach ($dir in @($Path) + ($subdirs | ForEach-Object { Join-Path $Path $_ })) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    Write-StatusLine 'OK' "Output directory initialized" $Path
    return [PSCustomObject]@{
        Root      = $Path
        Artifacts = Join-Path $Path 'artifacts'
        Logs      = Join-Path $Path 'logs'
        Hashes    = Join-Path $Path 'hashes'
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE RUNNER
# ─────────────────────────────────────────────────────────────────────────────

function Invoke-Module {
    <#
    .SYNOPSIS
        Loads and executes a single collection module with timing and error handling.
    .PARAMETER ModuleName
        Friendly name of the module (e.g., "SystemInfo")
    .PARAMETER ModulePath
        Full filesystem path to the module .ps1 file
    .PARAMETER OutputDir
        Root output directory to pass to the module
    #>
    param(
        [string]$ModuleName,
        [string]$ModulePath,
        [string]$OutputDir,
        [hashtable]$AdditionalParams = @{}
    )

    $moduleStart = Get-Date
    Write-SectionHeader "Running Module: $ModuleName"

    if (-not (Test-Path $ModulePath)) {
        Write-StatusLine 'FAIL' "Module file not found" $ModulePath
        return $null
    }

    try {
        # Dot-source the module to load its functions
        . $ModulePath

        # Dynamically call the module's main function (convention: Get-<ModuleName> or Invoke-<ModuleName>)
        $functionName = switch ($ModuleName) {
            'SystemInfo'       { 'Get-SystemInfo' }
            'Process'          { 'Get-ProcessAudit' }
            'Network'          { 'Get-NetworkAudit' }
            'Persistence'      { 'Get-PersistenceCheck' }
            'User'             { 'Get-UserAudit' }
            'File'             { 'Get-FileAudit' }
            'Registry'         { 'Get-RegistryAudit' }
            default            { $null }
        }

        if (-not $functionName -or -not (Get-Command $functionName -ErrorAction SilentlyContinue)) {
            Write-StatusLine 'FAIL' "Module function '$functionName' not found after loading $ModulePath"
            return $null
        }

        $params = @{ OutputPath = $OutputDir } + $AdditionalParams
        $result = & $functionName @params

        $elapsed = [math]::Round(((Get-Date) - $moduleStart).TotalSeconds, 1)
        $findingCount = if ($result.Findings) { $result.Findings.Count } else { 0 }

        Write-StatusLine 'OK' "Module completed in ${elapsed}s" "$findingCount finding(s)"
        return $result

    } catch {
        $elapsed = [math]::Round(((Get-Date) - $moduleStart).TotalSeconds, 1)
        Write-StatusLine 'FAIL' "Module '$ModuleName' encountered an error after ${elapsed}s"
        Write-StatusLine 'FAIL' "Error: $($_.Exception.Message)"
        Write-Verbose $_.ScriptStackTrace

        return [PSCustomObject]@{
            ModuleName = $ModuleName
            Status     = 'Error'
            Error      = $_.Exception.Message
            Findings   = @()
            Data       = $null
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# WHATIF PREVIEW
# ─────────────────────────────────────────────────────────────────────────────

function Show-CollectionPreview {
    param([string[]]$ModuleList, [string]$OutputDirectory)

    Write-Host "`n  WHATIF MODE — No data will be collected" -ForegroundColor Magenta
    Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  Output Path : $OutputDirectory" -ForegroundColor Cyan
    Write-Host "  Format      : $Format" -ForegroundColor Cyan
    Write-Host "  Admin Rights: $(if (Test-IsAdministrator) { 'YES (Full collection)' } else { 'NO (Reduced collection)' })" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Modules that WOULD run:" -ForegroundColor Yellow

    $moduleDetails = @{
        'SystemInfo'   = 'OS info, patches, installed software, Defender status, env vars'
        'Process'      = 'Running processes, command lines, hashes, suspicious indicators, process tree'
        'Network'      = 'TCP/UDP connections, DNS cache, ARP table, shares, adapter config'
        'Persistence'  = 'Startup items, Run keys, scheduled tasks, services, WMI subscriptions'
        'User'         = 'Local accounts, admin group, logon events (4624/4625), RDP history'
        'File'         = 'Recent modifications, executables in temp, ADS, double extensions, staging'
        'Registry'     = 'Run keys, AppInit_DLLs, Winlogon, IFEO, shell handlers, Known DLLs'
    }

    foreach ($mod in $ModuleList) {
        $detail = $moduleDetails[$mod]
        Write-Host "    [+] $($mod.PadRight(15)) — $detail" -ForegroundColor White
    }

    Write-Host ""
    Write-Host "  Collections requiring admin that WOULD be skipped without elevation:" -ForegroundColor DarkYellow
    $adminRequired = @(
        '  • Security Event Log (logon events 4624, 4625, 4634, 4648)',
        '  • HKLM registry hive full read',
        '  • Service binary path verification (SCM query)',
        '  • WMI event subscription enumeration',
        '  • Alternate Data Stream enumeration (some paths)',
        '  • Process memory details (handles, loaded modules)'
    )
    $adminRequired | ForEach-Object { Write-Host $_ -ForegroundColor DarkGray }
    Write-Host ""
}

# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

# Print banner
Write-Banner

# Check privileges
$Script:IsAdmin = Test-IsAdministrator
$execPolicy = Test-ExecutionPolicy

Write-SectionHeader "Pre-Flight Checks"

if ($Script:IsAdmin) {
    Write-StatusLine 'OK'   "Running as Administrator — full collection enabled"
} else {
    Write-StatusLine 'WARN' "Running as standard user — some collections will be skipped"
    Write-StatusLine 'INFO' "Re-run as Administrator for complete forensic data"
}

Write-StatusLine 'INFO' "PowerShell version" "$($PSVersionTable.PSVersion)"
Write-StatusLine 'INFO' "Execution policy (process scope)" $execPolicy.ProcessPolicy

if ($execPolicy.PotentiallyTampered) {
    Write-StatusLine 'WARN' "Execution policy is Unrestricted/Bypass at machine level — possible policy tampering"
}

# Determine which modules to run
$allModules     = @('SystemInfo', 'Process', 'Network', 'Persistence', 'User', 'File', 'Registry')
$quickModules   = @('SystemInfo', 'Process', 'Network', 'Persistence')

$modulesToRun = switch ($PSCmdlet.ParameterSetName) {
    'Quick'     { $quickModules }
    'Selective' { $Modules }
    default     { $allModules }  # Full or default
}

# WhatIf preview
if ($WhatIfPreference -or $PSBoundParameters.ContainsKey('WhatIf')) {
    Show-CollectionPreview -ModuleList $modulesToRun -OutputDirectory $OutputPath
    Write-Host "  WhatIf complete. Run without -WhatIf to execute collection.`n" -ForegroundColor Magenta
    exit 0
}

# Initialize output directory
Write-SectionHeader "Initializing Output"
$Script:OutputDirs = Initialize-OutputDirectory -Path $OutputPath

# Save session metadata
$sessionMeta = [PSCustomObject]@{
    ToolName        = 'IncidentCommander'
    Version         = $Script:Version
    CaseNumber      = $CaseNumber
    Analyst         = $Analyst
    TargetHost      = $env:COMPUTERNAME
    CollectionStart = $Script:StartTime.ToString('o')
    IsAdministrator = $Script:IsAdmin
    PSVersion       = $PSVersionTable.PSVersion.ToString()
    ExecutionPolicy = $execPolicy
    ModulesRun      = $modulesToRun
    OutputPath      = $OutputPath
    Format          = $Format
}
$sessionMeta | ConvertTo-Json -Depth 5 | Out-File (Join-Path $OutputPath 'session_metadata.json') -Encoding UTF8

# ─────────────────────────────────────────────────────────────────────────────
# RUN MODULES
# ─────────────────────────────────────────────────────────────────────────────

$moduleMap = @{
    'SystemInfo'   = Join-Path $Script:ScriptRoot 'modules\Get-SystemInfo.ps1'
    'Process'      = Join-Path $Script:ScriptRoot 'modules\Get-ProcessAudit.ps1'
    'Network'      = Join-Path $Script:ScriptRoot 'modules\Get-NetworkAudit.ps1'
    'Persistence'  = Join-Path $Script:ScriptRoot 'modules\Get-PersistenceCheck.ps1'
    'User'         = Join-Path $Script:ScriptRoot 'modules\Get-UserAudit.ps1'
    'File'         = Join-Path $Script:ScriptRoot 'modules\Get-FileAudit.ps1'
    'Registry'     = Join-Path $Script:ScriptRoot 'modules\Get-RegistryAudit.ps1'
}

$totalModules = $modulesToRun.Count
$currentModule = 0

foreach ($moduleName in $modulesToRun) {
    $currentModule++
    $pct = [int](($currentModule / $totalModules) * 100)
    Write-Progress -Activity "IncidentCommander" `
                   -Status "Running module $currentModule of ${totalModules}: $moduleName" `
                   -PercentComplete $pct

    $result = Invoke-Module `
        -ModuleName $moduleName `
        -ModulePath $moduleMap[$moduleName] `
        -OutputDir $OutputPath

    if ($result) {
        $Script:CollectionResults[$moduleName] = $result

        # Aggregate findings for the report
        if ($result.Findings) {
            foreach ($finding in $result.Findings) {
                $finding | Add-Member -NotePropertyName 'Module' -NotePropertyValue $moduleName -Force
                $Script:Findings.Add($finding)
            }
        }
    }
}

Write-Progress -Activity "IncidentCommander" -Completed

# ─────────────────────────────────────────────────────────────────────────────
# GENERATE REPORT
# ─────────────────────────────────────────────────────────────────────────────

Write-SectionHeader "Generating Forensic Report"

$reportModulePath = Join-Path $Script:ScriptRoot 'modules\New-ForensicReport.ps1'
if (Test-Path $reportModulePath) {
    . $reportModulePath

    $reportParams = @{
        OutputPath       = $OutputPath
        CollectionData   = $Script:CollectionResults
        Findings         = $Script:Findings
        SessionMetadata  = $sessionMeta
        Format           = $Format
        StartTime        = $Script:StartTime
    }

    $reportResult = New-ForensicReport @reportParams

    if ($reportResult) {
        foreach ($rpt in $reportResult) {
            Write-StatusLine 'OK' "Report generated" $rpt
        }
    }
} else {
    Write-StatusLine 'FAIL' "Report module not found" $reportModulePath
}

# ─────────────────────────────────────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────────────────────────────────────

$Script:EndTime = Get-Date
$elapsed = [math]::Round(($Script:EndTime - $Script:StartTime).TotalSeconds, 1)

# Count findings by severity
$highCount   = @($Script:Findings | Where-Object { $_.Severity -eq 'High'   }).Count
$medCount    = @($Script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
$lowCount    = @($Script:Findings | Where-Object { $_.Severity -eq 'Low'    }).Count
$infoCount   = @($Script:Findings | Where-Object { $_.Severity -eq 'Info'   }).Count

Write-Host ""
Write-Host "  ═══════════════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host "   COLLECTION COMPLETE  |  $elapsed seconds" -ForegroundColor Cyan
Write-Host "  ═══════════════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host ""
Write-Host "   Findings Summary:" -ForegroundColor White
Write-Host "     HIGH     : $highCount" -ForegroundColor Red
Write-Host "     MEDIUM   : $medCount" -ForegroundColor Yellow
Write-Host "     LOW      : $lowCount" -ForegroundColor Cyan
Write-Host "     INFO     : $infoCount" -ForegroundColor DarkGray
Write-Host ""
Write-Host "   Output saved to: $OutputPath" -ForegroundColor Green
Write-Host ""

# Return summary object for pipeline use
[PSCustomObject]@{
    CaseNumber     = $CaseNumber
    Analyst        = $Analyst
    TargetHost     = $env:COMPUTERNAME
    CollectionTime = $Script:StartTime.ToString('o')
    ElapsedSeconds = $elapsed
    TotalFindings  = $Script:Findings.Count
    HighFindings   = $highCount
    MediumFindings = $medCount
    LowFindings    = $lowCount
    InfoFindings   = $infoCount
    OutputPath     = $OutputPath
    ModulesRun     = $modulesToRun
}
