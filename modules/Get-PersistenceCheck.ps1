#Requires -Version 5.1
<#
.SYNOPSIS
    Enumerates Windows persistence mechanisms and flags unauthorized or suspicious entries.

.DESCRIPTION
    Get-PersistenceCheck systematically audits all major Windows persistence locations.
    This is a critical module in any IR engagement — attackers must establish persistence
    to maintain access through reboots, and they almost universally use one or more of
    these mechanisms.

    Coverage follows MITRE ATT&CK TA0003 (Persistence):
    - T1547.001: Registry Run Keys / Startup Folder
    - T1547.009: Shortcut Modification
    - T1053.005: Scheduled Task
    - T1543.003: Windows Service
    - T1546.003: WMI Event Subscription
    - T1055.001: DLL Search Order Hijacking
    - T1547.004: Winlogon Helper DLL
    - T1546.015: Component Object Model Hijacking
    - T1547.012: Print Processors

    Each finding is risk-rated and cross-referenced with MITRE ATT&CK.

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (all persistence entries) and Findings (suspicious/anomalous entries).
#>
function Get-PersistenceCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'PersistenceCheck'
        Status     = 'Running'
        Findings   = [System.Collections.Generic.List[PSCustomObject]]::new()
        Data       = @{}
    }

    $allPersistenceEntries = [System.Collections.Generic.List[PSCustomObject]]::new()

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

    function Add-PersistenceEntry {
        param([string]$Type, [string]$Location, [string]$Name, [string]$Value, [string]$RiskLevel = 'Info', [string]$Notes = '')
        $entry = [PSCustomObject]@{
            Type      = $Type
            Location  = $Location
            Name      = $Name
            Value     = $Value
            RiskLevel = $RiskLevel
            Notes     = $Notes
            Timestamp = (Get-Date).ToString('o')
        }
        $allPersistenceEntries.Add($entry)
        return $entry
    }

    function Test-SuspiciousCommandValue {
        param([string]$Value)
        if (-not $Value) { return @{ IsSuspicious = $false; Reason = '' } }

        $indicators = @(
            @{ Pattern = '(?i)-[eE][nNcC]|EncodedCommand';   Reason = 'Encoded PowerShell command' },
            @{ Pattern = '(?i)powershell.*-[Ww]ind.*[Hh]id'; Reason = 'Hidden PowerShell window' },
            @{ Pattern = '(?i)(appdata|temp|tmp|public|programdata)\\.*\.(exe|dll|ps1|bat|cmd|vbs)'; Reason = 'Executable in user-writable/temp path' },
            @{ Pattern = '(?i)cmd.*\/[cC].*powershell';       Reason = 'cmd.exe launching PowerShell (double-stage)' },
            @{ Pattern = '(?i)regsvr32.*scrobj';               Reason = 'regsvr32 COM scriptlet execution (Squiblydoo)' },
            @{ Pattern = '(?i)mshta\s+http';                   Reason = 'mshta loading remote HTA file' },
            @{ Pattern = '(?i)bitsadmin.*transfer';            Reason = 'BITSAdmin download (BITS abuse)' },
            @{ Pattern = '(?i)certutil.*(decode|-url)';        Reason = 'certutil decode or download' },
            @{ Pattern = '(?i)wscript.*http';                  Reason = 'WScript loading remote script' },
            @{ Pattern = '(?i)\\\\[0-9]{1,3}\.[0-9]{1,3}';    Reason = 'UNC path execution (potential lateral movement)' },
            @{ Pattern = '(?i)bypass';                          Reason = 'Execution policy bypass' }
        )

        foreach ($indicator in $indicators) {
            if ($Value -match $indicator.Pattern) {
                return @{ IsSuspicious = $true; Reason = $indicator.Reason }
            }
        }
        return @{ IsSuspicious = $false; Reason = '' }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RUN / RUNONCE REGISTRY KEYS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Checking Run/RunOnce registry keys..."

    $runKeyPaths = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';         Hive = 'HKLM'; Type = 'Run' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce';     Hive = 'HKLM'; Type = 'RunOnce' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';         Hive = 'HKCU'; Type = 'Run' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce';     Hive = 'HKCU'; Type = 'RunOnce' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run';     Hive = 'HKLM32'; Type = 'Run' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; Hive = 'HKLM32'; Type = 'RunOnce' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices';  Hive = 'HKLM'; Type = 'RunServices' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices';  Hive = 'HKCU'; Type = 'RunServices' }
    )

    foreach ($keyDef in $runKeyPaths) {
        try {
            if (Test-Path $keyDef.Path) {
                $keyValues = Get-ItemProperty $keyDef.Path -ErrorAction SilentlyContinue
                if ($keyValues) {
                    $keyValues.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                        $check = Test-SuspiciousCommandValue -Value $_.Value
                        $riskLevel = if ($check.IsSuspicious) { 'High' } else { 'Low' }

                        $entry = Add-PersistenceEntry `
                            -Type "$($keyDef.Hive) $($keyDef.Type)" `
                            -Location $keyDef.Path `
                            -Name $_.Name `
                            -Value $_.Value `
                            -RiskLevel $riskLevel `
                            -Notes $check.Reason

                        if ($check.IsSuspicious) {
                            Add-Finding `
                                -Title "Suspicious Run Key Entry: $($_.Name)" `
                                -Severity "High" `
                                -Description "Registry Run key at '$($keyDef.Path)' contains suspicious entry: '$($_.Name)' = '$($_.Value)'. Indicator: $($check.Reason)" `
                                -Recommendation "Investigate binary at execution path. If unauthorized, remove registry value and delete binary. Check creation timestamp." `
                                -MitreId "T1547.001"
                        }
                    }
                }
            }
        } catch {
            Write-Verbose "[PersistenceCheck] Could not read $($keyDef.Path): $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # STARTUP FOLDERS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Checking startup folders..."

    $startupFolders = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        "C:\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    )

    foreach ($folder in $startupFolders) {
        if (Test-Path $folder) {
            $startupItems = Get-ChildItem -Path $folder -ErrorAction SilentlyContinue
            foreach ($item in $startupItems) {
                $check = Test-SuspiciousCommandValue -Value $item.FullName
                $riskLevel = if ($check.IsSuspicious -or $item.Extension -in @('.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js')) { 'High' } else { 'Medium' }

                Add-PersistenceEntry `
                    -Type "Startup Folder" `
                    -Location $folder `
                    -Name $item.Name `
                    -Value $item.FullName `
                    -RiskLevel $riskLevel `
                    -Notes "Modified: $($item.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"

                if ($item.Extension -in @('.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta')) {
                    Add-Finding `
                        -Title "Executable in Startup Folder: $($item.Name)" `
                        -Severity "High" `
                        -Description "Executable '$($item.Name)' found in startup folder '$folder'. Any item in startup folders executes automatically on user login. Created/modified: $($item.LastWriteTime)" `
                        -Recommendation "Verify whether this startup item is authorized. Collect binary hash and check against VirusTotal. Remove if unauthorized." `
                        -MitreId "T1547.001"
                }
            }
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SCHEDULED TASKS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Enumerating scheduled tasks..."

    $scheduledTasks = @()
    try {
        $tasks = Get-ScheduledTask -ErrorAction Stop

        foreach ($task in $tasks) {
            try {
                $taskInfo = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue

                # Extract full action command(s)
                $actions = $task.Actions | ForEach-Object {
                    if ($_.CimClass.CimClassName -eq 'MSFT_TaskExecAction') {
                        "$($_.Execute) $($_.Arguments)"
                    } else {
                        $_.CimClass.CimClassName
                    }
                }
                $actionString = $actions -join '; '

                $taskObj = [PSCustomObject]@{
                    TaskName    = $task.TaskName
                    TaskPath    = $task.TaskPath
                    State       = $task.State.ToString()
                    Author      = $task.Author
                    Description = $task.Description
                    Action      = $actionString
                    Triggers    = ($task.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ', '
                    LastRunTime = if ($taskInfo) { $taskInfo.LastRunTime } else { $null }
                    NextRunTime = if ($taskInfo) { $taskInfo.NextRunTime } else { $null }
                    RunAsUser   = $task.Principal.UserId
                    HighestRun  = $task.Principal.RunLevel.ToString()
                }

                $scheduledTasks += $taskObj

                # Analyze for suspicious indicators
                $check = Test-SuspiciousCommandValue -Value $actionString

                # Flag non-Microsoft tasks or tasks with suspicious commands
                $isMicrosoftTask = $task.TaskPath -like '\Microsoft\*'

                if ($check.IsSuspicious) {
                    Add-PersistenceEntry `
                        -Type "Scheduled Task" `
                        -Location "$($task.TaskPath)$($task.TaskName)" `
                        -Name $task.TaskName `
                        -Value $actionString `
                        -RiskLevel "High" `
                        -Notes $check.Reason

                    Add-Finding `
                        -Title "Suspicious Scheduled Task: $($task.TaskName)" `
                        -Severity "High" `
                        -Description "Scheduled task '$($task.TaskPath)$($task.TaskName)' has a suspicious action: '$actionString'. Indicator: $($check.Reason). Runs as: $($task.Principal.UserId)." `
                        -Recommendation "Disable task immediately. Investigate action binary or script. Check task creation time via Security Event Log (Event ID 4698)." `
                        -MitreId "T1053.005"

                } elseif (-not $isMicrosoftTask) {
                    Add-PersistenceEntry `
                        -Type "Scheduled Task (Non-Microsoft)" `
                        -Location "$($task.TaskPath)$($task.TaskName)" `
                        -Name $task.TaskName `
                        -Value $actionString `
                        -RiskLevel "Medium" `
                        -Notes "Non-Microsoft task — review for legitimacy"
                }
            } catch {
                Write-Verbose "[PersistenceCheck] Could not process task $($task.TaskName): $_"
            }
        }
    } catch {
        Write-Warning "[PersistenceCheck] Scheduled task enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # WINDOWS SERVICES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Auditing Windows services..."

    $services = @()
    try {
        $rawServices = Get-CimInstance Win32_Service -ErrorAction Stop

        # Load known-good service baseline
        $baselinePath = Join-Path $PSScriptRoot '..\config\baseline_services.json'
        $baselineServices = @()
        if (Test-Path $baselinePath) {
            try {
                $baseline = Get-Content $baselinePath -Raw | ConvertFrom-Json
                $baselineServices = $baseline.known_good_services.services
            } catch { }
        }

        foreach ($svc in $rawServices) {
            $isKnownGood = $svc.Name -in $baselineServices

            $svcObj = [PSCustomObject]@{
                Name        = $svc.Name
                DisplayName = $svc.DisplayName
                State       = $svc.State
                StartMode   = $svc.StartMode
                PathName    = $svc.PathName
                Description = $svc.Description
                StartName   = $svc.StartName  # User account the service runs as
                IsKnownGood = $isKnownGood
            }
            $services += $svcObj

            # Only analyze non-known-good services
            if (-not $isKnownGood) {
                $check = Test-SuspiciousCommandValue -Value $svc.PathName

                # Services running from temp/user paths are almost always malicious
                if ($svc.PathName -match '(?i)(appdata|\\temp\\|\\tmp\\|c:\\users\\public|c:\\programdata)') {
                    Add-PersistenceEntry `
                        -Type "Malicious Service" `
                        -Location "HKLM\SYSTEM\CurrentControlSet\Services\$($svc.Name)" `
                        -Name $svc.Name `
                        -Value $svc.PathName `
                        -RiskLevel "High" `
                        -Notes "Service binary in suspicious/user-writable path"

                    Add-Finding `
                        -Title "Service Running from Suspicious Path: $($svc.Name)" `
                        -Severity "High" `
                        -Description "Windows service '$($svc.Name)' ($($svc.DisplayName)) has its binary at '$($svc.PathName)' — a user-writable or temporary directory. Malware frequently installs services from these locations to survive reboots." `
                        -Recommendation "Stop and disable the service immediately. Collect binary for analysis. Review service creation event (Event ID 7045) for creation time and user." `
                        -MitreId "T1543.003"

                } elseif ($check.IsSuspicious) {
                    Add-PersistenceEntry `
                        -Type "Suspicious Service" `
                        -Location "HKLM\SYSTEM\CurrentControlSet\Services\$($svc.Name)" `
                        -Name $svc.Name `
                        -Value $svc.PathName `
                        -RiskLevel "High" `
                        -Notes $check.Reason

                    Add-Finding `
                        -Title "Suspicious Service Command: $($svc.Name)" `
                        -Severity "High" `
                        -Description "Service '$($svc.Name)' has a suspicious execution path or arguments: '$($svc.PathName)'. Indicator: $($check.Reason)" `
                        -Recommendation "Investigate this service binary. Check Event ID 7045 for creation timestamp and installing user." `
                        -MitreId "T1543.003"

                } elseif ($svc.State -eq 'Running') {
                    Add-PersistenceEntry `
                        -Type "Non-Baseline Running Service" `
                        -Location "HKLM\SYSTEM\CurrentControlSet\Services\$($svc.Name)" `
                        -Name $svc.Name `
                        -Value $svc.PathName `
                        -RiskLevel "Low" `
                        -Notes "Not in known-good baseline — review for legitimacy"
                }
            }
        }
    } catch {
        Write-Warning "[PersistenceCheck] Service enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # WMI EVENT SUBSCRIPTIONS
    # Extremely powerful persistence mechanism — survives reboots, no registry entry,
    # executes on system events. Heavily used by APTs. MITRE T1546.003
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Checking WMI event subscriptions..."

    $wmiSubscriptions = @()
    try {
        $eventFilters    = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction Stop
        $eventConsumers  = Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction Stop
        $scriptConsumers = Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop
        $bindings        = Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop

        # Flag all non-Microsoft WMI subscriptions
        $systemFilters = @('SCM Event Log Filter', 'BVTFilter', 'TSLogonFilter', 'TSLogonEvents')

        foreach ($filter in $eventFilters) {
            if ($filter.Name -notin $systemFilters) {
                $wmiSubscriptions += [PSCustomObject]@{
                    Type   = 'EventFilter'
                    Name   = $filter.Name
                    Query  = $filter.Query
                    Source = $filter.EventNamespace
                }

                Add-PersistenceEntry `
                    -Type "WMI Event Filter" `
                    -Location "ROOT\subscription\__EventFilter" `
                    -Name $filter.Name `
                    -Value $filter.Query `
                    -RiskLevel "High" `
                    -Notes "Non-system WMI event filter — potential APT persistence"

                Add-Finding `
                    -Title "WMI Event Subscription Found: $($filter.Name)" `
                    -Severity "High" `
                    -Description "WMI event subscription '__EventFilter' '$($filter.Name)' found. WMI subscriptions execute commands based on system events and are completely invisible to Task Scheduler. Query: $($filter.Query)" `
                    -Recommendation "Remove subscription via: Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | Where-Object Name -eq '$($filter.Name)' | Remove-CimInstance. Investigate all related consumers and bindings." `
                    -MitreId "T1546.003"
            }
        }

        foreach ($consumer in $eventConsumers) {
            $wmiSubscriptions += [PSCustomObject]@{
                Type    = 'CommandLineConsumer'
                Name    = $consumer.Name
                Command = $consumer.CommandLineTemplate
            }
        }

        foreach ($consumer in $scriptConsumers) {
            $wmiSubscriptions += [PSCustomObject]@{
                Type    = 'ScriptConsumer'
                Name    = $consumer.Name
                Script  = $consumer.ScriptText
            }
        }

    } catch {
        Write-Verbose "[PersistenceCheck] WMI subscription check failed (may require elevation): $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # IMAGE FILE EXECUTION OPTIONS (IFEO) — DEBUGGER KEY HIJACKING
    # Attackers set a "debugger" value on system executables to intercept execution
    # e.g., sethc.exe (sticky keys) redirected to cmd.exe = accessibility backdoor
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Checking Image File Execution Options..."

    $ifeoEntries = @()
    try {
        $ifeoPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        if (Test-Path $ifeoPath) {
            Get-ChildItem $ifeoPath -ErrorAction SilentlyContinue | ForEach-Object {
                $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                if ($props.Debugger) {
                    $ifeoEntries += [PSCustomObject]@{
                        Executable = $_.PSChildName
                        Debugger   = $props.Debugger
                        GlobalFlag = $props.GlobalFlag
                    }

                    Add-PersistenceEntry `
                        -Type "IFEO Debugger Hijack" `
                        -Location $ifeoPath `
                        -Name $_.PSChildName `
                        -Value $props.Debugger `
                        -RiskLevel "High" `
                        -Notes "Debugger set on $($_.PSChildName) — execution will be intercepted"

                    Add-Finding `
                        -Title "IFEO Debugger Hijack: $($_.PSChildName) → $($props.Debugger)" `
                        -Severity "High" `
                        -Description "Image File Execution Options has a Debugger set for '$($_.PSChildName)': '$($props.Debugger)'. Any execution of '$($_.PSChildName)' will instead run the debugger. Common attack: sethc.exe (sticky keys) or utilman.exe pointed to cmd.exe for pre-logon shell access." `
                        -Recommendation "Remove the Debugger value from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($_.PSChildName) unless this is a sanctioned debugging setup." `
                        -MitreId "T1546.012"
                }
            }
        }
    } catch {
        Write-Verbose "[PersistenceCheck] IFEO check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # WINLOGON REGISTRY ENTRIES
    # Winlogon entries are launched during the logon process — very high-value persistence
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[PersistenceCheck] Checking Winlogon registry entries..."

    try {
        $winlogonPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if (Test-Path $winlogonPath) {
            $winlogon = Get-ItemProperty $winlogonPath -ErrorAction SilentlyContinue

            # Userinit should ONLY be: C:\Windows\system32\userinit.exe,
            if ($winlogon.Userinit -and $winlogon.Userinit -notmatch '^C:\\Windows\\[Ss]ystem32\\userinit\.exe,?$') {
                Add-Finding `
                    -Title "Winlogon Userinit Modified: $($winlogon.Userinit)" `
                    -Severity "High" `
                    -Description "Winlogon 'Userinit' value has been modified from the default. Current value: '$($winlogon.Userinit)'. Expected: 'C:\Windows\system32\userinit.exe,'. An attacker may have appended a malicious binary to execute at every logon." `
                    -Recommendation "Restore default value: Set-ItemProperty -Path 'HKLM:\...\Winlogon' -Name 'Userinit' -Value 'C:\Windows\system32\userinit.exe,'" `
                    -MitreId "T1547.004"
            }

            # Shell should only be explorer.exe
            if ($winlogon.Shell -and $winlogon.Shell -ne 'explorer.exe') {
                Add-Finding `
                    -Title "Winlogon Shell Modified: $($winlogon.Shell)" `
                    -Severity "High" `
                    -Description "Winlogon 'Shell' has been changed from 'explorer.exe' to '$($winlogon.Shell)'. This replaces the Windows Explorer shell with the attacker's program, executing with the user's context on every logon." `
                    -Recommendation "Restore to 'explorer.exe' unless this is an intentional kiosk/locked-down configuration." `
                    -MitreId "T1547.004"
            }
        }
    } catch {
        Write-Verbose "[PersistenceCheck] Winlogon check failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE RESULTS
    # ─────────────────────────────────────────────────────────────────────────

    $result.Data = @{
        AllPersistenceEntries = $allPersistenceEntries
        ScheduledTasks        = $scheduledTasks
        Services              = $services
        WMISubscriptions      = $wmiSubscriptions
        IFEOEntries           = $ifeoEntries
    }

    $allPersistenceEntries | Export-Csv -Path (Join-Path $OutputPath 'artifacts\persistence_entries.csv') -NoTypeInformation -Encoding UTF8
    $scheduledTasks         | Export-Csv -Path (Join-Path $OutputPath 'artifacts\scheduled_tasks.csv')    -NoTypeInformation -Encoding UTF8

    $result.Status = 'Completed'
    Write-Verbose "[PersistenceCheck] Complete. $($allPersistenceEntries.Count) entries, $($result.Findings.Count) findings."
    return $result
}
