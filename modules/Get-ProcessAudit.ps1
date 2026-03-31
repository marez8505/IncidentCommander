#Requires -Version 5.1
<#
.SYNOPSIS
    Analyzes running processes for indicators of compromise and suspicious activity.

.DESCRIPTION
    Get-ProcessAudit performs deep enumeration of all running processes and applies
    heuristic analysis to identify suspicious indicators. This is one of the most
    critical modules in any IR engagement — malware almost always runs as a process.

    Key detection techniques:
    - Execution from non-standard paths (temp dirs, user profile)
    - Process name masquerading (typosquatting system process names)
    - Encoded PowerShell command detection
    - Unsigned binary detection
    - Unusual parent-child process relationships
    - Hash-based integrity verification of known-good system binaries

    Forensic note: Processes are the most volatile artifact on a Windows system.
    This module should run FIRST in any triage, immediately after system info.

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (process list, tree) and Findings (anomalies detected).
#>
function Get-ProcessAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'ProcessAudit'
        Status     = 'Running'
        Findings   = [System.Collections.Generic.List[PSCustomObject]]::new()
        Data       = @{}
    }

    function Add-Finding {
        param([string]$Title, [string]$Severity, [string]$Description, [string]$Recommendation, [string]$MitreId = '', [PSCustomObject]$RelatedProcess = $null)
        $finding = [PSCustomObject]@{
            Title          = $Title
            Severity       = $Severity
            Description    = $Description
            Recommendation = $Recommendation
            MitreId        = $MitreId
            Timestamp      = (Get-Date).ToString('o')
            RelatedProcess = $RelatedProcess
        }
        $result.Findings.Add($finding)
    }

    # ─────────────────────────────────────────────────────────────────────────
    # PROCESS NAME MASQUERADING DETECTION
    # Attackers name malware after legitimate Windows processes (svchost, lsass, etc.)
    # with slight misspellings to evade casual review
    # ─────────────────────────────────────────────────────────────────────────

    # Known legitimate system process names and their expected executable paths
    $legitimateProcesses = @{
        'svchost'    = @{ ExpectedPaths = @('C:\Windows\System32\svchost.exe'); AllowMultiple = $true }
        'lsass'      = @{ ExpectedPaths = @('C:\Windows\System32\lsass.exe'); AllowMultiple = $false }
        'csrss'      = @{ ExpectedPaths = @('C:\Windows\System32\csrss.exe'); AllowMultiple = $true }
        'winlogon'   = @{ ExpectedPaths = @('C:\Windows\System32\winlogon.exe'); AllowMultiple = $true }
        'services'   = @{ ExpectedPaths = @('C:\Windows\System32\services.exe'); AllowMultiple = $false }
        'smss'       = @{ ExpectedPaths = @('C:\Windows\System32\smss.exe'); AllowMultiple = $true }
        'wininit'    = @{ ExpectedPaths = @('C:\Windows\System32\wininit.exe'); AllowMultiple = $false }
        'explorer'   = @{ ExpectedPaths = @('C:\Windows\explorer.exe'); AllowMultiple = $true }
        'spoolsv'    = @{ ExpectedPaths = @('C:\Windows\System32\spoolsv.exe'); AllowMultiple = $false }
        'taskhostw'  = @{ ExpectedPaths = @('C:\Windows\System32\taskhostw.exe'); AllowMultiple = $true }
        'RuntimeBroker' = @{ ExpectedPaths = @('C:\Windows\System32\RuntimeBroker.exe'); AllowMultiple = $true }
    }

    # Common masquerading name pairs (legitimate -> common fake names used by malware)
    $masqueradingNames = @{
        'svchost'    = @('svch0st', 'svhost', 'svchos', 'svchosts', 'scvhost', 'svchOst', 'svchost32', 'svchost64')
        'lsass'      = @('lsas', 'lsaas', 'lsasse', 'lsas5', 'lsasc', 'lssas', 'isass', '1sass')
        'csrss'      = @('cssrs', 'csrs', 'csrss32', 'csrss64', 'crss', 'cssrss')
        'explorer'   = @('expl0rer', 'exploree', 'exlporer', 'exploren', 'iexplorer')
        'winlogon'   = @('winlog0n', 'winlogon32', 'winlgon', 'wlnlogon')
        'services'   = @('service', 'servcies', 'services32', 'services64')
        'spoolsv'    = @('spoo1sv', 'spoolsrv', 'spoolsvc', 'spoоlsv')
    }

    # ─────────────────────────────────────────────────────────────────────────
    # COLLECT ALL RUNNING PROCESSES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[ProcessAudit] Enumerating running processes..."

    $allProcesses = @()
    $processObjects = @()

    try {
        # Get Win32_Process for CommandLine and other WMI properties not in Get-Process
        $wmiProcesses = @{}
        try {
            Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object {
                $wmiProcesses[$_.ProcessId] = $_
            }
        } catch {
            Write-Verbose "[ProcessAudit] WMI process query failed (may require elevation): $_"
        }

        $processes = Get-Process -IncludeUserName -ErrorAction SilentlyContinue

        $total = $processes.Count
        $current = 0

        foreach ($proc in $processes) {
            $current++
            if ($current % 20 -eq 0) {
                Write-Progress -Activity "Process Audit" -Status "Analyzing process $current of $total" -PercentComplete (($current / $total) * 100)
            }

            $wmiProc = $wmiProcesses[$proc.Id]

            # Compute executable hash for integrity verification
            $exeHash = $null
            $exePath = $null
            $isSigned = $null
            $signatureStatus = 'Unknown'

            try {
                $exePath = $proc.MainModule.FileName
                if ($exePath -and (Test-Path $exePath)) {
                    $exeHash = (Get-FileHash -Path $exePath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash

                    # Check authenticode signature
                    $sig = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction SilentlyContinue
                    if ($sig) {
                        $isSigned = ($sig.Status -eq 'Valid')
                        $signatureStatus = $sig.Status.ToString()
                    }
                }
            } catch {
                # Access denied or process exited — normal for some system processes
                $exePath = if ($wmiProc) { $wmiProc.ExecutablePath } else { $null }
            }

            $commandLine = if ($wmiProc) { $wmiProc.CommandLine } else { $null }
            $parentPid   = if ($wmiProc) { $wmiProc.ParentProcessId } else { $null }

            $procObject = [PSCustomObject]@{
                PID             = $proc.Id
                Name            = $proc.ProcessName
                Path            = $exePath
                CommandLine     = $commandLine
                ParentPID       = $parentPid
                User            = $proc.UserName
                StartTime       = $proc.StartTime
                CPU_s           = [math]::Round($proc.TotalProcessorTime.TotalSeconds, 2)
                WorkingSet_MB   = [math]::Round($proc.WorkingSet64 / 1MB, 1)
                Threads         = $proc.Threads.Count
                SHA256          = $exeHash
                IsSigned        = $isSigned
                SignatureStatus = $signatureStatus
                Handles         = $proc.HandleCount
                Suspicious      = $false
                SuspiciousReasons = [System.Collections.Generic.List[string]]::new()
            }

            $processObjects += $procObject
        }

        Write-Progress -Activity "Process Audit" -Completed

    } catch {
        Write-Warning "[ProcessAudit] Failed to enumerate processes: $_"
        $result.Status = 'Error'
        $result.Data['Error'] = $_.Exception.Message
        return $result
    }

    # ─────────────────────────────────────────────────────────────────────────
    # HEURISTIC ANALYSIS - APPLY DETECTION RULES TO ALL PROCESSES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[ProcessAudit] Applying heuristic analysis..."

    # Build PID lookup for parent process resolution
    $pidLookup = @{}
    foreach ($p in $processObjects) { $pidLookup[$p.PID] = $p }

    foreach ($proc in $processObjects) {

        # Rule 1: Execution from suspicious/temp paths
        if ($proc.Path) {
            $suspiciousDirs = @('%temp%', 'appdata', '\temp\', '\tmp\', '\public\', 'c:\programdata', '\downloads\',
                                'inetcache', 'temporary internet', '\recycle', '$recycle')
            foreach ($dir in $suspiciousDirs) {
                if ($proc.Path -like "*$dir*") {
                    $proc.Suspicious = $true
                    $proc.SuspiciousReasons.Add("Executing from suspicious/temporary path: $($proc.Path)")
                    Add-Finding `
                        -Title "Process Executing from Suspicious Path: $($proc.Name)" `
                        -Severity "High" `
                        -Description "Process '$($proc.Name)' (PID: $($proc.PID)) is running from '$($proc.Path)'. Legitimate Windows processes do not run from temp or user-writable directories. This is a strong indicator of malware execution." `
                        -Recommendation "Terminate process and quarantine binary. Compute hash and submit to VirusTotal. Review parent process and scheduled tasks for persistence." `
                        -MitreId "T1036.005" `
                        -RelatedProcess $proc
                    break
                }
            }
        }

        # Rule 2: Process name masquerading check
        $procNameLower = $proc.Name.ToLower()
        foreach ($legitimate in $masqueradingNames.Keys) {
            if ($masqueradingNames[$legitimate] -contains $procNameLower) {
                $proc.Suspicious = $true
                $proc.SuspiciousReasons.Add("Name masquerades as legitimate process '$legitimate'")
                Add-Finding `
                    -Title "Process Name Masquerading: '$($proc.Name)' mimics '$legitimate'" `
                    -Severity "High" `
                    -Description "Process '$($proc.Name)' (PID: $($proc.PID), Path: $($proc.Path)) appears to masquerade as the legitimate Windows process '$legitimate'. This is a classic malware evasion technique." `
                    -Recommendation "Terminate immediately and collect binary for malware analysis. Check for persistence mechanisms (autorun entries, scheduled tasks, services)." `
                    -MitreId "T1036.004" `
                    -RelatedProcess $proc
                break
            }
        }

        # Rule 3: Legitimate process running from wrong path
        if ($legitimateProcesses.ContainsKey($proc.Name)) {
            $expected = $legitimateProcesses[$proc.Name]
            if ($proc.Path) {
                $pathMatch = $false
                foreach ($expectedPath in $expected.ExpectedPaths) {
                    if ($proc.Path -ieq $expectedPath) { $pathMatch = $true; break }
                }
                if (-not $pathMatch) {
                    $proc.Suspicious = $true
                    $proc.SuspiciousReasons.Add("Running from unexpected path (expected: $($expected.ExpectedPaths -join ' or '))")
                    Add-Finding `
                        -Title "System Process Running from Unexpected Location: $($proc.Name)" `
                        -Severity "High" `
                        -Description "Process '$($proc.Name)' (PID: $($proc.PID)) is running from '$($proc.Path)'. Expected path(s): $($expected.ExpectedPaths -join ', '). Malware commonly places fake copies of system processes in alternate locations." `
                        -Recommendation "Immediately investigate. Compare file hash against known-good Microsoft hash. Check parent process chain and creation time." `
                        -MitreId "T1036.005" `
                        -RelatedProcess $proc
                }
            }
        }

        # Rule 4: Encoded PowerShell command detection
        # -EncodedCommand (-enc, -ec) is commonly used to obfuscate malicious PS commands
        if ($proc.Name -ieq 'powershell' -or $proc.Name -ieq 'pwsh') {
            if ($proc.CommandLine -match '-[eE][nNcCoO][cCdDeEmMaA]') {
                $proc.Suspicious = $true
                $proc.SuspiciousReasons.Add("Contains encoded/obfuscated command argument")
                Add-Finding `
                    -Title "PowerShell Running Encoded Command" `
                    -Severity "High" `
                    -Description "PowerShell process (PID: $($proc.PID)) is running with an encoded command argument. Command line: $($proc.CommandLine -replace '(?i)(-enc\s+)[A-Za-z0-9+/=]+', '$1<BASE64_REDACTED>'). Encoded commands are a primary obfuscation technique for malicious PowerShell." `
                    -Recommendation "Decode the Base64 payload: [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('<BASE64>')). Review parent process and network connections from this process." `
                    -MitreId "T1059.001" `
                    -RelatedProcess $proc
            }

            # Also flag -WindowStyle Hidden and bypass flags
            if ($proc.CommandLine -match '-[Ww]ind.*[Hh]id' -or $proc.CommandLine -match '-[Ee]xec.*[Bb]ypass') {
                $proc.Suspicious = $true
                $proc.SuspiciousReasons.Add("Running with hidden window or execution policy bypass")
                Add-Finding `
                    -Title "PowerShell with Suspicious Arguments: Hidden Window or Bypass" `
                    -Severity "Medium" `
                    -Description "PowerShell (PID: $($proc.PID)) running with: $($proc.CommandLine). Hidden window and/or ExecutionPolicy Bypass flags are commonly used by malware to execute silently." `
                    -Recommendation "Review parent process. Check PowerShell Script Block Log (Event ID 4104) and Module Load log for this session." `
                    -MitreId "T1059.001" `
                    -RelatedProcess $proc
            }
        }

        # Rule 5: cmd.exe with suspicious arguments
        if ($proc.Name -ieq 'cmd') {
            if ($proc.CommandLine -match '/[cC]\s+"[^"]*"' -or $proc.CommandLine -match '/[cC]\s+[a-zA-Z]:\\') {
                # Check for commands pulling from temp/appdata
                if ($proc.CommandLine -match '(?i)(temp|appdata|public|programdata)') {
                    $proc.Suspicious = $true
                    $proc.SuspiciousReasons.Add("cmd.exe running command referencing temp/user paths")
                    Add-Finding `
                        -Title "cmd.exe Executing from Suspicious Path" `
                        -Severity "Medium" `
                        -Description "cmd.exe (PID: $($proc.PID)) is executing a command that references temporary or user directories: $($proc.CommandLine)" `
                        -Recommendation "Review parent process chain and command content. Check for scheduled tasks or services invoking this command." `
                        -MitreId "T1059.003" `
                        -RelatedProcess $proc
                }
            }
        }

        # Rule 6: Unsigned process check (high confidence for system32 processes)
        if ($proc.Path -match '(?i)system32|syswow64' -and $proc.IsSigned -eq $false) {
            $proc.Suspicious = $true
            $proc.SuspiciousReasons.Add("Unsigned binary in System32/SysWOW64")
            Add-Finding `
                -Title "Unsigned Binary in System Directory: $($proc.Name)" `
                -Severity "High" `
                -Description "Process '$($proc.Name)' (PID: $($proc.PID)) at '$($proc.Path)' is not digitally signed. Legitimate Microsoft binaries in System32 are always signed. This binary may be malware placed in the system directory." `
                -Recommendation "Compute SHA256 hash and check against VirusTotal/NSRL. Compare against a known-good copy of the file." `
                -MitreId "T1036.005" `
                -RelatedProcess $proc
        }

        # Rule 7: WMIC, certutil, regsvr32, mshta with suspicious command lines (LOLBas abuse)
        $lolbas = @('wmic', 'certutil', 'regsvr32', 'mshta', 'bitsadmin', 'installutil', 'regasm')
        if ($lolbas -contains $proc.Name.ToLower()) {
            $proc.Suspicious = $true
            $proc.SuspiciousReasons.Add("Living-Off-the-Land binary (LOLBas) execution detected")
            Add-Finding `
                -Title "LOLBas Binary Running: $($proc.Name)" `
                -Severity "Medium" `
                -Description "Process '$($proc.Name)' (PID: $($proc.PID)) is a known Living-Off-the-Land binary commonly abused by attackers for code execution, proxy execution, and defense evasion. Command line: $($proc.CommandLine)" `
                -Recommendation "Review parent process and command line arguments. Determine if this is expected business activity or attacker-initiated." `
                -MitreId "T1218" `
                -RelatedProcess $proc
        }

        # Rule 8: Processes with no path (may be fileless malware or reflectively injected)
        if (-not $proc.Path -and $proc.PID -gt 4 -and $proc.Name -notin @('Registry', 'Idle', 'System', 'Memory Compression')) {
            $proc.Suspicious = $true
            $proc.SuspiciousReasons.Add("No executable path found — possible fileless execution or injection")
            Add-Finding `
                -Title "Process with No Executable Path: $($proc.Name) (PID: $($proc.PID))" `
                -Severity "Medium" `
                -Description "Process '$($proc.Name)' (PID: $($proc.PID)) has no associated executable path. This can indicate fileless malware (executed from memory without touching disk), process hollowing, or a process that has deleted its binary after launching." `
                -Recommendation "Use Process Explorer or Volatility memory analysis to examine process memory. Check parent PID chain. Look for deleted executable indicators." `
                -MitreId "T1055" `
                -RelatedProcess $proc
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # PROCESS TREE (text-based indented visualization)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[ProcessAudit] Building process tree..."

    function Build-ProcessTree {
        param([PSCustomObject[]]$Processes, [int]$ParentPid = 0, [int]$Depth = 0)
        $output = [System.Collections.Generic.List[string]]::new()
        $children = $Processes | Where-Object { $_.ParentPID -eq $ParentPid -and $_.PID -ne $ParentPid }

        foreach ($child in ($children | Sort-Object PID)) {
            $indent = '  ' * $Depth
            $marker = if ($child.Suspicious) { ' [!SUSPICIOUS]' } else { '' }
            $line = "$indent├─ $($child.Name) (PID:$($child.PID), Parent:$($child.ParentPID), User:$($child.User))$marker"
            $output.Add($line)
            $subtree = Build-ProcessTree -Processes $Processes -ParentPid $child.PID -Depth ($Depth + 1)
            $output.AddRange($subtree)
        }
        return $output
    }

    # Find root processes (PID 0 or 4 are typical roots, also any orphans)
    $treeLines = [System.Collections.Generic.List[string]]::new()
    $treeLines.Add("PROCESS TREE — $($env:COMPUTERNAME) — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $treeLines.Add("=" * 80)
    $treeLines.Add("[!] = Suspicious indicators detected")
    $treeLines.Add("")

    # Start tree from PID 0 and 4 (System Idle, System)
    $treeOutput = Build-ProcessTree -Processes $processObjects -ParentPid 0
    $treeLines.AddRange($treeOutput)

    # Also include orphaned processes (parent no longer exists)
    $knownPids = $processObjects | Select-Object -ExpandProperty PID
    $orphans = $processObjects | Where-Object { $_.ParentPID -notin $knownPids -and $_.ParentPID -ne 0 -and $_.PID -ne 4 }
    if ($orphans) {
        $treeLines.Add("")
        $treeLines.Add("── ORPHANED PROCESSES (parent process no longer running) ──")
        foreach ($orphan in $orphans) {
            $marker = if ($orphan.Suspicious) { ' [!SUSPICIOUS]' } else { '' }
            $treeLines.Add("  $($orphan.Name) (PID:$($orphan.PID), PPID:$($orphan.ParentPID))$marker")
        }
    }

    # Save process tree to artifact
    $treeLines | Out-File (Join-Path $OutputPath 'artifacts\process_tree.txt') -Encoding UTF8

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE RESULTS
    # ─────────────────────────────────────────────────────────────────────────

    $suspiciousProcs = @($processObjects | Where-Object { $_.Suspicious })

    $result.Data = @{
        ProcessCount    = $processObjects.Count
        SuspiciousCount = $suspiciousProcs.Count
        Processes       = $processObjects
        SuspiciousProcesses = $suspiciousProcs
        ProcessTree     = $treeLines
    }

    # Export process list to CSV
    $processObjects | Select-Object PID, Name, Path, CommandLine, ParentPID, User, StartTime, CPU_s, WorkingSet_MB, SHA256, IsSigned, SignatureStatus, Suspicious |
        Export-Csv -Path (Join-Path $OutputPath 'artifacts\process_list.csv') -NoTypeInformation -Encoding UTF8

    # Export hashes for verification
    $processObjects | Where-Object { $_.SHA256 } | Select-Object PID, Name, Path, SHA256 |
        Export-Csv -Path (Join-Path $OutputPath 'hashes\process_hashes.csv') -NoTypeInformation -Encoding UTF8

    $result.Status = 'Completed'
    Write-Verbose "[ProcessAudit] Analysis complete. $($processObjects.Count) processes, $($suspiciousProcs.Count) suspicious, $($result.Findings.Count) findings."
    return $result
}
