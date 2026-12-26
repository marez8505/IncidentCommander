#Requires -Version 5.1
<#
.SYNOPSIS
    Scans the filesystem for recently modified files, suspicious executables, and malware indicators.

.DESCRIPTION
    Get-FileAudit searches critical filesystem locations for evidence of malware activity,
    data staging, and attacker tooling. Unlike process and network data which is ephemeral,
    file artifacts persist on disk and are critical for understanding the full scope of a
    compromise and building a timeline.

    Key detection techniques:
    - Recently modified/created files in sensitive system directories
    - Executables in temporary and user-writable directories (common malware drop points)
    - Files with double extensions (e.g., resume.pdf.exe — extension spoofing)
    - Recently created scripts (.ps1, .bat, .vbs, .js, .hta) in suspicious locations
    - Large files suggesting data staging for exfiltration
    - Alternate Data Stream (ADS) enumeration (NTFS-level hiding technique)
    - Timestomping detection: created date AFTER modified date (attacker anti-forensics)
    - Files named to impersonate Windows system binaries

    MITRE ATT&CK coverage:
    - T1036.005: Masquerading - Match Legitimate Name or Location
    - T1074.001: Local Data Staging
    - T1564.004: Hide Artifacts - NTFS File Attributes (ADS)
    - T1070.006: Indicator Removal - Timestomp

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (file findings) and Findings (high-risk indicators).
#>
function Get-FileAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'FileAudit'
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

    $suspiciousFiles = [System.Collections.Generic.List[PSCustomObject]]::new()
    $recentFiles     = [System.Collections.Generic.List[PSCustomObject]]::new()

    # Time window for "recent" file activity (configurable)
    $recentDays    = 14
    $recentCutoff  = (Get-Date).AddDays(-$recentDays)

    # Executable and script extensions to flag
    $exeExtensions    = @('.exe', '.dll', '.sys', '.drv')
    $scriptExtensions = @('.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.scr', '.pif', '.lnk')
    $allSuspicious    = $exeExtensions + $scriptExtensions

    # ─────────────────────────────────────────────────────────────────────────
    # EXECUTABLES AND SCRIPTS IN TEMP/USER DIRECTORIES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[FileAudit] Scanning temp and user directories for executables..."

    $tempScanPaths = @(
        $env:TEMP,
        $env:TMP,
        [System.IO.Path]::GetTempPath(),
        "$env:APPDATA",
        "$env:LOCALAPPDATA\Temp",
        "$env:LOCALAPPDATA\Microsoft\Windows\INetCache",
        "C:\Windows\Temp",
        "C:\Users\Public",
        "C:\ProgramData",
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop"
    ) | Sort-Object -Unique | Where-Object { $_ -and (Test-Path $_) }

    $scannedPaths = 0
    foreach ($scanPath in $tempScanPaths) {
        $scannedPaths++
        Write-Progress -Activity "File Audit" -Status "Scanning: $scanPath" -PercentComplete (($scannedPaths / $tempScanPaths.Count) * 100)

        try {
            $files = Get-ChildItem -Path $scanPath -Recurse -File -ErrorAction SilentlyContinue -Force |
                Where-Object { $allSuspicious -contains $_.Extension.ToLower() }

            foreach ($file in $files) {
                # Compute hash for VirusTotal lookup
                $hash = $null
                try {
                    $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                } catch { }

                # Check signature
                $isSigned       = $null
                $signatureStatus = 'Unknown'
                try {
                    if ($exeExtensions -contains $file.Extension.ToLower()) {
                        $sig = Get-AuthenticodeSignature -FilePath $file.FullName -ErrorAction SilentlyContinue
                        $isSigned        = ($sig.Status -eq 'Valid')
                        $signatureStatus = $sig.Status.ToString()
                    }
                } catch { }

                $fileObj = [PSCustomObject]@{
                    Path            = $file.FullName
                    Name            = $file.Name
                    Extension       = $file.Extension
                    Size_KB         = [math]::Round($file.Length / 1KB, 1)
                    CreationTime    = $file.CreationTime
                    LastWriteTime   = $file.LastWriteTime
                    LastAccessTime  = $file.LastAccessTime
                    SHA256          = $hash
                    IsSigned        = $isSigned
                    SignatureStatus = $signatureStatus
                    IsRecentlyModified = ($file.LastWriteTime -ge $recentCutoff)
                    Category        = 'Executable/Script in Temp/User Path'
                }

                $suspiciousFiles.Add($fileObj)

                # Flag unsigned executables specifically
                if ($exeExtensions -contains $file.Extension.ToLower() -and $isSigned -eq $false) {
                    Add-Finding `
                        -Title "Unsigned Executable in User/Temp Directory: $($file.Name)" `
                        -Severity "High" `
                        -Description "Unsigned executable '$($file.FullName)' (SHA256: $hash) found in a user-writable directory. Legitimate software is typically signed. Unsigned executables in temp/user directories are a strong malware indicator." `
                        -Recommendation "Submit hash to VirusTotal. Quarantine file for analysis. Trace how file was placed here (parent process, download source)." `
                        -MitreId "T1036.005"
                } elseif ($exeExtensions -contains $file.Extension.ToLower()) {
                    Add-Finding `
                        -Title "Executable in Temp/User Directory: $($file.Name)" `
                        -Severity "Medium" `
                        -Description "Executable '$($file.FullName)' (SHA256: $hash, Signed: $isSigned) found in a temporary or user-writable directory. Even signed executables in these locations warrant review." `
                        -Recommendation "Verify whether this file is expected. Check creation/modification time against incident timeline." `
                        -MitreId "T1036.005"
                }
            }
        } catch {
            Write-Verbose "[FileAudit] Error scanning $scanPath : $_"
        }
    }
    Write-Progress -Activity "File Audit" -Completed

    # ─────────────────────────────────────────────────────────────────────────
    # DOUBLE EXTENSION DETECTION (e.g., invoice.pdf.exe, photo.jpg.scr)
    # Classic social engineering trick to make executables look like documents
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[FileAudit] Scanning for double-extension files..."

    $doubleExtPaths = @(
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop",
        "$env:USERPROFILE\Documents",
        "C:\Users\Public",
        "$env:TEMP"
    ) | Where-Object { $_ -and (Test-Path $_) }

    $documentExtensions = @('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
                            '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.txt', '.csv', '.zip', '.rar')

    foreach ($scanPath in $doubleExtPaths) {
        try {
            Get-ChildItem -Path $scanPath -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
                $name       = $_.Name
                $trueExt    = [System.IO.Path]::GetExtension($name).ToLower()
                $nameSansExt = [System.IO.Path]::GetFileNameWithoutExtension($name)
                $hiddenExt  = [System.IO.Path]::GetExtension($nameSansExt).ToLower()

                # If the "inner" extension is a document type but the outer is executable — double extension
                if ($documentExtensions -contains $hiddenExt -and $exeExtensions -contains $trueExt) {
                    $hash = $null
                    try { $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash } catch { }

                    Add-Finding `
                        -Title "Double-Extension File Detected: $name" `
                        -Severity "High" `
                        -Description "File '$($_.FullName)' uses a double extension ($hiddenExt.$trueExt) to disguise an executable as a document. This is a classic phishing/social engineering technique. If clicked, the operating system executes the binary, not the document." `
                        -Recommendation "Do not open or execute this file. Collect and quarantine for malware analysis. Trace origin (email attachment, web download, USB)." `
                        -MitreId "T1036.007"

                    $suspiciousFiles.Add([PSCustomObject]@{
                        Path      = $_.FullName
                        Name      = $_.Name
                        Extension = $trueExt
                        Size_KB   = [math]::Round($_.Length / 1KB, 1)
                        CreationTime   = $_.CreationTime
                        LastWriteTime  = $_.LastWriteTime
                        SHA256    = $hash
                        Category  = 'Double Extension'
                    })
                }
            }
        } catch {
            Write-Verbose "[FileAudit] Double extension scan failed for $scanPath : $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RECENTLY MODIFIED FILES IN SENSITIVE SYSTEM DIRECTORIES
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[FileAudit] Checking recently modified files in sensitive locations..."

    $sensitivePaths = @(
        "$env:WINDIR\System32",
        "$env:WINDIR\SysWOW64",
        "$env:WINDIR\System32\drivers",
        "$env:WINDIR\System32\wbem",
        "$env:WINDIR\System32\WindowsPowerShell\v1.0",
        "$env:WINDIR\System32\Tasks",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
    ) | Where-Object { $_ -and (Test-Path $_) }

    foreach ($sensPath in $sensitivePaths) {
        try {
            $recentInSensitive = Get-ChildItem -Path $sensPath -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $recentCutoff } |
                Sort-Object LastWriteTime -Descending

            foreach ($file in $recentInSensitive) {
                $hash = $null
                try { $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash } catch { }

                $fileObj = [PSCustomObject]@{
                    Path          = $file.FullName
                    Name          = $file.Name
                    Extension     = $file.Extension
                    Size_KB       = [math]::Round($file.Length / 1KB, 1)
                    LastWriteTime = $file.LastWriteTime
                    CreationTime  = $file.CreationTime
                    SHA256        = $hash
                    Category      = 'Recently Modified in Sensitive Directory'
                }
                $recentFiles.Add($fileObj)

                # Executables modified in System32 recently are very suspicious
                if ($exeExtensions -contains $file.Extension.ToLower()) {
                    Add-Finding `
                        -Title "Recently Modified Executable in Sensitive Directory: $($file.Name)" `
                        -Severity "High" `
                        -Description "Executable/DLL '$($file.FullName)' was modified on $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')). Modifications to files in System32 or driver directories outside of Windows Update indicate possible DLL hijacking, rootkit installation, or binary tampering." `
                        -Recommendation "Compute hash and compare against known-good version. Submit to VirusTotal. Investigate Windows Update history to rule out legitimate patch." `
                        -MitreId "T1574.001"
                }
            }
        } catch {
            Write-Verbose "[FileAudit] Could not scan sensitive path $sensPath : $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # LARGE FILE DETECTION IN STAGING LOCATIONS (Data Exfiltration Prep)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[FileAudit] Scanning for large files in suspicious locations..."

    $stagingPaths = @(
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Documents",
        "C:\Users\Public",
        "C:\ProgramData",
        "C:\Windows\Temp",
        "$env:TEMP"
    ) | Where-Object { $_ -and (Test-Path $_) }

    $archiveExtensions = @('.zip', '.rar', '.7z', '.gz', '.tar', '.cab', '.iso', '.bz2')
    $stagingThresholdMB = 100

    $largeFiles = @()
    foreach ($stagePath in $stagingPaths) {
        try {
            Get-ChildItem -Path $stagePath -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -gt ($stagingThresholdMB * 1MB) } |
                ForEach-Object {
                    $largeFiles += [PSCustomObject]@{
                        Path          = $_.FullName
                        Name          = $_.Name
                        Extension     = $_.Extension
                        Size_MB       = [math]::Round($_.Length / 1MB, 1)
                        LastWriteTime = $_.LastWriteTime
                        CreationTime  = $_.CreationTime
                    }

                    if ($archiveExtensions -contains $_.Extension.ToLower()) {
                        Add-Finding `
                            -Title "Large Archive File in Staging Location: $($_.Name) ($([math]::Round($_.Length / 1MB, 1)) MB)" `
                            -Severity "Medium" `
                            -Description "Large archive '$($_.FullName)' ($([math]::Round($_.Length / 1MB, 1)) MB, modified: $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))) found in a potential staging location. Large archives in these directories may indicate data collection for exfiltration." `
                            -Recommendation "Investigate file origin and contents. Check for exfiltration events in network logs (large outbound transfers, cloud storage uploads)." `
                            -MitreId "T1074.001"
                    }
                }
        } catch {
            Write-Verbose "[FileAudit] Large file scan failed for $stagePath : $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # ALTERNATE DATA STREAMS (ADS)
    # NTFS allows files to have multiple data streams — attackers hide payloads in ADS
    # e.g., innocent.txt:malware.exe — the executable is invisible in Windows Explorer
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[FileAudit] Checking for Alternate Data Streams in user directories..."

    $adsFindings = @()
    $adsScanPaths = @(
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop",
        "$env:TEMP",
        "C:\Users\Public"
    ) | Where-Object { $_ -and (Test-Path $_) }

    foreach ($scanPath in $adsScanPaths) {
        try {
            Get-ChildItem -Path $scanPath -File -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    # Get-Item with -Stream * reveals all NTFS data streams
                    $streams = Get-Item -Path $_.FullName -Stream * -ErrorAction SilentlyContinue |
                        Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' }

                    foreach ($stream in $streams) {
                        $adsEntry = [PSCustomObject]@{
                            FilePath    = $_.FullName
                            StreamName  = $stream.Stream
                            StreamSize  = $stream.Length
                        }
                        $adsFindings += $adsEntry

                        Add-Finding `
                            -Title "Alternate Data Stream Found: $($_.Name):$($stream.Stream)" `
                            -Severity "High" `
                            -Description "File '$($_.FullName)' has an Alternate Data Stream named '$($stream.Stream)' (size: $($stream.Length) bytes). ADS are invisible to Explorer and commonly used by attackers to hide malware payloads, exfiltrated data, or tools." `
                            -Recommendation "Read the stream content: Get-Content '$($_.FullName)' -Stream '$($stream.Stream)'. If malicious, remove stream and investigate how it was placed." `
                            -MitreId "T1564.004"
                    }
                } catch { }
            }
        } catch {
            Write-Verbose "[FileAudit] ADS scan failed for $scanPath : $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # TIMESTOMPING DETECTION
    # Normal files have CreationTime <= LastWriteTime
    # Timestomping (anti-forensics) can result in CreationTime > LastWriteTime
    # Also check if LastWriteTime is exactly Jan 1 (common timestomping artifact)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[FileAudit] Checking for timestomping indicators in suspicious files..."

    foreach ($file in ($suspiciousFiles | Where-Object { $_.CreationTime -and $_.LastWriteTime })) {
        # Timestomping indicator 1: created after modified
        if ($file.CreationTime -gt $file.LastWriteTime.AddSeconds(60)) {
            Add-Finding `
                -Title "Possible Timestomping: $($file.Name)" `
                -Severity "Medium" `
                -Description "File '$($file.Path)' has a creation timestamp ($($file.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))) AFTER its modification timestamp ($($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))). This is physically impossible under normal circumstances and indicates timestamp manipulation (timestomping) used by attackers to evade timeline analysis." `
                -Recommendation "Verify timestamp anomaly. Use additional forensic tools (FTK, Autopsy) to check MFT timestamps, which are harder to manipulate. Document this as an anti-forensic indicator." `
                -MitreId "T1070.006"
        }

        # Timestomping indicator 2: Suspiciously round/zeroed timestamps
        if ($file.LastWriteTime.Month -eq 1 -and $file.LastWriteTime.Day -eq 1 -and $file.LastWriteTime.Hour -eq 0) {
            Add-Finding `
                -Title "Suspicious Timestamp (Possible Zeroing): $($file.Name)" `
                -Severity "Low" `
                -Description "File '$($file.Path)' has a suspicious LastWriteTime of $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')). Zeroed or January 1st timestamps are an indicator of timestamp manipulation." `
                -Recommendation "Correlate with MFT $STANDARD_INFORMATION record for the canonical timestamps." `
                -MitreId "T1070.006"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE RESULTS
    # ─────────────────────────────────────────────────────────────────────────

    $result.Data = @{
        SuspiciousFiles   = $suspiciousFiles
        RecentSystemFiles = $recentFiles
        LargeFiles        = $largeFiles
        ADSFindings       = $adsFindings
        ScanSummary       = [PSCustomObject]@{
            SuspiciousFileCount   = $suspiciousFiles.Count
            RecentSystemFileCount = $recentFiles.Count
            LargeFileCount        = $largeFiles.Count
            ADSFindingCount       = $adsFindings.Count
        }
    }

    $suspiciousFiles | Select-Object Path, Name, Extension, Size_KB, CreationTime, LastWriteTime, SHA256, IsSigned, Category |
        Export-Csv -Path (Join-Path $OutputPath 'artifacts\suspicious_files.csv') -NoTypeInformation -Encoding UTF8

    $suspiciousFiles | Where-Object { $_.SHA256 } | Select-Object Path, Name, SHA256 |
        Export-Csv -Path (Join-Path $OutputPath 'hashes\suspicious_file_hashes.csv') -NoTypeInformation -Encoding UTF8

    $recentFiles | Export-Csv -Path (Join-Path $OutputPath 'artifacts\recent_system_files.csv') -NoTypeInformation -Encoding UTF8

    $result.Status = 'Completed'
    Write-Verbose "[FileAudit] Complete. $($suspiciousFiles.Count) suspicious files, $($adsFindings.Count) ADS, $($result.Findings.Count) findings."
    return $result
}
