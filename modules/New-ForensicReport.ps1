#Requires -Version 5.1
<#
.SYNOPSIS
    Generates a comprehensive forensic triage report from collected IR data.

.DESCRIPTION
    New-ForensicReport aggregates all module outputs into a cohesive forensic triage report.
    It produces multiple output formats:
    - HTML: Human-readable report with collapsible sections, risk color coding, and
            executive summary for rapid briefing of incident commanders and management
    - JSON: Machine-readable structured output for ingestion into SIEM or further analysis
    - CSV:  Tabular export of key findings for spreadsheet analysis

    Report features:
    - Executive summary with finding counts by severity
    - Per-module findings with severity badges
    - Risk-color-coded finding cards (Red/High, Orange/Medium, Yellow/Low, Gray/Info)
    - Collapsible sections to manage large data sets
    - Report metadata: analyst, case number, collection timestamp, target host
    - SHA256 hash of the report itself for integrity verification
    - MITRE ATT&CK tactic/technique cross-references

    Chain of Custody Note:
    The report includes timestamps, analyst name, and a hash of its own content.
    For formal legal proceedings, the report and all collected artifacts should be
    maintained under documented chain of custody with write-blocked copies of raw data.

.PARAMETER OutputPath
    Directory where the final reports will be saved.

.PARAMETER CollectionData
    Hashtable of module results from all collection modules.

.PARAMETER Findings
    Consolidated list of all findings from all modules.

.PARAMETER SessionMetadata
    Session metadata object containing analyst, case, and timing information.

.PARAMETER Format
    Output format(s): HTML, JSON, CSV, or All

.PARAMETER StartTime
    DateTime when collection began (for elapsed time calculation).

.OUTPUTS
    [string[]] Array of paths to generated report files.
#>
function New-ForensicReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath,

        [Parameter(Mandatory)]
        [hashtable]$CollectionData,

        [Parameter(Mandatory)]
        $Findings,

        [Parameter(Mandatory)]
        $SessionMetadata,

        [string]$Format = 'HTML',

        [DateTime]$StartTime = (Get-Date)
    )

    $generatedReports = @()
    $endTime          = Get-Date
    $elapsed          = [math]::Round(($endTime - $StartTime).TotalSeconds, 1)

    # Severity ordering for sorting
    $severityOrder = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }

    $sortedFindings = @($Findings) | Sort-Object {
        $sev = $_.Severity
        if ($severityOrder.ContainsKey($sev)) { $severityOrder[$sev] } else { 99 }
    }

    $highFindings   = @($sortedFindings | Where-Object { $_.Severity -eq 'High'   })
    $medFindings    = @($sortedFindings | Where-Object { $_.Severity -eq 'Medium' })
    $lowFindings    = @($sortedFindings | Where-Object { $_.Severity -eq 'Low'    })
    $infoFindings   = @($sortedFindings | Where-Object { $_.Severity -eq 'Info'   })

    $encTargetHost = [System.Net.WebUtility]::HtmlEncode([string]$SessionMetadata.TargetHost)
    $encCaseNumber = [System.Net.WebUtility]::HtmlEncode([string]$SessionMetadata.CaseNumber)
    $encAnalyst    = [System.Net.WebUtility]::HtmlEncode([string]$SessionMetadata.Analyst)
    $encVersion    = [System.Net.WebUtility]::HtmlEncode([string]$SessionMetadata.Version)

    # ─────────────────────────────────────────────────────────────────────────
    # HTML REPORT
    # ─────────────────────────────────────────────────────────────────────────

    if ($Format -in @('HTML', 'All')) {
        Write-Verbose "[ForensicReport] Generating HTML report..."

        function ConvertTo-HtmlFindingCard {
            param($Finding)
            $severityClass = switch ($Finding.Severity) {
                'High'   { 'sev-high' }
                'Medium' { 'sev-medium' }
                'Low'    { 'sev-low' }
                default  { 'sev-info' }
            }
            $mitreId    = [string]$Finding.MitreId
            $mitreSafe  = $mitreId -replace '[^A-Za-z0-9./-]', ''
            $mitreLabel = [System.Net.WebUtility]::HtmlEncode($mitreSafe)
            $mitre = if ($mitreSafe) {
                "<span class='mitre-tag'><a href='https://attack.mitre.org/techniques/$($mitreSafe -replace '\.','/')' target='_blank'>$mitreLabel</a></span>"
            } else { '' }

            $moduleEncoded = [System.Net.WebUtility]::HtmlEncode([string]$Finding.Module)
            $moduleTag = if ($Finding.Module) { "<span class='module-tag'>$moduleEncoded</span>" } else { '' }

            return @"
        <div class="finding-card $severityClass">
            <div class="finding-header">
                <span class="severity-badge">$($Finding.Severity.ToUpper())</span>
                <span class="finding-title">$([System.Net.WebUtility]::HtmlEncode($Finding.Title))</span>
                <div class="finding-tags">$moduleTag $mitre</div>
            </div>
            <div class="finding-body">
                <p class="finding-desc">$([System.Net.WebUtility]::HtmlEncode($Finding.Description))</p>
                <div class="finding-rec">
                    <strong>Recommendation:</strong> $([System.Net.WebUtility]::HtmlEncode($Finding.Recommendation))
                </div>
            </div>
        </div>
"@
        }

        function New-FindingsSection {
            param([string]$Title, [string]$SevClass, $FindingsList)
            if (-not $FindingsList -or $FindingsList.Count -eq 0) { return '' }

            $cards = ($FindingsList | ForEach-Object { ConvertTo-HtmlFindingCard -Finding $_ }) -join "`n"
            $sectionId = $Title -replace '[^a-zA-Z0-9]', '_'
            return @"
        <div class="section-card">
            <div class="section-header $SevClass" onclick="toggleSection('sec_$sectionId')">
                <span class="section-toggle" id="toggle_sec_$sectionId">▼</span>
                $Title <span class="count-badge">$($FindingsList.Count)</span>
            </div>
            <div class="section-content" id="sec_$sectionId">
                $cards
            </div>
        </div>
"@
        }

        # Gather summary metrics
        $sysData       = if ($CollectionData['SystemInfo'])   { $CollectionData['SystemInfo'].Data }   else { $null }
        $procData      = if ($CollectionData['Process'])      { $CollectionData['Process'].Data }      else { $null }
        $netData       = if ($CollectionData['Network'])      { $CollectionData['Network'].Data }      else { $null }
        $userdata      = if ($CollectionData['User'])         { $CollectionData['User'].Data }         else { $null }
        $persData      = if ($CollectionData['Persistence'])  { $CollectionData['Persistence'].Data }  else { $null }
        $fileData      = if ($CollectionData['File'])         { $CollectionData['File'].Data }         else { $null }
        $regData       = if ($CollectionData['Registry'])     { $CollectionData['Registry'].Data }     else { $null }

        # Build module summary rows for the summary table
        $moduleRows = ''
        foreach ($modName in $CollectionData.Keys) {
            $mod     = $CollectionData[$modName]
            $status  = if ($mod.Status) { $mod.Status } else { 'Unknown' }
            $modFinds = @($sortedFindings | Where-Object { $_.Module -eq $modName }).Count
            $statusClass = if ($status -eq 'Completed') { 'status-ok' } elseif ($status -eq 'Error') { 'status-fail' } else { 'status-warn' }
            $moduleRows += "<tr><td>$modName</td><td class='$statusClass'>$status</td><td>$modFinds</td></tr>`n"
        }

        $htmlContent = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IncidentCommander Triage Report — $encTargetHost — $encCaseNumber</title>
    <style>
        :root {
            --bg-dark:     #0d1117;
            --bg-card:     #161b22;
            --bg-card2:    #21262d;
            --border:      #30363d;
            --text-main:   #e6edf3;
            --text-muted:  #8b949e;
            --text-link:   #58a6ff;
            --red:         #f85149;
            --orange:      #d29922;
            --yellow:      #e3b341;
            --green:       #3fb950;
            --blue:        #1f6feb;
            --purple:      #8b5cf6;
            --red-bg:      rgba(248,81,73,0.12);
            --orange-bg:   rgba(210,153,34,0.12);
            --yellow-bg:   rgba(227,179,65,0.10);
            --info-bg:     rgba(139,148,158,0.10);
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            background: var(--bg-dark);
            color: var(--text-main);
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            font-size: 14px;
            line-height: 1.6;
        }

        /* ── HEADER ── */
        .report-header {
            background: linear-gradient(135deg, #0d1117 0%, #161b22 50%, #0d1117 100%);
            border-bottom: 1px solid var(--border);
            padding: 32px 40px;
        }
        .report-title {
            font-size: 28px;
            font-weight: 700;
            color: #58a6ff;
            letter-spacing: -0.5px;
        }
        .report-subtitle {
            font-size: 13px;
            color: var(--text-muted);
            margin-top: 4px;
        }
        .meta-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
            gap: 12px;
            margin-top: 24px;
        }
        .meta-item {
            background: var(--bg-card2);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 12px 16px;
        }
        .meta-label { font-size: 11px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; }
        .meta-value { font-size: 14px; font-weight: 600; margin-top: 2px; }

        /* ── SUMMARY STRIP ── */
        .summary-strip {
            display: flex;
            gap: 16px;
            padding: 24px 40px;
            background: var(--bg-card);
            border-bottom: 1px solid var(--border);
            flex-wrap: wrap;
        }
        .summary-tile {
            flex: 1;
            min-width: 140px;
            background: var(--bg-card2);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px 20px;
            text-align: center;
        }
        .summary-tile .tile-number {
            font-size: 36px;
            font-weight: 800;
            line-height: 1;
        }
        .summary-tile .tile-label {
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 4px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .tile-high   { border-color: var(--red);    }
        .tile-medium { border-color: var(--orange);  }
        .tile-low    { border-color: var(--yellow);  }
        .tile-info   { border-color: var(--border);  }
        .num-high   { color: var(--red);    }
        .num-medium { color: var(--orange); }
        .num-low    { color: var(--yellow); }
        .num-info   { color: var(--text-muted); }

        /* ── MAIN CONTENT ── */
        .main-content { padding: 24px 40px; max-width: 1400px; }

        /* ── MODULE STATUS TABLE ── */
        .module-table { width: 100%; border-collapse: collapse; margin: 16px 0; }
        .module-table th { background: var(--bg-card2); padding: 10px 14px; text-align: left; font-size: 12px; color: var(--text-muted); text-transform: uppercase; border-bottom: 1px solid var(--border); }
        .module-table td { padding: 10px 14px; border-bottom: 1px solid var(--border); font-size: 13px; }
        .status-ok   { color: var(--green);  }
        .status-fail { color: var(--red);    }
        .status-warn { color: var(--yellow); }

        /* ── SECTION CARDS ── */
        .section-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 10px;
            margin-bottom: 16px;
            overflow: hidden;
        }
        .section-header {
            padding: 14px 20px;
            font-weight: 600;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 10px;
            user-select: none;
            transition: background 0.15s;
        }
        .section-header:hover { background: var(--bg-card2); }
        .section-header.sev-high   { border-left: 4px solid var(--red);    background: rgba(248,81,73,0.06); }
        .section-header.sev-medium { border-left: 4px solid var(--orange); background: rgba(210,153,34,0.06); }
        .section-header.sev-low    { border-left: 4px solid var(--yellow); background: rgba(227,179,65,0.05); }
        .section-header.sev-info   { border-left: 4px solid var(--border); }
        .section-content { padding: 16px; display: block; }
        .section-content.collapsed { display: none; }
        .section-toggle { font-size: 12px; color: var(--text-muted); transition: transform 0.2s; }

        /* ── FINDING CARDS ── */
        .finding-card {
            border-radius: 8px;
            border: 1px solid var(--border);
            margin-bottom: 12px;
            overflow: hidden;
        }
        .finding-card.sev-high   { background: var(--red-bg);    border-color: rgba(248,81,73,0.3); }
        .finding-card.sev-medium { background: var(--orange-bg); border-color: rgba(210,153,34,0.3); }
        .finding-card.sev-low    { background: var(--yellow-bg); border-color: rgba(227,179,65,0.25); }
        .finding-card.sev-info   { background: var(--info-bg);   }

        .finding-header {
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 12px 16px;
            flex-wrap: wrap;
            border-bottom: 1px solid rgba(255,255,255,0.06);
        }
        .severity-badge {
            font-size: 10px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 4px;
            white-space: nowrap;
            letter-spacing: 0.5px;
        }
        .sev-high   .severity-badge { background: var(--red);    color: white; }
        .sev-medium .severity-badge { background: var(--orange); color: white; }
        .sev-low    .severity-badge { background: var(--yellow); color: #0d1117; }
        .sev-info   .severity-badge { background: var(--border); color: var(--text-muted); }

        .finding-title { font-weight: 600; flex: 1; min-width: 200px; }
        .finding-tags  { display: flex; gap: 6px; flex-wrap: wrap; margin-left: auto; }

        .mitre-tag, .module-tag {
            font-size: 10px;
            padding: 2px 8px;
            border-radius: 4px;
            background: rgba(88,166,255,0.15);
            color: var(--text-link);
            white-space: nowrap;
        }
        .mitre-tag a { color: inherit; text-decoration: none; }
        .mitre-tag a:hover { text-decoration: underline; }
        .module-tag { background: rgba(139,92,246,0.15); color: #c084fc; }

        .finding-body  { padding: 12px 16px; }
        .finding-desc  { color: var(--text-main); margin-bottom: 10px; font-size: 13px; }
        .finding-rec   { font-size: 12px; color: var(--text-muted); background: var(--bg-card2); border-radius: 6px; padding: 10px 14px; border-left: 3px solid var(--blue); }

        .count-badge {
            background: var(--bg-dark);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 2px 10px;
            font-size: 12px;
            margin-left: auto;
        }

        /* ── FOOTER ── */
        .report-footer {
            padding: 24px 40px;
            border-top: 1px solid var(--border);
            color: var(--text-muted);
            font-size: 12px;
            margin-top: 40px;
        }

        h2 { font-size: 18px; font-weight: 600; margin: 24px 0 12px; color: var(--text-main); }
        h3 { font-size: 14px; font-weight: 600; margin: 20px 0 10px; color: var(--text-muted); }
        a  { color: var(--text-link); }

        @media print {
            .section-content.collapsed { display: block !important; }
            .section-header { cursor: default; }
        }
    </style>
</head>
<body>

<!-- ── HEADER ── -->
<div class="report-header">
    <div class="report-title">IncidentCommander Forensic Triage Report</div>
    <div class="report-subtitle">Windows Incident Response Collection — Generated by IncidentCommander v$encVersion</div>
    <div class="meta-grid">
        <div class="meta-item">
            <div class="meta-label">Target System</div>
            <div class="meta-value">$encTargetHost</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Case Number</div>
            <div class="meta-value">$encCaseNumber</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Analyst</div>
            <div class="meta-value">$encAnalyst</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Collection Started</div>
            <div class="meta-value" style="font-size:12px">$($SessionMetadata.CollectionStart)</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Elapsed Time</div>
            <div class="meta-value">${elapsed}s</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Admin Rights</div>
            <div class="meta-value" style="color: $(if ($SessionMetadata.IsAdministrator) { '#3fb950' } else { '#d29922' })">
                $(if ($SessionMetadata.IsAdministrator) { 'Yes — Full Collection' } else { 'No — Reduced Collection' })
            </div>
        </div>
    </div>
</div>

<!-- ── SEVERITY SUMMARY ── -->
<div class="summary-strip">
    <div class="summary-tile tile-high">
        <div class="tile-number num-high">$($highFindings.Count)</div>
        <div class="tile-label">High Findings</div>
    </div>
    <div class="summary-tile tile-medium">
        <div class="tile-number num-medium">$($medFindings.Count)</div>
        <div class="tile-label">Medium Findings</div>
    </div>
    <div class="summary-tile tile-low">
        <div class="tile-number num-low">$($lowFindings.Count)</div>
        <div class="tile-label">Low Findings</div>
    </div>
    <div class="summary-tile tile-info">
        <div class="tile-number num-info">$($infoFindings.Count)</div>
        <div class="tile-label">Informational</div>
    </div>
    <div class="summary-tile">
        <div class="tile-number" style="color:#58a6ff">$($sortedFindings.Count)</div>
        <div class="tile-label">Total Findings</div>
    </div>
</div>

<!-- ── MAIN CONTENT ── -->
<div class="main-content">

    <h2>Module Collection Status</h2>
    <table class="module-table">
        <thead><tr><th>Module</th><th>Status</th><th>Findings</th></tr></thead>
        <tbody>
            $moduleRows
        </tbody>
    </table>

    <h2>Findings by Severity</h2>

    $(New-FindingsSection -Title "🔴  High Severity Findings" -SevClass "sev-high"   -FindingsList $highFindings)
    $(New-FindingsSection -Title "🟠  Medium Severity Findings" -SevClass "sev-medium" -FindingsList $medFindings)
    $(New-FindingsSection -Title "🟡  Low Severity Findings" -SevClass "sev-low"    -FindingsList $lowFindings)
    $(New-FindingsSection -Title "⚪  Informational Findings" -SevClass "sev-info"   -FindingsList $infoFindings)

</div>

<!-- ── FOOTER ── -->
<div class="report-footer">
    <strong>IncidentCommander</strong> v$($SessionMetadata.Version) &nbsp;|&nbsp;
    Report generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC$(([System.TimeZoneInfo]::Local).BaseUtcOffset.ToString()) &nbsp;|&nbsp;
    Case: $encCaseNumber &nbsp;|&nbsp;
    Analyst: $encAnalyst<br><br>
    <em>This report was generated by automated forensic tooling for triage purposes.
    All findings should be validated by a qualified incident responder before action is taken.
    For legal proceedings, maintain chain of custody documentation for all collected artifacts.</em>
</div>

<script>
function toggleSection(id) {
    const el = document.getElementById(id);
    const toggle = document.getElementById('toggle_' + id);
    if (el.classList.contains('collapsed')) {
        el.classList.remove('collapsed');
        toggle.style.transform = 'rotate(0deg)';
    } else {
        el.classList.add('collapsed');
        toggle.style.transform = 'rotate(-90deg)';
    }
}
// Auto-collapse low/info sections on load
document.querySelectorAll('[id^="sec_"]').forEach(function(el) {
    const header = el.previousElementSibling;
    if (header && (header.classList.contains('sev-low') || header.classList.contains('sev-info'))) {
        el.classList.add('collapsed');
        const toggle = header.querySelector('.section-toggle');
        if (toggle) toggle.style.transform = 'rotate(-90deg)';
    }
});
</script>

</body>
</html>
"@


        $htmlPath = Join-Path $OutputPath "IncidentCommander_Report_$($SessionMetadata.TargetHost)_$(Get-Date -Format 'yyyyMMdd_HHmmss').html"
        $htmlContent | Out-File -FilePath $htmlPath -Encoding UTF8
        $generatedReports += $htmlPath
        Write-Verbose "[ForensicReport] HTML report saved: $htmlPath"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # JSON REPORT
    # ─────────────────────────────────────────────────────────────────────────

    if ($Format -in @('JSON', 'All')) {
        Write-Verbose "[ForensicReport] Generating JSON report..."

        $jsonReport = [PSCustomObject]@{
            ReportMetadata = [PSCustomObject]@{
                Tool             = 'IncidentCommander'
                Version          = $SessionMetadata.Version
                CaseNumber       = $SessionMetadata.CaseNumber
                Analyst          = $SessionMetadata.Analyst
                TargetHost       = $SessionMetadata.TargetHost
                CollectionStart  = $SessionMetadata.CollectionStart
                CollectionEnd    = $endTime.ToString('o')
                ElapsedSeconds   = $elapsed
                IsAdministrator  = $SessionMetadata.IsAdministrator
                PSVersion        = $SessionMetadata.PSVersion
                ModulesRun       = $SessionMetadata.ModulesRun
            }
            Summary = [PSCustomObject]@{
                TotalFindings  = $sortedFindings.Count
                HighFindings   = $highFindings.Count
                MediumFindings = $medFindings.Count
                LowFindings    = $lowFindings.Count
                InfoFindings   = $infoFindings.Count
            }
            Findings = $sortedFindings
        }

        $jsonPath = Join-Path $OutputPath "IncidentCommander_Report_$($SessionMetadata.TargetHost)_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
        $jsonReport | ConvertTo-Json -Depth 10 | Out-File -FilePath $jsonPath -Encoding UTF8
        $generatedReports += $jsonPath
        Write-Verbose "[ForensicReport] JSON report saved: $jsonPath"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # CSV REPORT (key findings only)
    # ─────────────────────────────────────────────────────────────────────────

    if ($Format -in @('CSV', 'All')) {
        Write-Verbose "[ForensicReport] Generating CSV report..."

        $csvPath = Join-Path $OutputPath "IncidentCommander_Findings_$($SessionMetadata.TargetHost)_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
        $sortedFindings | Select-Object Module, Severity, Title, Description, Recommendation, MitreId, Timestamp |
            Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        $generatedReports += $csvPath
        Write-Verbose "[ForensicReport] CSV report saved: $csvPath"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # COMPUTE REPORT INTEGRITY HASH
    # ─────────────────────────────────────────────────────────────────────────

    $hashLog = Join-Path $OutputPath 'report_integrity.txt'
    $hashContent = "IncidentCommander Report Integrity Hashes`n"
    $hashContent += "Generated: $(Get-Date -Format 'o')`n"
    $hashContent += "Case: $($SessionMetadata.CaseNumber)`n"
    $hashContent += "Analyst: $($SessionMetadata.Analyst)`n"
    $hashContent += "=" * 60 + "`n`n"

    foreach ($reportPath in $generatedReports) {
        try {
            $fileHash = Get-FileHash -Path $reportPath -Algorithm SHA256 -ErrorAction SilentlyContinue
            $hashContent += "SHA256  $($fileHash.Hash)  $(Split-Path $reportPath -Leaf)`n"
        } catch {
            $hashContent += "HASH_ERROR  N/A  $(Split-Path $reportPath -Leaf)`n"
        }
    }

    # Also hash all artifact files
    $hashContent += "`nARTIFACT HASHES:`n"
    $artifactDir = Join-Path $OutputPath 'artifacts'
    if (Test-Path $artifactDir) {
        Get-ChildItem $artifactDir -File | ForEach-Object {
            try {
                $h = Get-FileHash -Path $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
                $hashContent += "SHA256  $($h.Hash)  artifacts\$($_.Name)`n"
            } catch { }
        }
    }

    $hashContent | Out-File -FilePath $hashLog -Encoding UTF8
    Write-Verbose "[ForensicReport] Integrity hashes saved to $hashLog"

    return $generatedReports
}
