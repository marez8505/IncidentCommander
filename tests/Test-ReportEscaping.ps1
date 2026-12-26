param()

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$modulePath = Join-Path $root 'modules\New-ForensicReport.ps1'
. $modulePath

$out = Join-Path $env:TEMP ("ICReportEscaping_" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $out -Force | Out-Null

$session = @{
    TargetHost      = 'HOST01'
    CaseNumber      = 'CASE<img src=x onerror=alert(2)>'
    Analyst         = 'ANALYST<script>alert(3)</script>'
    Version         = '1.0.0'
    CollectionStart = (Get-Date).ToString('o')
    IsAdministrator = $true
    PSVersion       = $PSVersionTable.PSVersion.ToString()
    ModulesRun      = @('SystemInfo')
}

$findings = @(@{
    Title           = 'T<script>alert(4)</script>'
    Severity        = 'High'
    Description     = 'D<script>alert(5)</script>'
    Recommendation  = 'R<script>alert(6)</script>'
    Module          = 'MOD<script>alert(7)</script>'
    MitreId         = "T1059.001' onmouseover='alert(8)"
    Timestamp       = (Get-Date)
})

New-ForensicReport -OutputPath $out -CollectionData @{} -Findings $findings -SessionMetadata $session -Format HTML | Out-Null

$htmlPath = (Get-ChildItem $out -Filter *.html | Select-Object -First 1).FullName
$content = Get-Content $htmlPath -Raw

$payloads = @(
    '<img src=x onerror=alert(2)>',
    '<script>alert(3)</script>',
    '<script>alert(4)</script>',
    '<script>alert(5)</script>',
    '<script>alert(6)</script>',
    '<script>alert(7)</script>'
)
$failures = @($payloads | Where-Object { $content.Contains($_) })

if ($failures.Count -gt 0) {
    Write-Host "FAIL: unescaped report payloads: $($failures -join '; ')" -ForegroundColor Red
    Remove-Item $out -Recurse -Force
    exit 1
}

Write-Host 'PASS: all report payloads escaped' -ForegroundColor Green
Remove-Item $out -Recurse -Force
exit 0