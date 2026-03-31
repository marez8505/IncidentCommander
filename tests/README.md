# IncidentCommander Tests

This directory contains the test suite for IncidentCommander. Tests are written to be compatible with both **Pester 5+** (the standard PowerShell test framework) and a **built-in zero-dependency runner** for environments where Pester is not installed.

---

## Running Tests

### Option 1: Built-In Runner (No Dependencies)

```powershell
# From the repository root
.\tests\Test-IncidentCommander.ps1 -RunBuiltIn
```

Expected output:
```
IncidentCommander Test Suite
==================================================
  Root: C:\...\IncidentCommander

  ► File Structure — Required Files Exist
    [PASS] Required file exists: IncidentCommander.ps1
    [PASS] Required file exists: modules\Get-SystemInfo.ps1
    ...

  ► Config Files — Valid JSON
    [PASS] Config 'suspicious_ports.json' is valid JSON
    [PASS] Config 'suspicious_ports.json' has required metadata field
    ...

  ═══════════════════════════════════════════════════════════
   TEST RESULTS SUMMARY
  ═══════════════════════════════════════════════════════════
   Total  : 47
   Passed : 47
   Failed : 0
   Skipped: 0
  ═══════════════════════════════════════════════════════════
```

### Option 2: Pester 5+

```powershell
# Install Pester (one-time, requires internet)
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -Force

# Run tests
Invoke-Pester .\tests\Test-IncidentCommander.ps1 -Output Detailed

# Run specific test block
Invoke-Pester .\tests\Test-IncidentCommander.ps1 -TagFilter "Detection"

# Run and generate NUnit-format results (for CI pipelines)
Invoke-Pester .\tests\Test-IncidentCommander.ps1 -OutputFormat NUnitXml -OutputFile .\tests\results.xml
```

---

## Test Categories

### File Structure Tests
Verifies all required files exist in their expected locations. This is the minimum validation — a failing file structure test means the repository checkout is incomplete.

### Config File Tests
Validates that JSON configuration files parse without errors and contain required fields. Config file corruption could cause silent failures in detection modules.

### Syntax Validation Tests
Parses each PowerShell module file using the PowerShell AST parser and checks for syntax errors. This validates scripts before running them, catching issues that would only manifest at runtime.

### Function Availability Tests
Dot-sources each module file and verifies the expected exported function is available. Ensures module loading works correctly.

### Parameter Validation Tests
Verifies that module functions accept the expected parameters. Breaking parameter changes would cause runtime failures in the orchestrator.

### Detection Logic Tests
Tests the heuristic detection patterns in isolation — verifies that known-bad inputs are correctly flagged and known-good inputs are not false-positively flagged. These tests do NOT require a running Windows environment.

**Tested patterns:**
- Encoded PowerShell command detection (`-enc`, `-EncodedCommand`)
- Execution from temp/AppData paths
- Process name masquerading (lsass → lsas, svchost → svch0st)
- Double-extension file detection (invoice.pdf.exe)
- Suspicious registry command patterns

### Output Structure Tests
Validates the expected PSCustomObject structure returned by modules, ensuring consistency across all modules for report generation.

### Documentation Tests
Verifies README.md completeness — presence of Installation, Usage, and MITRE ATT&CK sections.

---

## Adding Tests

Follow the pattern used in `Test-IncidentCommander.ps1`:

```powershell
Describe "Your Test Group" {
    It "Your specific test assertion" {
        # Arrange
        $value = "test"

        # Assert
        Should-NotBeNullOrEmpty $value
        Should-Match $value 'test'
    }
}
```

Available assertion helpers (built-in runner):
- `Should-Be $Expected $Actual`
- `Should-BeTrue $Value`
- `Should-BeFalse $Value`
- `Should-Exist $Path`
- `Should-Contain $Collection $Item`
- `Should-Match $String $Pattern`
- `Should-NotBeNullOrEmpty $Value`

For Pester, use the standard `Should -Be`, `Should -Exist`, etc. syntax.

---

## CI/CD Integration

### GitHub Actions

```yaml
name: IncidentCommander Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run IncidentCommander Tests
        shell: powershell
        run: |
          Set-ExecutionPolicy Bypass -Scope Process
          .\tests\Test-IncidentCommander.ps1 -RunBuiltIn
          if ($LASTEXITCODE -ne 0) { exit 1 }
```

The built-in runner returns exit code `0` (pass) or `1` (fail) for CI use.
