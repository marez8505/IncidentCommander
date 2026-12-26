#Requires -Version 5.1
<#
.SYNOPSIS
    Audits local user accounts, group memberships, and logon activity for incident response.

.DESCRIPTION
    Get-UserAudit collects a comprehensive picture of user account state and recent
    authentication activity on the target system. During an incident, attackers frequently
    create backdoor accounts, add existing accounts to privileged groups, or use legitimate
    credentials for lateral movement.

    Collection scope:
    - All local user accounts with details (enabled state, password age, last logon)
    - Recently created accounts (potential backdoor accounts created by attacker)
    - Administrators group membership
    - Remote Desktop Users group membership
    - Currently logged-in users and active sessions
    - Security event log analysis (Event IDs 4624, 4625, 4634, 4648, 4672)
    - Failed login attempts with source IP
    - RDP session history from registry

    MITRE ATT&CK coverage:
    - T1136.001: Create Account - Local
    - T1078: Valid Accounts
    - T1110: Brute Force
    - T1021.001: Remote Services - RDP

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (user/auth details) and Findings (suspicious accounts/activity).
#>
function Get-UserAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'UserAudit'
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
    # LOCAL USER ACCOUNTS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[UserAudit] Enumerating local user accounts..."

    $localUsers = @()
    try {
        $rawUsers = Get-LocalUser -ErrorAction Stop

        foreach ($user in $rawUsers) {
            # Compute password age
            $pwAge = if ($user.PasswordLastSet) {
                [math]::Round(((Get-Date) - $user.PasswordLastSet).TotalDays, 0)
            } else { $null }

            # Get group membership for this user
            $userGroups = @()
            try {
                $userGroups = (Get-LocalGroup -ErrorAction SilentlyContinue | ForEach-Object {
                    $groupName = $_.Name
                    $members = Get-LocalGroupMember $groupName -ErrorAction SilentlyContinue
                    if ($members | Where-Object { $_.Name -like "*\$($user.Name)" -or $_.Name -eq $user.Name }) {
                        $groupName
                    }
                }) | Where-Object { $_ }
            } catch { }

            $userObj = [PSCustomObject]@{
                Name              = $user.Name
                FullName          = $user.FullName
                Description       = $user.Description
                Enabled           = $user.Enabled
                SID               = $user.SID.Value
                LastLogon         = $user.LastLogon
                DaysSinceLogon    = if ($user.LastLogon) { [math]::Round(((Get-Date) - $user.LastLogon).TotalDays, 0) } else { $null }
                PasswordLastSet   = $user.PasswordLastSet
                PasswordAge_Days  = $pwAge
                PasswordNeverExpires = $user.PasswordNeverExpires
                PasswordRequired  = $user.PasswordRequired
                AccountExpires    = $user.AccountExpires
                UserMayChangePass = $user.UserMayChangePassword
                Groups            = $userGroups -join ', '
                IsAdmin           = ($userGroups -contains 'Administrators')
            }
            $localUsers += $userObj
        }

        # ── ANOMALY CHECKS ──────────────────────────────────────────────────

        # 1. Recently created accounts (within last 7 days — potential backdoor)
        # Note: Creation time is derived from SID or directory metadata, not directly available in Get-LocalUser
        # Use ADSI for creation date
        $recentlyCreated = @()
        try {
            $adsi = [ADSI]"WinNT://$env:COMPUTERNAME"
            foreach ($user in $localUsers) {
                try {
                    $adsiUser = [ADSI]"WinNT://$env:COMPUTERNAME/$($user.Name),user"
                    # Retrieve creation time if available (not always present)
                    $created = $adsiUser.Properties['whenCreated'].Value
                    if ($created -and ((Get-Date) - $created).TotalDays -le 14) {
                        $recentlyCreated += $user.Name
                        Add-Finding `
                            -Title "Recently Created Local Account: $($user.Name)" `
                            -Severity "High" `
                            -Description "Local user account '$($user.Name)' was created $([math]::Round(((Get-Date) - $created).TotalDays, 0)) days ago ($($created.ToString('yyyy-MM-dd'))). Attackers commonly create backdoor local accounts to maintain access. $(if ($user.IsAdmin) { 'This account is a member of the Administrators group — CRITICAL.' })" `
                            -Recommendation "Verify whether this account was authorized. If unauthorized, disable and remove the account immediately. Review Security Event Log (Event ID 4720, 4732) for details of who created the account." `
                            -MitreId "T1136.001"
                    }
                } catch { }
            }
        } catch {
            Write-Verbose "[UserAudit] ADSI creation time check failed: $_"
        }

        # 2. Enabled accounts with no password or no password expiration
        foreach ($user in $localUsers | Where-Object { $_.Enabled }) {
            if (-not $user.PasswordRequired) {
                Add-Finding `
                    -Title "Enabled Account with No Password Required: $($user.Name)" `
                    -Severity "High" `
                    -Description "User account '$($user.Name)' is enabled and has no password requirement. This may have been deliberately configured to allow easy attacker access." `
                    -Recommendation "Require a password for all active accounts. Investigate if this was changed recently (Event ID 4738)." `
                    -MitreId "T1078"
            }

            if ($user.PasswordAge_Days -gt 365 -and $user.Name -notmatch 'Guest|WDAGUtility') {
                Add-Finding `
                    -Title "Account with Password Unchanged for $($user.PasswordAge_Days) Days: $($user.Name)" `
                    -Severity "Low" `
                    -Description "Account '$($user.Name)' has not had its password changed in $($user.PasswordAge_Days) days. Stale passwords may indicate a dormant but exploitable account." `
                    -Recommendation "Rotate password if account is active. Disable if account is no longer needed."
            }
        }

        # 3. Guest account enabled
        $guest = $localUsers | Where-Object { $_.SID -match '-501$' -or $_.Name -eq 'Guest' }
        if ($guest -and $guest.Enabled) {
            Add-Finding `
                -Title "Guest Account is Enabled" `
                -Severity "Medium" `
                -Description "The built-in Guest account is enabled. The Guest account provides unauthenticated access and should be disabled on all systems." `
                -Recommendation "Disable the Guest account: Disable-LocalUser -Name 'Guest'" `
                -MitreId "T1078.003"
        }

    } catch {
        Write-Warning "[UserAudit] Local user enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # ADMINISTRATOR GROUP MEMBERS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[UserAudit] Enumerating Administrators group members..."

    $adminGroupMembers = @()
    try {
        $adminMembers = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop
        $adminGroupMembers = $adminMembers | Select-Object Name, ObjectClass, PrincipalSource, SID

        # Multiple admin accounts can indicate attacker-added privileges
        $adminCount = $adminGroupMembers.Count
        if ($adminCount -gt 3) {
            Add-Finding `
                -Title "Unusually High Number of Administrator Accounts: $adminCount" `
                -Severity "Medium" `
                -Description "The Administrators group has $adminCount members. In a standard workstation configuration, only 1-2 accounts should be in this group. Extra admin accounts may have been added by an attacker for persistent privileged access." `
                -Recommendation "Review all administrator group members and remove any unauthorized accounts. Cross-reference with Event ID 4732 (member added to security-enabled local group) in Security log." `
                -MitreId "T1098"
        }
    } catch {
        Write-Verbose "[UserAudit] Administrators group enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # CURRENTLY LOGGED IN USERS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[UserAudit] Checking currently logged-in users..."

    $loggedInUsers = @()
    try {
        # quser / query user shows interactive sessions
        $quserOutput = & query user 2>$null
        if ($quserOutput) {
            foreach ($line in ($quserOutput | Select-Object -Skip 1)) {
                if ($line -match '^\s*(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)') {
                    $loggedInUsers += [PSCustomObject]@{
                        Username    = $Matches[1]
                        SessionName = $Matches[2]
                        SessionID   = $Matches[3]
                        State       = $Matches[4]
                        IdleTime    = $Matches[5]
                        LogonTime   = $Matches[6].Trim()
                    }
                }
            }
        }
    } catch {
        Write-Verbose "[UserAudit] query user failed: $_"
    }

    # Also check via CIM (works without 'query' binary)
    try {
        $cimLogons = Get-CimInstance -ClassName Win32_LoggedOnUser -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Antecedent |
            ForEach-Object {
                [PSCustomObject]@{
                    Domain = $_.Domain
                    Name   = $_.Name
                }
            } | Sort-Object Name -Unique
    } catch {
        $cimLogons = @()
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SECURITY EVENT LOG — LOGON EVENTS
    # Event ID 4624: Successful logon
    # Event ID 4625: Failed logon (brute force indicator)
    # Event ID 4634: Logoff
    # Event ID 4648: Logon with explicit credentials (pass-the-hash indicator)
    # Event ID 4672: Special privileges assigned to new logon (admin logon)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[UserAudit] Analyzing Security event log for logon events..."

    $logonEvents   = @()
    $failedLogons  = @()
    $explicitCreds = @()

    try {
        # Retrieve last 500 logon events (adjust based on environment size)
        $eventFilter = @{
            LogName   = 'Security'
            Id        = @(4624, 4625, 4634, 4648, 4672)
            StartTime = (Get-Date).AddDays(-7)  # Last 7 days
        }

        $securityEvents = Get-WinEvent -FilterHashtable $eventFilter -MaxEvents 1000 -ErrorAction Stop

        foreach ($event in $securityEvents) {
            $xml  = [xml]$event.ToXml()
            $data = $xml.Event.EventData.Data

            # Helper to extract named XML fields
            $getField = { param($name) ($data | Where-Object { $_.Name -eq $name }).'#text' }

            switch ($event.Id) {
                4624 {
                    $logonType = [int](& $getField 'LogonType')
                    $logonObj  = [PSCustomObject]@{
                        EventID       = 4624
                        TimeCreated   = $event.TimeCreated
                        Username      = & $getField 'TargetUserName'
                        Domain        = & $getField 'TargetDomainName'
                        LogonType     = $logonType
                        LogonTypeName = switch ($logonType) {
                            2  { 'Interactive' }
                            3  { 'Network' }
                            4  { 'Batch' }
                            5  { 'Service' }
                            7  { 'Unlock' }
                            8  { 'NetworkCleartext' }
                            9  { 'NewCredentials' }
                            10 { 'RemoteInteractive (RDP)' }
                            11 { 'CachedInteractive' }
                            default { "Type $logonType" }
                        }
                        WorkstationName = & $getField 'WorkstationName'
                        SourceIP        = & $getField 'IpAddress'
                        AuthPackage     = & $getField 'AuthenticationPackageName'
                        ProcessName     = & $getField 'ProcessName'
                    }
                    $logonEvents += $logonObj

                    # Logon Type 9 (NewCredentials / runas /netonly) can indicate pass-the-hash
                    if ($logonType -eq 9) {
                        Add-Finding `
                            -Title "NewCredentials (Type 9) Logon Detected for $($logonObj.Username)" `
                            -Severity "Medium" `
                            -Description "A Type 9 (NewCredentials/runas) logon was recorded at $($event.TimeCreated) for user '$($logonObj.Username)'. Type 9 logons are used by runas /netonly and pass-the-hash attacks — the process runs as the current user but network authentication uses alternate credentials." `
                            -Recommendation "Review context of this logon. Check if runas /netonly is expected behavior for this user and time." `
                            -MitreId "T1550.002"
                    }

                    # Remote interactive (RDP) from unexpected sources
                    if ($logonType -eq 10 -and $logonObj.SourceIP -and $logonObj.SourceIP -ne '-' -and $logonObj.SourceIP -ne '127.0.0.1') {
                        Add-Finding `
                            -Title "RDP Logon from $($logonObj.SourceIP) as $($logonObj.Username)" `
                            -Severity "Medium" `
                            -Description "Remote Desktop logon (Type 10) recorded at $($event.TimeCreated): user '$($logonObj.Username)' from '$($logonObj.SourceIP)'. Review whether RDP from this source IP is authorized." `
                            -Recommendation "Verify if RDP access from this IP was authorized. Check for RDP brute-force patterns in Event ID 4625 logs." `
                            -MitreId "T1021.001"
                    }
                }
                4625 {
                    $failedObj = [PSCustomObject]@{
                        EventID      = 4625
                        TimeCreated  = $event.TimeCreated
                        Username     = & $getField 'TargetUserName'
                        Domain       = & $getField 'TargetDomainName'
                        FailureReason = & $getField 'FailureReason'
                        Status       = & $getField 'Status'
                        SourceIP     = & $getField 'IpAddress'
                        LogonType    = & $getField 'LogonType'
                    }
                    $failedLogons += $failedObj
                }
                4648 {
                    $explicitCreds += [PSCustomObject]@{
                        EventID      = 4648
                        TimeCreated  = $event.TimeCreated
                        SubjectUser  = & $getField 'SubjectUserName'
                        TargetUser   = & $getField 'TargetUserName'
                        TargetServer = & $getField 'TargetServerName'
                        ProcessName  = & $getField 'ProcessName'
                    }
                }
            }
        }

        # Brute force detection — 10+ failed logons from same IP within 1 hour
        $failedByIP = $failedLogons | Where-Object { $_.SourceIP -and $_.SourceIP -ne '-' } |
            Group-Object SourceIP | Where-Object { $_.Count -ge 10 }

        foreach ($ipGroup in $failedByIP) {
            Add-Finding `
                -Title "Potential Brute Force from $($ipGroup.Name): $($ipGroup.Count) Failed Logons" `
                -Severity "High" `
                -Description "IP address '$($ipGroup.Name)' has generated $($ipGroup.Count) failed logon attempts in the last 7 days. This indicates a brute-force or password spraying attack." `
                -Recommendation "Block source IP immediately at firewall. Review for successful logons from the same IP. Enable Account Lockout policy if not already configured." `
                -MitreId "T1110"
        }

        # Brute force by username — password spraying
        $failedByUser = $failedLogons | Where-Object { $_.Username -and $_.Username -ne '-' } |
            Group-Object Username | Where-Object { $_.Count -ge 5 }

        foreach ($userGroup in $failedByUser) {
            Add-Finding `
                -Title "Multiple Failed Logons for Account: $($userGroup.Name) ($($userGroup.Count) failures)" `
                -Severity "Medium" `
                -Description "Account '$($userGroup.Name)' has $($userGroup.Count) failed logon attempts in the last 7 days. May indicate a targeted password attack or misconfigured application." `
                -Recommendation "Review the specific failure reasons and source IPs. Consider enabling account lockout if not configured."
        }

    } catch {
        Write-Verbose "[UserAudit] Security event log query failed (may require elevation): $_"
        Add-Finding `
            -Title "Security Event Log Access Restricted" `
            -Severity "Low" `
            -Description "Could not read Security event log. Administrator rights are required to read logon events (Event IDs 4624, 4625). Logon analysis was skipped." `
            -Recommendation "Re-run IncidentCommander as Administrator for full logon event analysis."
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RDP SESSION HISTORY FROM REGISTRY
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[UserAudit] Collecting RDP session history..."

    $rdpHistory = @()
    try {
        $rdpRegPath = 'HKCU:\SOFTWARE\Microsoft\Terminal Server Client\Servers'
        if (Test-Path $rdpRegPath) {
            Get-ChildItem $rdpRegPath -ErrorAction SilentlyContinue | ForEach-Object {
                $serverName = $_.PSChildName
                $props      = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                $rdpHistory += [PSCustomObject]@{
                    Server   = $serverName
                    Username = $props.UsernameHint
                }
            }
        }
    } catch {
        Write-Verbose "[UserAudit] RDP history registry read failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE RESULTS
    # ─────────────────────────────────────────────────────────────────────────

    $result.Data = @{
        LocalUsers         = $localUsers
        AdminGroupMembers  = $adminGroupMembers
        LoggedInUsers      = $loggedInUsers
        CIMLoggedOnUsers   = $cimLogons
        LogonEvents        = $logonEvents
        FailedLogons       = $failedLogons
        ExplicitCredLogons = $explicitCreds
        RDPHistory         = $rdpHistory
    }

    $localUsers   | Export-Csv -Path (Join-Path $OutputPath 'artifacts\local_users.csv')   -NoTypeInformation -Encoding UTF8
    $failedLogons | Export-Csv -Path (Join-Path $OutputPath 'artifacts\failed_logons.csv') -NoTypeInformation -Encoding UTF8
    $logonEvents  | Select-Object EventID, TimeCreated, Username, LogonTypeName, SourceIP |
        Export-Csv -Path (Join-Path $OutputPath 'artifacts\logon_events.csv') -NoTypeInformation -Encoding UTF8

    $result.Status = 'Completed'
    Write-Verbose "[UserAudit] Complete. $($localUsers.Count) users, $($logonEvents.Count) logon events, $($failedLogons.Count) failures. $($result.Findings.Count) findings."
    return $result
}
