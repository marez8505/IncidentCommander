#Requires -Version 5.1
<#
.SYNOPSIS
    Captures network connections, DNS cache, ARP table, and identifies suspicious network activity.

.DESCRIPTION
    Get-NetworkAudit collects network-related forensic artifacts and applies detection logic
    to identify potential command-and-control (C2) communications, suspicious listening ports,
    and unusual network behavior.

    Network data is extremely volatile — established connections are lost when processes
    terminate or sockets close. This module captures the network state at collection time
    and cross-references active connections with process information to provide full
    attribution of each connection to its owning process.

    Detection capabilities:
    - Known C2/malware port detection (using suspicious_ports.json config)
    - Non-browser processes with external HTTP/HTTPS connections (possible C2 beaconing)
    - Processes listening on unusual or high-numbered ports (possible backdoor listeners)
    - DNS cache analysis for recently resolved malicious domains
    - Multiple simultaneous connections to the same external IP (potential beaconing/exfil)
    - SMB shares that should not exist
    - Network adapters with suspicious configurations

.PARAMETER OutputPath
    Directory where collected artifacts will be saved.

.OUTPUTS
    [PSCustomObject] with Data (network state) and Findings (suspicious connections/configs).
#>
function Get-NetworkAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $result = [PSCustomObject]@{
        ModuleName = 'NetworkAudit'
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
    # LOAD SUSPICIOUS PORTS CONFIG
    # ─────────────────────────────────────────────────────────────────────────

    $suspiciousPortsConfig = $null
    $highRiskPorts = @()
    $mediumRiskPorts = @()

    $configPath = Join-Path $PSScriptRoot '..\config\suspicious_ports.json'
    if (Test-Path $configPath) {
        try {
            $suspiciousPortsConfig = Get-Content $configPath -Raw | ConvertFrom-Json
            $highRiskPorts   = $suspiciousPortsConfig.high_risk.ports.port
            $mediumRiskPorts = $suspiciousPortsConfig.medium_risk.ports.port
        } catch {
            Write-Verbose "[NetworkAudit] Could not load suspicious_ports.json: $_"
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # ACTIVE TCP/UDP CONNECTIONS WITH PROCESS MAPPING
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[NetworkAudit] Collecting active network connections..."

    $tcpConnections = @()
    $udpListeners   = @()

    try {
        # Get-NetTCPConnection includes State, Local/Remote endpoints, and OwningProcess
        $rawTcp = Get-NetTCPConnection -ErrorAction Stop

        # Build PID-to-process name map for attribution
        $processByPid = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            $processByPid[$_.Id] = [PSCustomObject]@{
                Name = $_.ProcessName
                Path = try { $_.MainModule.FileName } catch { $null }
            }
        }

        foreach ($conn in $rawTcp) {
            $ownerProc = $processByPid[$conn.OwningProcess]
            $tcpObj = [PSCustomObject]@{
                Protocol       = 'TCP'
                LocalAddress   = $conn.LocalAddress
                LocalPort      = $conn.LocalPort
                RemoteAddress  = $conn.RemoteAddress
                RemotePort     = $conn.RemotePort
                State          = $conn.State.ToString()
                OwningPID      = $conn.OwningProcess
                OwningProcess  = if ($ownerProc) { $ownerProc.Name } else { 'Unknown' }
                OwningPath     = if ($ownerProc) { $ownerProc.Path } else { $null }
                IsExternal     = ($conn.RemoteAddress -notmatch '^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|::1|0\.0\.0\.0)')
                Timestamp      = (Get-Date).ToString('o')
            }
            $tcpConnections += $tcpObj
        }
    } catch {
        Write-Warning "[NetworkAudit] TCP connection enumeration failed: $_"
    }

    try {
        $rawUdp = Get-NetUDPEndpoint -ErrorAction Stop
        $processByPid2 = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $processByPid2[$_.Id] = $_.ProcessName }

        foreach ($ep in $rawUdp) {
            $udpListeners += [PSCustomObject]@{
                Protocol      = 'UDP'
                LocalAddress  = $ep.LocalAddress
                LocalPort     = $ep.LocalPort
                OwningPID     = $ep.OwningProcess
                OwningProcess = if ($processByPid2[$ep.OwningProcess]) { $processByPid2[$ep.OwningProcess] } else { 'Unknown' }
            }
        }
    } catch {
        Write-Verbose "[NetworkAudit] UDP endpoint enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # ANALYZE CONNECTIONS FOR SUSPICIOUS INDICATORS
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[NetworkAudit] Analyzing connections for suspicious indicators..."

    # Processes that legitimately make external HTTP/HTTPS connections
    $legitBrowsers = @('chrome', 'msedge', 'firefox', 'iexplore', 'opera', 'brave',
                        'MicrosoftEdge', 'svchost', 'OneDrive', 'MsMpEng', 'SearchApp',
                        'WaaSMedicAgent', 'wuauclt', 'TiWorker', 'SearchIndexer')

    $establishedExternal = @($tcpConnections | Where-Object {
        $_.State -eq 'Established' -and $_.IsExternal
    })

    # Check for C2 ports
    foreach ($conn in $tcpConnections) {
        if ($highRiskPorts -contains $conn.RemotePort -or $highRiskPorts -contains $conn.LocalPort) {
            $portInfo = $suspiciousPortsConfig.high_risk.ports | Where-Object { $_.port -eq $conn.RemotePort -or $_.port -eq $conn.LocalPort } | Select-Object -First 1
            Add-Finding `
                -Title "Connection to/from Known High-Risk Port: $($conn.LocalAddress):$($conn.LocalPort) → $($conn.RemoteAddress):$($conn.RemotePort)" `
                -Severity "High" `
                -Description "Process '$($conn.OwningProcess)' (PID: $($conn.OwningPID)) has an active connection on a port associated with malware or C2 frameworks. Port note: $($portInfo.note)" `
                -Recommendation "Immediately investigate this connection. Block the remote IP at the firewall. Isolate the system from the network if compromise is confirmed." `
                -MitreId "T1571"
        } elseif ($mediumRiskPorts -contains $conn.RemotePort -or $mediumRiskPorts -contains $conn.LocalPort) {
            $portInfo = $suspiciousPortsConfig.medium_risk.ports | Where-Object { $_.port -eq $conn.RemotePort -or $_.port -eq $conn.LocalPort } | Select-Object -First 1
            Add-Finding `
                -Title "Connection to/from Medium-Risk Port: $($conn.LocalAddress):$($conn.LocalPort) → $($conn.RemoteAddress):$($conn.RemotePort)" `
                -Severity "Medium" `
                -Description "Process '$($conn.OwningProcess)' (PID: $($conn.OwningPID)) has an active connection on a port that warrants investigation. Port note: $($portInfo.note)" `
                -Recommendation "Verify whether this connection is expected and authorized. Block if unauthorized." `
                -MitreId "T1571"
        }
    }

    # Non-browser external connections (possible C2 beaconing)
    $suspiciousExternal = @($establishedExternal | Where-Object {
        $_.OwningProcess.ToLower() -notin ($legitBrowsers | ForEach-Object { $_.ToLower() })
    })

    foreach ($conn in $suspiciousExternal) {
        # HTTP/HTTPS from non-browser is suspicious only for certain processes
        if ($conn.RemotePort -in @(80, 443, 8080, 8443)) {
            $suspiciousProcs = @('powershell', 'pwsh', 'cmd', 'wscript', 'cscript', 'mshta', 'regsvr32', 'rundll32', 'msiexec')
            if ($conn.OwningProcess.ToLower() -in $suspiciousProcs) {
                Add-Finding `
                    -Title "Scripting Engine Making HTTP(S) Connection: $($conn.OwningProcess)" `
                    -Severity "High" `
                    -Description "Process '$($conn.OwningProcess)' (PID: $($conn.OwningPID)) is making an HTTP(S) connection to $($conn.RemoteAddress):$($conn.RemotePort). Scripting engines (PowerShell, WScript, etc.) making network connections often indicate C2 communication or staged payload download." `
                    -Recommendation "Capture network traffic for this connection. Block the destination IP. Review process command line and parent process. Check PowerShell script block logs." `
                    -MitreId "T1071.001"
            }
        }
    }

    # Multiple connections to same external IP (beaconing pattern)
    $externalIpGroups = $establishedExternal | Group-Object RemoteAddress | Where-Object { $_.Count -ge 3 }
    foreach ($group in $externalIpGroups) {
        Add-Finding `
            -Title "Multiple Connections to Same External IP: $($group.Name) ($($group.Count) connections)" `
            -Severity "Medium" `
            -Description "There are $($group.Count) simultaneous established connections to external IP $($group.Name). This pattern can indicate C2 beaconing behavior, especially from non-browser processes." `
            -Recommendation "Investigate all connections to this IP. Check reputation on threat intelligence platforms (VirusTotal, AbuseIPDB). Consider blocking this IP at the perimeter." `
            -MitreId "T1071"
    }

    # Listening on unusual ports
    $listeningPorts = @($tcpConnections | Where-Object { $_.State -eq 'Listen' })
    foreach ($listener in $listeningPorts) {
        # Non-system processes listening on low ports (potential backdoor)
        if ($listener.LocalPort -lt 1024 -and
            $listener.OwningProcess.ToLower() -notin @('svchost', 'system', 'lsass', 'wininit', 'services', 'spoolsv')) {
            Add-Finding `
                -Title "Non-System Process Listening on Privileged Port: $($listener.OwningProcess) on :$($listener.LocalPort)" `
                -Severity "High" `
                -Description "Process '$($listener.OwningProcess)' (PID: $($listener.OwningPID)) is listening on port $($listener.LocalPort), which is a privileged port (0-1023) not normally owned by this process type. This could indicate a backdoor or service replacement." `
                -Recommendation "Verify if this service is authorized. Compare against known-good port assignments." `
                -MitreId "T1571"
        }

        # High ports listening (> 49151) often used by RATs and backdoors
        if ($listener.LocalPort -gt 49151) {
            if ($listener.OwningProcess.ToLower() -notin @('svchost', 'system', 'lsass')) {
                Add-Finding `
                    -Title "Process Listening on High Ephemeral Port: $($listener.OwningProcess) on :$($listener.LocalPort)" `
                    -Severity "Low" `
                    -Description "Process '$($listener.OwningProcess)' (PID: $($listener.OwningPID)) is listening on high port $($listener.LocalPort). While many legitimate applications use high ports, verify this is expected." `
                    -Recommendation "Correlate with known application behavior. Investigate if the process path is unusual."
            }
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # DNS CLIENT CACHE
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[NetworkAudit] Collecting DNS client cache..."

    $dnsCache = @()
    try {
        $dnsCache = Get-DnsClientCache -ErrorAction Stop |
            Select-Object Entry, RecordName, RecordType, Status, Section, TimeToLive, DataLength, Data

        # Flag DGA-like domain names (random character strings — common C2 domain pattern)
        $dgaDomains = $dnsCache | Where-Object {
            $name = $_.Entry -replace '\.[a-z]{2,6}$', ''  # strip TLD
            # DGA indicators: long random-looking labels, high consonant ratio
            if ($name.Length -gt 20) {
                $vowels = ($name.ToCharArray() | Where-Object { 'aeiou' -contains $_ }).Count
                $consonantRatio = 1 - ($vowels / [Math]::Max($name.Length, 1))
                $consonantRatio -gt 0.7
            } else { $false }
        }

        foreach ($dga in $dgaDomains) {
            Add-Finding `
                -Title "Possible DGA Domain in DNS Cache: $($dga.Entry)" `
                -Severity "Medium" `
                -Description "DNS cache contains a recently resolved domain '$($dga.Entry)' that appears algorithmically generated (Domain Generation Algorithm). DGA domains are a primary C2 evasion technique — malware generates random domain names to avoid blacklisting." `
                -Recommendation "Investigate all processes that may have resolved this domain. Check DNS request logs on your DNS server/firewall. Submit domain to VirusTotal and threat intel platforms." `
                -MitreId "T1568.002"
        }

    } catch {
        Write-Verbose "[NetworkAudit] DNS cache enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # ARP TABLE
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[NetworkAudit] Collecting ARP table..."

    $arpTable = @()
    try {
        $arpTable = Get-NetNeighbor -ErrorAction SilentlyContinue |
            Select-Object ifIndex, IPAddress, LinkLayerAddress, State |
            Sort-Object IPAddress
    } catch {
        Write-Verbose "[NetworkAudit] ARP table enumeration via Get-NetNeighbor failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # NETWORK ADAPTER CONFIGURATION
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[NetworkAudit] Collecting network adapter configuration..."

    $adapters = @()
    try {
        $adapters = Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{
                InterfaceAlias   = $_.InterfaceAlias
                InterfaceIndex   = $_.InterfaceIndex
                Description      = $_.InterfaceDescription
                IPv4Address      = ($_.IPv4Address | Select-Object -ExpandProperty IPAddress -ErrorAction SilentlyContinue) -join ', '
                IPv6Address      = ($_.IPv6Address | Select-Object -ExpandProperty IPAddress -ErrorAction SilentlyContinue) -join ', '
                DefaultGateway   = ($_.IPv4DefaultGateway | Select-Object -ExpandProperty NextHop -ErrorAction SilentlyContinue) -join ', '
                DNSServers       = ($_.DNSServer | Select-Object -ExpandProperty ServerAddresses -ErrorAction SilentlyContinue) -join ', '
            }
        }

        # Check for unauthorized/unexpected DNS server changes (common attacker technique)
        $suspiciousDNS = @('8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '208.67.222.222')
        foreach ($adapter in $adapters) {
            if ($adapter.DNSServers) {
                $dnsServers = $adapter.DNSServers -split ',\s*'
                foreach ($dns in $dnsServers) {
                    # Specific IPs are not necessarily bad, but changes from corporate DNS can indicate tampering
                    # This heuristic flags if ONLY public DNS is configured (could mean corporate DNS was removed)
                    if ($dnsServers.Count -eq 1 -and $suspiciousDNS -contains $dns.Trim()) {
                        Add-Finding `
                            -Title "Adapter '$($adapter.InterfaceAlias)' Uses Only Public DNS: $dns" `
                            -Severity "Low" `
                            -Description "Network adapter is configured with only a single public DNS server ($dns). In corporate environments, DNS should point to internal servers. DNS hijacking can redirect traffic and enable man-in-the-middle attacks." `
                            -Recommendation "Verify whether this is the expected DNS configuration for this network. Check if DNS settings were recently changed." `
                            -MitreId "T1565.002"
                    }
                }
            }
        }
    } catch {
        Write-Verbose "[NetworkAudit] Adapter configuration collection failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # NETWORK SHARES (SMB)
    # ─────────────────────────────────────────────────────────────────────────

    Write-Verbose "[NetworkAudit] Enumerating network shares..."

    $shares = @()
    try {
        $shares = Get-SmbShare -ErrorAction Stop |
            Select-Object Name, Path, Description, ShareType, CurrentUsers, EncryptData, FolderEnumerationMode

        # Flag non-default shares — attacker may have created shares for lateral movement/exfil
        $defaultAdminShares = @('ADMIN$', 'C$', 'D$', 'E$', 'F$', 'IPC$', 'print$', 'NETLOGON', 'SYSVOL')
        $nonDefaultShares = @($shares | Where-Object { $_.Name -notin $defaultAdminShares })

        foreach ($share in $nonDefaultShares) {
            Add-Finding `
                -Title "Non-Default SMB Share Found: $($share.Name)" `
                -Severity "Medium" `
                -Description "Non-default network share '$($share.Name)' (Path: $($share.Path)) exists on this system. Attackers create SMB shares to facilitate lateral movement, data staging, or exfiltration via SMB." `
                -Recommendation "Verify this share is authorized. Review share permissions and access logs. If unauthorized, remove immediately." `
                -MitreId "T1021.002"
        }
    } catch {
        Write-Verbose "[NetworkAudit] SMB share enumeration failed: $_"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE RESULTS
    # ─────────────────────────────────────────────────────────────────────────

    $result.Data = @{
        TCPConnections     = $tcpConnections
        UDPListeners       = $udpListeners
        DNSCache           = $dnsCache
        ARPTable           = $arpTable
        NetworkAdapters    = $adapters
        NetworkShares      = $shares
        EstablishedExternal = $establishedExternal
    }

    # Export key data to CSV
    $tcpConnections | Export-Csv -Path (Join-Path $OutputPath 'artifacts\network_connections.csv') -NoTypeInformation -Encoding UTF8
    $dnsCache       | Export-Csv -Path (Join-Path $OutputPath 'artifacts\dns_cache.csv')          -NoTypeInformation -Encoding UTF8
    $shares         | Export-Csv -Path (Join-Path $OutputPath 'artifacts\smb_shares.csv')         -NoTypeInformation -Encoding UTF8

    $result.Status = 'Completed'
    Write-Verbose "[NetworkAudit] Collection complete. $($tcpConnections.Count) TCP, $($udpListeners.Count) UDP, $($dnsCache.Count) DNS records. $($result.Findings.Count) findings."
    return $result
}
