# netdiag.ps1 - Cross-Platform Client Network Diagnostic Suite (Windows 10/11)
# PowerShell 5.1+ compatible, strictly read-only, dependency-free (OS built-ins only).
#
# Exit Codes:
#   0  - Healthy (core connectivity works; [WARN] allowed)
#   1  - L1/L2 / Wi-Fi / Gateway failure
#   2  - WAN / Routing failure
#   3  - DNS failure
#   4  - Proxy / VPN / L7 / Captive Portal failure
#   64 - Usage or unreadable --config error

$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Built-in Defaults & State
# ---------------------------------------------------------------------------
$DefaultTargetIps    = '1.1.1.1,9.9.9.9'
$DefaultDnsServers   = '1.1.1.1,8.8.8.8'
$DefaultTestUrl      = 'https://example.com'
$DefaultCaptiveUrl   = 'http://captive.apple.com/hotspot-detect.html'
$DefaultProbeTimeout = 3
$DefaultRedact       = $true

$script:TargetIps    = $DefaultTargetIps
$script:DnsServers   = $DefaultDnsServers
$script:TestUrl      = $DefaultTestUrl
$script:CaptiveUrl   = $DefaultCaptiveUrl
$script:ProbeTimeout = $DefaultProbeTimeout
$script:RedactSecrets = $DefaultRedact
$script:OutPath      = ''
$script:Quiet        = $false

# CLI override trackers
$script:CliConfig     = ''
$script:CliConfigSet  = $false
$script:CliTargetIps  = ''
$script:CliTargetIpsSet = $false
$script:CliDnsServers = ''
$script:CliDnsServersSet = $false
$script:CliTestUrl    = ''
$script:CliTestUrlSet = $false
$script:CliCaptiveUrl = ''
$script:CliCaptiveUrlSet = $false
$script:CliTimeout    = ''
$script:CliTimeoutSet = $false
$script:CliNoRedact   = $false
$script:CliOutPath    = ''
$script:CliOutPathSet = $false

# Runtime & Cross-Stage State
$script:HostName      = $env:COMPUTERNAME
$script:OsVersion     = 'Windows'
$script:IsAdmin       = $false
$script:PrivLabel     = 'Standard User'
$script:RunTimestamp  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
$script:ExitCode      = 0
$script:DiagLine1     = ''
$script:DiagLine2     = ''

$script:ToolNet       = 'none'
$script:ToolWifi      = 'none'
$script:ToolPing      = 'none'
$script:ToolTcp       = 'TcpClient'
$script:ToolDns       = 'none'
$script:ToolHttp      = 'none'

$script:DefaultGw     = ''
$script:DefaultIfIndex = -1
$script:DefaultIfAlias = ''
$script:PrimaryIp     = ''
$script:HasActiveNic  = $false
$script:HasValidIp    = $false
$script:HasApipaOnly  = $false
$script:HasWifi       = $false
$script:WifiAdapter   = $null
$script:WifiSsid      = ''
$script:HasVpn        = $false
$script:VpnDetail     = ''
$script:HasProxy      = $false
$script:ProxyDetail   = ''
$script:EnvProxyUrl   = ''
$script:WinInetProxy  = ''

$script:SummaryRows   = New-Object 'System.Collections.Generic.List[string]'
$script:RawBuilder    = New-Object 'System.Text.StringBuilder'

# ---------------------------------------------------------------------------
# Usage, Output, & Redaction Helpers
# ---------------------------------------------------------------------------
function Show-Usage {
    @"
Usage: netdiag.cmd [OPTIONS]
   or: powershell.exe -NoProfile -ExecutionPolicy Bypass -File netdiag.ps1 [OPTIONS]

Read-only client network diagnostic suite for Windows 10 and Windows 11.
Precedence: CLI Flags > Config File > Built-in Defaults.

Options:
  --config <path>       Flat KEY=VALUE config file (default: .\netdiag.conf if present)
  --ip <csv>            External IPs for L3/L4 probes (default: 1.1.1.1,9.9.9.9)
  --dns <csv>           Direct upstream DNS servers (default: 1.1.1.1,8.8.8.8)
  --url <url>           Target HTTPS URL for L7/TLS checks (default: https://example.com)
  --captive-url <url>   Plaintext HTTP captive portal canary URL
  --timeout <sec>       Per-probe timeout in seconds (default: 3)
  --no-redact           Disable redaction of proxy credentials and Wi-Fi SSIDs
  --out <path>          Output report path (default: .\netdiag_YYYYMMDD_HHMMSS.txt)
  --quiet               Suppress progress output; print only summary and diagnosis
  -h, --help            Show this help message and exit 0

Exit Codes:
  0  Healthy (warnings allowed)
  1  L1/L2 / Wi-Fi / Gateway failure
  2  WAN / Routing failure
  3  DNS failure
  4  Proxy / VPN / Captive Portal / HTTPS failure
  64 Usage or unreadable --config error
"@ | Write-Output
}

function Test-LaunchedByDoubleClick {
    if ($script:Quiet) { return $false }
    try {
        if (-not [Environment]::UserInteractive) { return $false }
        if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { return $false }
    }
    catch {
        return $false
    }

    try {
        $me = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $PID" -ErrorAction Stop
        if ($null -eq $me -or $null -eq $me.ParentProcessId) { return $false }

        $parent = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($me.ParentProcessId)" -ErrorAction Stop
        if ($null -eq $parent -or $parent.Name -ine 'cmd.exe') { return $false }

        $cmdLine = [string]$parent.CommandLine
        # Interactive cmd.exe sessions have no /c; double-click launches cmd.exe /c ""...netdiag.cmd" "
        if ($cmdLine -notmatch '(?i)(?:^|\s)/c\s') { return $false }

        # ShellExecute double-double-quote pattern (Explorer, UAC Run-as-Admin, 3rd-party file managers)
        if ($cmdLine -match '(?i)/c\s+""[^"]*\.(?:cmd|bat)"') {
            return $true
        }

        if ($null -ne $parent.ParentProcessId) {
            $grandParent = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($parent.ParentProcessId)" -ErrorAction SilentlyContinue
            if ($null -ne $grandParent -and $grandParent.Name -ieq 'explorer.exe') {
                return $true
            }
        }
    }
    catch {
        return $false
    }
    return $false
}

function Wait-IfDoubleClicked {
    if (-not (Test-LaunchedByDoubleClick)) { return }
    [Console]::Out.WriteLine('')
    [Console]::Out.Write('Press any key to close this window...')
    try {
        [void][Console]::ReadKey($true)
        [Console]::Out.WriteLine('')
    }
    catch {
        try {
            [Console]::Out.WriteLine('')
            [Console]::Out.Write('Press Enter to close this window...')
            [void][Console]::ReadLine()
        }
        catch {}
    }
}

function Write-UsageError {
    param([string]$Message)
    [Console]::Error.WriteLine("Error: $Message")
    [Console]::Error.WriteLine('Run "netdiag.cmd --help" for usage.')
    Wait-IfDoubleClicked
    exit 64
}

function Write-ProgressMsg {
    param([string]$Message)
    if (-not $script:Quiet) {
        [Console]::Error.WriteLine("[*] $Message")
    }
}

function Format-MaskedSsid {
    param([string]$Ssid)
    if ([string]::IsNullOrEmpty($Ssid)) { return '' }
    if (-not $script:RedactSecrets) { return $Ssid }
    $trimmed = $Ssid.Trim()
    if ($trimmed.Length -gt 3) {
        return ($trimmed.Substring(0, 3) + '*** [REDACTED]')
    }
    return ($trimmed.Substring(0, 1) + '*** [REDACTED]')
}

function Invoke-RedactText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text) -or (-not $script:RedactSecrets)) {
        return $Text
    }
    # 1. Redact scheme://user:pass@host -> scheme://[REDACTED]@host
    $out = [regex]::Replace($Text, '([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@', '$1[REDACTED]@')

    # 2. Redact Wi-Fi SSID and Profile lines in netsh wlan output (handles multiline)
    $lines = $out -split "`r?`n"
    for ($idx = 0; $idx -lt $lines.Length; $idx++) {
        $line = $lines[$idx]
        if ($line -match '^(\s*(?:SSID|Profile|Profil)\s*:\s*)(.+)$') {
            $prefix = $Matches[1]
            $val = $Matches[2].Trim()
            if ($val.Length -gt 0 -and $val -ne '--') {
                $lines[$idx] = $prefix + (Format-MaskedSsid $val)
            }
        }
        elseif ($line -match '^(\s*(?:ProxyPassword|Password)\s*:\s*)(.+)$') {
            $lines[$idx] = $Matches[1] + '[REDACTED]'
        }
    }
    return ($lines -join [Environment]::NewLine)
}

function Format-TruncDetail {
    param([string]$Detail)
    if ($null -eq $Detail) { return '' }
    $clean = ($Detail -replace '[\r\n\t]+', ' ').Trim()
    if ($clean.Length -gt 38) {
        return ($clean.Substring(0, 35) + '...')
    }
    return $clean
}

function Add-SummaryRow {
    param(
        [string]$Stage,
        [string]$Check,
        [string]$Status,
        [string]$Detail
    )
    $redacted = Invoke-RedactText $Detail
    $short = Format-TruncDetail $redacted
    $line = '{0,-7} {1,-25} {2,-6}  {3}' -f $Stage, $Check, $Status, $short
    $script:SummaryRows.Add($line) | Out-Null
}

function Add-SectionHeader {
    param([string]$Title)
    $script:RawBuilder.AppendLine('') | Out-Null
    $script:RawBuilder.AppendLine("=== $Title ===") | Out-Null
}

function Add-RawText {
    param([string]$Text)
    if ($null -eq $Text) { return }
    $redacted = Invoke-RedactText $Text
    $script:RawBuilder.AppendLine($redacted) | Out-Null
}

function Get-UrlHost {
    param([string]$Url)
    try {
        $uri = New-Object System.Uri($Url)
        return $uri.Host
    }
    catch {
        $s = $Url -replace '^[A-Za-z][A-Za-z0-9+.-]*://', ''
        $s = ($s -split '[/?#]')[0]
        if ($s -match '@') { $s = ($s -split '@')[-1] }
        if ($s -match '^\[([^\]]+)\]') { return $Matches[1] }
        return ($s -split ':')[0]
    }
}

function Test-IsIpLiteral {
    param([string]$HostStr)
    $parsedIp = $null
    return [System.Net.IPAddress]::TryParse($HostStr, [ref]$parsedIp)
}

# ---------------------------------------------------------------------------
# CLI Argument & Config File Parsing
# ---------------------------------------------------------------------------
function Parse-CliArgs {
    param([object[]]$RawArgs)
    $i = 0
    while ($i -lt $RawArgs.Count) {
        $arg = [string]$RawArgs[$i]
        $key = $arg
        $inlineVal = $null
        if ($arg -match '^(--[^=]+)=(.*)$') {
            $key = $Matches[1]
            $inlineVal = $Matches[2]
        }

        switch ($key) {
            '-h' { Show-Usage; exit 0 }
            '--help' { Show-Usage; exit 0 }
            '--config' {
                if ($null -ne $inlineVal) { $script:CliConfig = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliConfig = [string]$RawArgs[$i] }
                else { Write-UsageError '--config requires a file path' }
                $script:CliConfigSet = $true
            }
            '--ip' {
                if ($null -ne $inlineVal) { $script:CliTargetIps = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliTargetIps = [string]$RawArgs[$i] }
                else { Write-UsageError '--ip requires a comma-separated IP list' }
                $script:CliTargetIpsSet = $true
            }
            '--dns' {
                if ($null -ne $inlineVal) { $script:CliDnsServers = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliDnsServers = [string]$RawArgs[$i] }
                else { Write-UsageError '--dns requires a comma-separated DNS list' }
                $script:CliDnsServersSet = $true
            }
            '--url' {
                if ($null -ne $inlineVal) { $script:CliTestUrl = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliTestUrl = [string]$RawArgs[$i] }
                else { Write-UsageError '--url requires a URL' }
                $script:CliTestUrlSet = $true
            }
            '--captive-url' {
                if ($null -ne $inlineVal) { $script:CliCaptiveUrl = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliCaptiveUrl = [string]$RawArgs[$i] }
                else { Write-UsageError '--captive-url requires a URL' }
                $script:CliCaptiveUrlSet = $true
            }
            '--timeout' {
                if ($null -ne $inlineVal) { $script:CliTimeout = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliTimeout = [string]$RawArgs[$i] }
                else { Write-UsageError '--timeout requires a positive integer' }
                $script:CliTimeoutSet = $true
            }
            '--no-redact' {
                $script:CliNoRedact = $true
            }
            '--out' {
                if ($null -ne $inlineVal) { $script:CliOutPath = $inlineVal }
                elseif (($i + 1) -lt $RawArgs.Count) { $i++; $script:CliOutPath = [string]$RawArgs[$i] }
                else { Write-UsageError '--out requires a file path' }
                $script:CliOutPathSet = $true
            }
            '--quiet' {
                $script:Quiet = $true
            }
            default {
                Write-UsageError "Unknown argument: $arg"
            }
        }
        $i++
    }
}

function Import-NetdiagConfig {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-UsageError "Config file is missing or unreadable: $Path"
    }
    try {
        $lines = Get-Content -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        Write-UsageError "Cannot read config file: $Path ($($_.Exception.Message))"
    }

    foreach ($line in $lines) {
        if ($null -eq $line) { continue }
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) { continue }
        $eqIdx = $trimmed.IndexOf('=')
        if ($eqIdx -lt 1) { continue }
        $k = $trimmed.Substring(0, $eqIdx).Trim()
        $v = $trimmed.Substring($eqIdx + 1).Trim()
        switch ($k) {
            'TARGET_IPS'     { $script:TargetIps = $v }
            'DNS_SERVERS'    { $script:DnsServers = $v }
            'TEST_URL'       { $script:TestUrl = $v }
            'CAPTIVE_URL'    { $script:CaptiveUrl = $v }
            'PROBE_TIMEOUT'  { $script:ProbeTimeout = $v }
            'REDACT_SECRETS' {
                if ($v -eq '0') { $script:RedactSecrets = $false }
                elseif ($v -eq '1') { $script:RedactSecrets = $true }
                else { Write-UsageError "Invalid REDACT_SECRETS value in config: $v (must be 0 or 1)" }
            }
        }
    }
}

function Resolve-Configuration {
    if ($script:CliConfigSet) {
        Import-NetdiagConfig -Path $script:CliConfig
    }
    elseif (Test-Path -LiteralPath '.\netdiag.conf' -PathType Leaf) {
        Import-NetdiagConfig -Path '.\netdiag.conf'
    }

    # CLI flags override config file and defaults
    if ($script:CliTargetIpsSet)  { $script:TargetIps = $script:CliTargetIps }
    if ($script:CliDnsServersSet) { $script:DnsServers = $script:CliDnsServers }
    if ($script:CliTestUrlSet)    { $script:TestUrl = $script:CliTestUrl }
    if ($script:CliCaptiveUrlSet) { $script:CaptiveUrl = $script:CliCaptiveUrl }
    if ($script:CliTimeoutSet)    { $script:ProbeTimeout = $script:CliTimeout }
    if ($script:CliNoRedact)      { $script:RedactSecrets = $false }

    $parsedTimeout = 0
    if (-not [int]::TryParse([string]$script:ProbeTimeout, [ref]$parsedTimeout) -or $parsedTimeout -lt 1) {
        Write-UsageError "Invalid timeout value: $($script:ProbeTimeout) (must be a positive integer)"
    }
    $script:ProbeTimeout = $parsedTimeout

    if ($script:CliOutPathSet) {
        $script:OutPath = $script:CliOutPath
    }
    else {
        $ts = (Get-Date).ToString('yyyyMMdd_HHmmss')
        $script:OutPath = ".\netdiag_$ts.txt"
    }
}

# ---------------------------------------------------------------------------
# Probe Primitives
# ---------------------------------------------------------------------------
function Test-IcmpReachable {
    param([string]$Target)
    $timeoutMs = $script:ProbeTimeout * 1000
    try {
        $pingObj = New-Object System.Net.NetworkInformation.Ping
        try {
            $reply = $pingObj.Send($Target, $timeoutMs)
            if ($null -ne $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                return $true
            }
        }
        finally {
            $pingObj.Dispose()
        }
    }
    catch {
        # Fallback to Test-Connection if available
        if ($script:ToolPing -eq 'Test-Connection') {
            try {
                return [bool](Test-Connection -ComputerName $Target -Count 1 -Quiet -ErrorAction Stop)
            }
            catch {
                return $false
            }
        }
    }
    return $false
}

function Test-TcpReachable {
    param(
        [string]$Target,
        [int]$Port
    )
    $timeoutMs = $script:ProbeTimeout * 1000
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($Target, $Port, $null, $null)
        $waitOk = $ar.AsyncWaitHandle.WaitOne($timeoutMs, $false)
        if (-not $waitOk) {
            return $false
        }
        $client.EndConnect($ar)
        return $true
    }
    catch {
        return $false
    }
    finally {
        try { $client.Close() } catch {}
    }
}

function Invoke-DnsQuery {
    param(
        [string]$Name,
        [string]$Server
    )
    $ips = New-Object 'System.Collections.Generic.List[string]'

    if ($script:ToolDns -eq 'Resolve-DnsName') {
        try {
            $res = $null
            if ([string]::IsNullOrEmpty($Server)) {
                $res = Resolve-DnsName -Name $Name -Type A -ErrorAction Stop
            }
            else {
                $res = Resolve-DnsName -Name $Name -Server $Server -Type A -DnsOnly -ErrorAction Stop
            }
            foreach ($rec in $res) {
                if ($rec.IPAddress) { $ips.Add([string]$rec.IPAddress) | Out-Null }
            }
            if ($ips.Count -eq 0) {
                if ([string]::IsNullOrEmpty($Server)) {
                    $res6 = Resolve-DnsName -Name $Name -Type AAAA -ErrorAction SilentlyContinue
                }
                else {
                    $res6 = Resolve-DnsName -Name $Name -Server $Server -Type AAAA -DnsOnly -ErrorAction SilentlyContinue
                }
                foreach ($rec in $res6) {
                    if ($rec.IPAddress) { $ips.Add([string]$rec.IPAddress) | Out-Null }
                }
            }
        }
        catch {
            return @()
        }
        return $ips.ToArray()
    }
    elseif ($script:ToolDns -eq 'nslookup') {
        try {
            $nsArgs = @("-timeout=$($script:ProbeTimeout)", $Name)
            if (-not [string]::IsNullOrEmpty($Server)) { $nsArgs += $Server }
            $out = & nslookup.exe @nsArgs 2>&1
            $pastName = $false
            foreach ($line in $out) {
                $s = [string]$line
                if ($s -match '^Name:') { $pastName = $true; continue }
                if ($pastName -and $s -match '^\s*(?:Addresses?:)?\s*([0-9a-fA-F:.]+)\s*$') {
                    $cand = $Matches[1]
                    if (Test-IsIpLiteral $cand) { $ips.Add($cand) | Out-Null }
                }
            }
        }
        catch {
            return @()
        }
        return $ips.ToArray()
    }
    return @()
}

function Invoke-HttpProbe {
    param(
        [string]$Url,
        [string]$Mode  # 'captive' | 'direct' | 'proxy' | 'default'
    )
    $result = @{
        Success    = $false
        StatusCode = 0
        Error      = ''
        Body       = ''
    }

    if ($script:ToolHttp -eq 'HttpClient') {
        $handler = $null
        $client  = $null
        try {
            $handler = New-Object System.Net.Http.HttpClientHandler
            if ($Mode -eq 'captive') {
                $handler.AllowAutoRedirect = $false
            }
            else {
                $handler.AllowAutoRedirect = $true
                $handler.MaxAutomaticRedirections = 5
            }

            if ($Mode -eq 'direct') {
                $handler.UseProxy = $false
            }
            elseif ($Mode -eq 'proxy') {
                $handler.UseProxy = $true
                # .NET 4.x honors WinINet registry proxy automatically; explicitly wire env proxy if WinINet is empty
                if ([string]::IsNullOrEmpty($script:WinInetProxy) -and (-not [string]::IsNullOrEmpty($script:EnvProxyUrl))) {
                    $pUri = New-Object System.Uri($script:EnvProxyUrl)
                    $wp = New-Object System.Net.WebProxy($pUri)
                    if (-not [string]::IsNullOrEmpty($pUri.UserInfo)) {
                        $uParts = $pUri.UserInfo.Split(':', 2)
                        $uName = [System.Uri]::UnescapeDataString($uParts[0])
                        $uPass = ''
                        if ($uParts.Length -gt 1) { $uPass = [System.Uri]::UnescapeDataString($uParts[1]) }
                        $wp.Credentials = New-Object System.Net.NetworkCredential($uName, $uPass)
                    }
                    $handler.Proxy = $wp
                }
            }

            $client = New-Object System.Net.Http.HttpClient($handler)
            $client.Timeout = [TimeSpan]::FromSeconds($script:ProbeTimeout * 2)
            $client.DefaultRequestHeaders.UserAgent.ParseAdd('netdiag/1.0') | Out-Null

            $task = $client.GetAsync($Url)
            $resp = $task.GetAwaiter().GetResult()
            $result.StatusCode = [int]$resp.StatusCode
            $bodyStr = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ($bodyStr.Length -gt 512) { $bodyStr = $bodyStr.Substring(0, 512) }
            $result.Body = $bodyStr
            $result.Success = $true
            $resp.Dispose()
        }
        catch {
            $ex = $_.Exception
            while ($null -ne $ex.InnerException) { $ex = $ex.InnerException }
            $result.Error = $ex.Message
        }
        finally {
            if ($null -ne $client)  { $client.Dispose() }
            if ($null -ne $handler) { $handler.Dispose() }
        }
        return $result
    }
    elseif ($script:ToolHttp -eq 'curl.exe') {
        $maxT = $script:ProbeTimeout * 2
        $cArgs = @('-sS', '--connect-timeout', "$($script:ProbeTimeout)", '-m', "$maxT", '-w', "`nNETDIAG_HTTP_CODE:%{http_code}")
        if ($Mode -eq 'direct') {
            $cArgs += @('-L', '--max-redirs', '5', '--noproxy', '*')
        }
        elseif ($Mode -ne 'captive') {
            $cArgs += @('-L', '--max-redirs', '5')
        }
        $cArgs += $Url

        try {
            $outLines = & curl.exe @cArgs 2>&1
            $rc = $LASTEXITCODE
            $joined = ($outLines | ForEach-Object { [string]$_ }) -join "`n"
            if ($joined -match 'NETDIAG_HTTP_CODE:(\d{3})') {
                $result.StatusCode = [int]$Matches[1]
                $bodyPart = ($joined -replace 'NETDIAG_HTTP_CODE:\d{3}', '').Trim()
                if ($bodyPart.Length -gt 512) { $bodyPart = $bodyPart.Substring(0, 512) }
                $result.Body = $bodyPart
            }
            if ($rc -eq 0 -and $result.StatusCode -gt 0) {
                $result.Success = $true
            }
            else {
                $result.Error = "curl.exe exit $rc"
            }
        }
        catch {
            $result.Error = $_.Exception.Message
        }
        return $result
    }

    $result.Error = 'No HTTP client available'
    return $result
}

# ---------------------------------------------------------------------------
# Stage 0: Capability Discovery & Passive $PROFILE Audit
# ---------------------------------------------------------------------------
function Invoke-Stage0 {
    Write-ProgressMsg 'Stage 0: Capability discovery and passive $PROFILE audit...'
    Add-SectionHeader 'STAGE 0: CAPABILITY DISCOVERY & PROFILE AUDIT'

    # Privilege check
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        $script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($script:IsAdmin) { $script:PrivLabel = 'Administrator' }
        else { $script:PrivLabel = 'Standard User' }
    }
    catch {
        $script:PrivLabel = 'Standard User'
    }

    # OS Version
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $script:OsVersion = "$($os.Caption) ($($os.Version))"
    }
    catch {
        $script:OsVersion = [System.Environment]::OSVersion.VersionString
    }

    # Enable TLS 1.2 (and 1.3 if available) for this process only
    try {
        $proto = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try {
            $tls13 = [Enum]::Parse([Net.SecurityProtocolType], 'Tls13')
            $proto = $proto -bor $tls13
        }
        catch {}
        [Net.ServicePointManager]::SecurityProtocol = $proto
    }
    catch {}

    # Capability discovery in exact fallback order
    if ((Get-Command Get-NetIPConfiguration -ErrorAction SilentlyContinue) -and (Get-Command Get-NetRoute -ErrorAction SilentlyContinue)) {
        $script:ToolNet = 'NetTCPIP'
    }
    elseif ((Get-Command ipconfig.exe -ErrorAction SilentlyContinue) -and (Get-Command route.exe -ErrorAction SilentlyContinue)) {
        $script:ToolNet = 'ipconfig+route'
    }

    if ((Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) -and (Get-Command netsh.exe -ErrorAction SilentlyContinue)) {
        $script:ToolWifi = 'Get-NetAdapter+netsh'
    }
    elseif (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        $script:ToolWifi = 'Get-NetAdapter'
    }
    elseif (Get-Command netsh.exe -ErrorAction SilentlyContinue) {
        $script:ToolWifi = 'netsh'
    }

    if (Get-Command Test-Connection -ErrorAction SilentlyContinue) {
        $script:ToolPing = 'Test-Connection'
    }
    else {
        $script:ToolPing = 'Net.Ping'
    }

    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        $script:ToolDns = 'Resolve-DnsName'
    }
    elseif (Get-Command nslookup.exe -ErrorAction SilentlyContinue) {
        $script:ToolDns = 'nslookup'
    }

    try {
        Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
        $script:ToolHttp = 'HttpClient'
    }
    catch {
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
            $script:ToolHttp = 'curl.exe'
        }
    }

    Add-RawText "OS Version     : $($script:OsVersion)"
    Add-RawText "PowerShell     : $($PSVersionTable.PSVersion)"
    Add-RawText "Hostname       : $($script:HostName)"
    Add-RawText "Privilege      : $($script:PrivLabel)"
    Add-RawText "Tools Resolved : net=$($script:ToolNet) wifi=$($script:ToolWifi) ping=$($script:ToolPing) tcp=$($script:ToolTcp) dns=$($script:ToolDns) http=$($script:ToolHttp)"
    Add-RawText "Config Targets : TARGET_IPS=$($script:TargetIps) DNS_SERVERS=$($script:DnsServers) TEST_URL=$($script:TestUrl) CAPTIVE_URL=$($script:CaptiveUrl) TIMEOUT=$($script:ProbeTimeout)s REDACT=$($script:RedactSecrets)"

    # Passive $PROFILE audit (compensating for -NoProfile execution)
    $profilePaths = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $PROFILE) {
        foreach ($prop in @('CurrentUserCurrentHost', 'CurrentUserAllHosts', 'AllUsersCurrentHost', 'AllUsersAllHosts')) {
            try {
                $pVal = $PROFILE.$prop
                if (-not [string]::IsNullOrEmpty($pVal) -and (-not $profilePaths.Contains($pVal))) {
                    $profilePaths.Add($pVal) | Out-Null
                }
            }
            catch {}
        }
    }

    $profileHits = New-Object 'System.Collections.Generic.List[string]'
    $hitFiles = New-Object 'System.Collections.Generic.List[string]'
    foreach ($pFile in $profilePaths) {
        if (Test-Path -LiteralPath $pFile -PathType Leaf) {
            try {
                $content = Get-Content -LiteralPath $pFile -ErrorAction Stop
                $lineNo = 0
                $fileMatched = $false
                foreach ($ln in $content) {
                    $lineNo++
                    if ($ln -match '^\s*#') { continue }
                    if ($ln -match '(?i)(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|PROXY|ServicePointManager|Tls|DefaultWebProxy|SSL_CERT_FILE|CURL_CA_BUNDLE)') {
                        if (-not $fileMatched) {
                            $profileHits.Add("File: $pFile") | Out-Null
                            $hitFiles.Add((Split-Path -Leaf $pFile)) | Out-Null
                            $fileMatched = $true
                        }
                        $profileHits.Add("  L${lineNo}: $ln") | Out-Null
                    }
                }
            }
            catch {}
        }
    }

    if ($profileHits.Count -gt 0) {
        Add-RawText ''
        Add-RawText 'Passive $PROFILE Override Matches (skipped due to -NoProfile):'
        Add-RawText ($profileHits -join [Environment]::NewLine)
        Add-SummaryRow 'Stage 0' 'Capability & Profile' '[WARN]' ("Overrides in: " + ($hitFiles -join ','))
    }
    else {
        Add-RawText 'Passive $PROFILE Audit: No proxy/TLS overrides found.'
        Add-SummaryRow 'Stage 0' 'Capability & Profile' '[PASS]' 'Tools ok; no $PROFILE overrides'
    }
}

# ---------------------------------------------------------------------------
# Stage 1: L1/L2 Host, Interface & Conditional Wi-Fi Gate
# ---------------------------------------------------------------------------
function Invoke-Stage1Wifi {
    if (-not $script:HasWifi -or $null -eq $script:WifiAdapter) {
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[SKIP]' 'No wireless adapter detected'
        return $true
    }

    # Trigger Wi-Fi check ONLY if Wi-Fi holds default route OR no valid IP / APIPA / no gateway
    $wifiHoldsDefault = ($script:DefaultIfIndex -ge 0 -and $script:WifiAdapter.ifIndex -eq $script:DefaultIfIndex)
    $triggerWifi = $wifiHoldsDefault -or (-not $script:HasValidIp) -or $script:HasApipaOnly -or ([string]::IsNullOrEmpty($script:DefaultGw))

    if (-not $triggerWifi) {
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[SKIP]' "Wired/other default route ($($script:DefaultIfAlias))"
        return $true
    }

    Add-SectionHeader 'STAGE 1B: CONDITIONAL WI-FI DIAGNOSTICS (PASSIVE ONLY)'

    # Deterministic adapter state via Get-NetAdapter (locale-independent)
    $wName   = [string]$script:WifiAdapter.Name
    $wStatus = [string]$script:WifiAdapter.Status
    $wSpeed  = [string]$script:WifiAdapter.LinkSpeed
    $wDesc   = [string]$script:WifiAdapter.InterfaceDescription
    Add-RawText "Wi-Fi Adapter (Get-NetAdapter): Name=$wName Status=$wStatus LinkSpeed=$wSpeed Desc=$wDesc"

    # Append raw passive netsh wlan show interfaces for human review (NEVER show networks!)
    $signalPct = -1
    if (Get-Command netsh.exe -ErrorAction SilentlyContinue) {
        try {
            $wlanRaw = (& netsh.exe wlan show interfaces 2>&1) -join [Environment]::NewLine
            Add-RawText '$ netsh wlan show interfaces'
            Add-RawText $wlanRaw

            foreach ($ln in ($wlanRaw -split "`r?`n")) {
                if ([string]::IsNullOrEmpty($script:WifiSsid) -and $ln -match '^\s*SSID\s*:\s*(.+)$') {
                    $script:WifiSsid = $Matches[1].Trim()
                }
                if ($signalPct -lt 0 -and $ln -match ':\s*(\d{1,3})\s*%') {
                    $pctCand = [int]$Matches[1]
                    if ($pctCand -ge 0 -and $pctCand -le 100) { $signalPct = $pctCand }
                }
            }
        }
        catch {
            Add-RawText "netsh wlan show interfaces failed: $($_.Exception.Message)"
        }
    }

    $maskedSsid = Format-MaskedSsid $script:WifiSsid

    if ($wStatus -eq 'Disabled') {
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[FAIL]' "Wi-Fi adapter disabled ($wName)"
        $script:DiagLine1 = "Wireless adapter '$wName' is disabled."
        $script:DiagLine2 = 'Enable the Wi-Fi adapter or hardware wireless switch and re-run netdiag.'
        return $false
    }

    if ($wStatus -ne 'Up') {
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[FAIL]' "Wi-Fi unassociated ($wStatus)"
        $script:DiagLine1 = "Wireless adapter '$wName' is not associated (status: $wStatus)."
        $script:DiagLine2 = 'Connect to a wireless network or verify Wi-Fi signal and credentials.'
        return $false
    }

    if ((-not $script:HasValidIp) -or $script:HasApipaOnly) {
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[FAIL]' "Associated ($maskedSsid) no DHCP IP"
        $script:DiagLine1 = "Wi-Fi '$wName' is associated ($maskedSsid) but has no valid IP (APIPA/DHCP failure)."
        $script:DiagLine2 = 'Likely L2/DHCP authentication issue, VLAN mismatch, or exhausted DHCP pool.'
        return $false
    }

    if ($signalPct -ge 0 -and $signalPct -lt 30) {
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[WARN]' "Weak Wi-Fi signal (${signalPct}%) $maskedSsid"
    }
    else {
        $sigTxt = ''
        if ($signalPct -ge 0) { $sigTxt = " ${signalPct}%" }
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[PASS]' "Up ($wSpeed)$sigTxt $maskedSsid"
    }
    return $true
}

function Invoke-Stage1 {
    Write-ProgressMsg 'Stage 1: L1/L2 interface, IP, and conditional Wi-Fi checks...'
    Add-SectionHeader 'STAGE 1: L1/L2 HOST, INTERFACES & ROUTING'

    if ($script:ToolNet -eq 'none') {
        Add-SummaryRow 'Stage 1' 'L1/L2 Interface & IP' '[SKIP]' 'No network inspection tool available'
        Add-SummaryRow 'Stage 1' 'Wi-Fi Diagnostics' '[SKIP]' 'Skipped (no network tool)'
        return $true
    }

    # Detect Wi-Fi adapter via Get-NetAdapter (locale-independent)
    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        try {
            $adapters = Get-NetAdapter -ErrorAction Stop
            Add-RawText '$ Get-NetAdapter'
            Add-RawText (($adapters | Format-Table Name, InterfaceDescription, Status, LinkSpeed, PhysicalMediaType -AutoSize | Out-String).Trim())

            $activeNics = @($adapters | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' })
            if ($activeNics.Count -gt 0) { $script:HasActiveNic = $true }

            $wifiList = @($adapters | Where-Object {
                ($_.PhysicalMediaType -like '*802.11*') -or
                ($_.InterfaceDescription -match '(?i)Wi-Fi|Wireless|802\.11')
            })
            if ($wifiList.Count -gt 0) {
                $script:HasWifi = $true
                # Prefer an Up Wi-Fi adapter if multiple exist
                $upWifi = @($wifiList | Where-Object { $_.Status -eq 'Up' })
                if ($upWifi.Count -gt 0) { $script:WifiAdapter = $upWifi[0] }
                else { $script:WifiAdapter = $wifiList[0] }
            }
        }
        catch {
            Add-RawText "Get-NetAdapter failed: $($_.Exception.Message)"
        }
    }

    if ($script:ToolNet -eq 'NetTCPIP') {
        try {
            $ipConfigs = Get-NetIPConfiguration -ErrorAction Stop
            Add-RawText '$ Get-NetIPConfiguration'
            Add-RawText (($ipConfigs | Out-String).Trim())

            $routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue
            Add-RawText '$ Get-NetRoute -AddressFamily IPv4'
            Add-RawText (($routes | Sort-Object RouteMetric | Select-Object -First 30 DestinationPrefix, NextHop, InterfaceAlias, InterfaceIndex, RouteMetric | Format-Table -AutoSize | Out-String).Trim())

            $defRoute = $routes | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | Sort-Object RouteMetric | Select-Object -First 1
            if ($null -ne $defRoute) {
                $script:DefaultGw = [string]$defRoute.NextHop
                $script:DefaultIfIndex = [int]$defRoute.InterfaceIndex
                $script:DefaultIfAlias = [string]$defRoute.InterfaceAlias
            }

            $anyApipa = $false
            foreach ($cfg in $ipConfigs) {
                if ($cfg.NetAdapter.Status -eq 'Up') { $script:HasActiveNic = $true }
                foreach ($v4 in $cfg.IPv4Address) {
                    $ipStr = [string]$v4.IPAddress
                    if ($ipStr -like '127.*') { continue }
                    if ($ipStr -like '169.254.*') { $anyApipa = $true }
                    else {
                        $script:HasValidIp = $true
                        if ([string]::IsNullOrEmpty($script:PrimaryIp) -or $cfg.InterfaceIndex -eq $script:DefaultIfIndex) {
                            $script:PrimaryIp = $ipStr
                        }
                    }
                }
                foreach ($v6 in $cfg.IPv6Address) {
                    $ip6 = [string]$v6.IPAddress
                    if ($ip6 -eq '::1' -or $ip6 -like 'fe80:*') { continue }
                    $script:HasValidIp = $true
                    if ([string]::IsNullOrEmpty($script:PrimaryIp)) { $script:PrimaryIp = $ip6 }
                }
            }
            if ((-not $script:HasValidIp) -and $anyApipa) {
                $script:HasApipaOnly = $true
                $script:PrimaryIp = '169.254.x.x'
            }
        }
        catch {
            Add-RawText "Get-NetIPConfiguration failed: $($_.Exception.Message)"
        }
    }
    else {
        # Fallback: ipconfig + route
        $ipOut = (& ipconfig.exe /all 2>&1) -join [Environment]::NewLine
        Add-RawText '$ ipconfig /all'
        Add-RawText $ipOut
        $rtOut = (& route.exe print -4 2>&1) -join [Environment]::NewLine
        Add-RawText '$ route print -4'
        Add-RawText $rtOut

        $anyApipa = $false
        foreach ($ln in ($rtOut -split "`r?`n")) {
            if ($ln -match '^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)') {
                $script:DefaultGw = $Matches[1]
                $script:PrimaryIp = $Matches[2]
                $script:HasActiveNic = $true
                if ($script:PrimaryIp -like '169.254.*') { $anyApipa = $true }
                else { $script:HasValidIp = $true }
                break
            }
        }
        if ((-not $script:HasValidIp) -and $anyApipa) {
            $script:HasApipaOnly = $true
        }
    }

    $stage1Failed = $false
    if (-not $script:HasActiveNic) {
        Add-SummaryRow 'Stage 1' 'L1/L2 Interface & IP' '[FAIL]' 'No active network adapter found'
        $script:DiagLine1 = 'No active network interface detected on this Windows host.'
        $script:DiagLine2 = 'Check Ethernet cable, NIC status in Network Connections, or Wi-Fi radio.'
        $stage1Failed = $true
    }
    elseif ($script:HasApipaOnly) {
        Add-SummaryRow 'Stage 1' 'L1/L2 Interface & IP' '[FAIL]' 'APIPA only (169.254.x.x) - DHCP fail'
        $script:DiagLine1 = 'Adapter has only an APIPA link-local IP (169.254.x.x), indicating DHCP failure.'
        $script:DiagLine2 = 'Verify DHCP server availability, Ethernet/VLAN connection, or Wi-Fi auth.'
        $stage1Failed = $true
    }
    elseif (-not $script:HasValidIp) {
        Add-SummaryRow 'Stage 1' 'L1/L2 Interface & IP' '[FAIL]' 'Active NIC has no IP address'
        $script:DiagLine1 = 'Active network adapter has no IPv4 or global IPv6 address assigned.'
        $script:DiagLine2 = 'Check DHCP configuration or static IPv4 settings.'
        $stage1Failed = $true
    }
    elseif ([string]::IsNullOrEmpty($script:DefaultGw) -or $script:DefaultGw -eq '0.0.0.0') {
        Add-SummaryRow 'Stage 1' 'L1/L2 Interface & IP' '[FAIL]' "IP $($script:PrimaryIp) but no default gateway"
        $script:DiagLine1 = "Host has IP $($script:PrimaryIp) but no default gateway (0.0.0.0/0) route."
        $script:DiagLine2 = 'Check DHCP default router option or static route configuration.'
        $stage1Failed = $true
    }
    else {
        Add-SummaryRow 'Stage 1' 'L1/L2 Interface & IP' '[PASS]' "$($script:DefaultIfAlias) $($script:PrimaryIp) gw $($script:DefaultGw)"
    }

    $wifiOk = Invoke-Stage1Wifi
    if (-not $wifiOk) { $stage1Failed = $true }

    if ($stage1Failed) {
        $script:ExitCode = 1
        return $false
    }
    return $true
}

# ---------------------------------------------------------------------------
# Stage 2: Gateway Reachability & VPN / Proxy Detection
# ---------------------------------------------------------------------------
function Invoke-Stage2 {
    Write-ProgressMsg 'Stage 2: Gateway reachability, VPN, and proxy detection...'
    Add-SectionHeader 'STAGE 2: GATEWAY REACHABILITY, VPN & PROXY DETECTION'

    # 2a. Gateway reachability
    $gwOk = $false
    $gwMethod = ''
    Add-RawText "Probing default gateway: $($script:DefaultGw)"

    if (Test-IcmpReachable -Target $script:DefaultGw) {
        $gwOk = $true
        $gwMethod = 'ICMP'
        Add-RawText 'Gateway ICMP ping: SUCCESS'
    }
    else {
        Add-RawText 'Gateway ICMP ping: FAILED (may be blocked)'
        foreach ($gPort in @(443, 80, 53)) {
            if (Test-TcpReachable -Target $script:DefaultGw -Port $gPort) {
                $gwOk = $true
                $gwMethod = "TCP/$gPort"
                Add-RawText "Gateway TCP/$gPort fallback: SUCCESS"
                break
            }
        }
        if (-not $gwOk) {
            if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
                try {
                    $nbr = Get-NetNeighbor -IPAddress $script:DefaultGw -ErrorAction Stop | Select-Object -First 1
                    Add-RawText "Get-NetNeighbor $($script:DefaultGw): State=$($nbr.State) LinkLayer=$($nbr.LinkLayerAddress)"
                    if ($null -ne $nbr -and $nbr.State -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent')) {
                        $gwOk = $true
                        $gwMethod = 'ARP'
                    }
                }
                catch {}
            }
        }
    }

    if ($gwOk) {
        Add-SummaryRow 'Stage 2' 'Gateway Reachability' '[PASS]' "$($script:DefaultGw) reachable ($gwMethod)"
    }
    else {
        Add-SummaryRow 'Stage 2' 'Gateway Reachability' '[FAIL]' "$($script:DefaultGw) unreachable"
        $script:DiagLine1 = "Default gateway $($script:DefaultGw) is unreachable via ICMP, TCP, and ARP."
        $script:DiagLine2 = 'Likely local LAN, switch/VLAN, AP isolation, or router outage.'
        $script:ExitCode = 1
        return $false
    }

    # 2b. VPN Detection
    $vpnNames = New-Object 'System.Collections.Generic.List[string]'
    $vpnSplit = $false

    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        try {
            $upAdapters = Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' }
            foreach ($ad in $upAdapters) {
                if (($ad.InterfaceDescription -match '(?i)Wintun|TAP-Windows|WireGuard|OpenVPN|AnyConnect|GlobalProtect|Fortinet|PPP|Tailscale|ZeroTier|NordLynx|Mullvad|VPN|Juniper|Pulse Secure|Check Point') -or
                    ($ad.Name -match '(?i)^(tun|tap|wg|ppp|tailscale|nordlynx|vpn)')) {
                    $vpnNames.Add($ad.Name) | Out-Null
                }
            }
        }
        catch {}
    }

    if (Get-Command Get-NetRoute -ErrorAction SilentlyContinue) {
        try {
            $r4 = Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop
            $has0 = ($r4 | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/1' }).Count -gt 0
            $has128 = ($r4 | Where-Object { $_.DestinationPrefix -eq '128.0.0.0/1' }).Count -gt 0
            if ($has0 -and $has128) { $vpnSplit = $true }
        }
        catch {}
    }

    if ($vpnNames.Count -gt 0 -or $vpnSplit) {
        $script:HasVpn = $true
        $script:VpnDetail = ($vpnNames -join ',')
        if ([string]::IsNullOrEmpty($script:VpnDetail)) { $script:VpnDetail = 'split-route' }
        if ($vpnSplit) { $script:VpnDetail += ' (0/1+128/1 split)' }
        Add-RawText "VPN Detected: $($script:VpnDetail)"
    }
    else {
        Add-RawText 'VPN Detected: None'
    }

    # 2c. Proxy Detection (Env + HKCU WinINet + WinHTTP)
    foreach ($pVar in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY')) {
        $pVal = [Environment]::GetEnvironmentVariable($pVar)
        if (-not [string]::IsNullOrEmpty($pVal)) {
            Add-RawText "Env ${pVar}=$pVal"
            if ($pVar -ne 'NO_PROXY') {
                $script:HasProxy = $true
                if ([string]::IsNullOrEmpty($script:EnvProxyUrl)) { $script:EnvProxyUrl = $pVal }
                if ([string]::IsNullOrEmpty($script:ProxyDetail)) { $script:ProxyDetail = "${pVar}=$pVal" }
            }
        }
    }

    # HKCU WinINet Internet Settings
    try {
        $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $inet = Get-ItemProperty -Path $regPath -ErrorAction Stop
        $pEnable = $inet.ProxyEnable
        $pServer = [string]$inet.ProxyServer
        $pacUrl  = [string]$inet.AutoConfigURL
        $pOver   = [string]$inet.ProxyOverride
        Add-RawText "HKCU Internet Settings: ProxyEnable=$pEnable ProxyServer=$pServer AutoConfigURL=$pacUrl ProxyOverride=$pOver"
        if ($pEnable -eq 1 -and (-not [string]::IsNullOrEmpty($pServer))) {
            $script:HasProxy = $true
            $script:WinInetProxy = $pServer
            $script:ProxyDetail = "WinINet=$pServer"
        }
        elseif (-not [string]::IsNullOrEmpty($pacUrl)) {
            $script:HasProxy = $true
            $script:WinInetProxy = $pacUrl
            $script:ProxyDetail = "PAC=$pacUrl"
        }
    }
    catch {
        Add-RawText "HKCU Internet Settings read error: $($_.Exception.Message)"
    }

    # WinHTTP Proxy
    if (Get-Command netsh.exe -ErrorAction SilentlyContinue) {
        try {
            $winhttp = (& netsh.exe winhttp show proxy 2>&1) -join [Environment]::NewLine
            Add-RawText '$ netsh winhttp show proxy'
            Add-RawText $winhttp
            if ($winhttp -match '(?i)Proxy Server\(s\)\s*:\s*(\S+)' -and ($winhttp -notmatch '(?i)Direct access')) {
                $script:HasProxy = $true
                if ([string]::IsNullOrEmpty($script:ProxyDetail)) { $script:ProxyDetail = "WinHTTP=$($Matches[1])" }
            }
        }
        catch {}
    }

    if ($script:HasVpn -and $script:HasProxy) {
        Add-SummaryRow 'Stage 2' 'VPN & Proxy Detection' '[WARN]' "VPN ($($script:VpnDetail)) + Proxy active"
    }
    elseif ($script:HasVpn) {
        Add-SummaryRow 'Stage 2' 'VPN & Proxy Detection' '[WARN]' "VPN active: $($script:VpnDetail)"
    }
    elseif ($script:HasProxy) {
        Add-SummaryRow 'Stage 2' 'VPN & Proxy Detection' '[WARN]' "Proxy active: $($script:ProxyDetail)"
    }
    else {
        Add-SummaryRow 'Stage 2' 'VPN & Proxy Detection' '[PASS]' 'No VPN; no proxy configured'
    }

    return $true
}

# ---------------------------------------------------------------------------
# Stage 3: L3/L4 WAN Transit (TARGET_IPS)
# ---------------------------------------------------------------------------
function Invoke-Stage3 {
    Write-ProgressMsg "Stage 3: L3/L4 WAN transit probes ($($script:TargetIps))..."
    Add-SectionHeader 'STAGE 3: L3/L4 WAN TRANSIT PROBES'

    $targets = @($script:TargetIps -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
    if ($targets.Count -eq 0) {
        Add-SummaryRow 'Stage 3' 'WAN Transit (L3/L4)' '[SKIP]' 'No target IPs configured'
        return $true
    }

    $wanOk = 0
    $wanMethod = ''
    foreach ($tip in $targets) {
        if (Test-IcmpReachable -Target $tip) {
            $wanOk++
            $wanMethod = 'ICMP'
            Add-RawText "Target ${tip}: REACHABLE via ICMP"
        }
        elseif (Test-TcpReachable -Target $tip -Port 443) {
            $wanOk++
            if ([string]::IsNullOrEmpty($wanMethod)) { $wanMethod = 'TCP/443' }
            Add-RawText "Target ${tip}: ICMP failed; REACHABLE via TCP/443"
        }
        elseif (Test-TcpReachable -Target $tip -Port 53) {
            $wanOk++
            if ([string]::IsNullOrEmpty($wanMethod)) { $wanMethod = 'TCP/53' }
            Add-RawText "Target ${tip}: ICMP & TCP/443 failed; REACHABLE via TCP/53"
        }
        else {
            Add-RawText "Target ${tip}: UNREACHABLE (ICMP, TCP/443, TCP/53 all failed)"
        }
    }

    if ($wanOk -eq 0) {
        Add-SummaryRow 'Stage 3' 'WAN Transit (L3/L4)' '[FAIL]' "0/$($targets.Count) targets reachable"
        if ($script:HasVpn) {
            $script:DiagLine1 = "Gateway is reachable, but all WAN targets ($($script:TargetIps)) failed while VPN ($($script:VpnDetail)) is active."
            $script:DiagLine2 = 'Probable VPN tunnel drop or VPN kill-switch blocking outbound transit.'
        }
        else {
            $script:DiagLine1 = "Default gateway is reachable, but all WAN targets ($($script:TargetIps)) failed ICMP and TCP probes."
            $script:DiagLine2 = 'Likely upstream ISP outage, router WAN link down, or outbound firewall block.'
        }
        $script:ExitCode = 2
        return $false
    }
    elseif ($wanOk -lt $targets.Count) {
        Add-SummaryRow 'Stage 3' 'WAN Transit (L3/L4)' '[WARN]' "$wanOk/$($targets.Count) targets ok ($wanMethod)"
    }
    else {
        Add-SummaryRow 'Stage 3' 'WAN Transit (L3/L4)' '[PASS]' "$wanOk/$($targets.Count) targets ok ($wanMethod)"
    }
    return $true
}

# ---------------------------------------------------------------------------
# Stage 4: DNS Resolution
# ---------------------------------------------------------------------------
function Invoke-Stage4 {
    Write-ProgressMsg 'Stage 4: DNS resolution checks...'
    Add-SectionHeader 'STAGE 4: DNS RESOLUTION'

    if (Get-Command Get-DnsClientServerAddress -ErrorAction SilentlyContinue) {
        try {
            $dnsCfg = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses.Count -gt 0 }
            Add-RawText '$ Get-DnsClientServerAddress -AddressFamily IPv4'
            Add-RawText (($dnsCfg | Format-Table InterfaceAlias, ServerAddresses -AutoSize | Out-String).Trim())
        }
        catch {}
    }

    $testHost = Get-UrlHost -Url $script:TestUrl
    Add-RawText "Target Host from TEST_URL: $testHost"

    if ([string]::IsNullOrEmpty($testHost)) {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[SKIP]' 'Could not parse host from TEST_URL'
        return $true
    }

    if (Test-IsIpLiteral $testHost) {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[SKIP]' "TEST_URL uses IP literal ($testHost)"
        Add-RawText 'Skipping DNS resolution because target host is an IP literal.'
        return $true
    }

    if ($script:ToolDns -eq 'none') {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[SKIP]' 'No DNS lookup tool available'
        return $true
    }

    # 4a. OS Resolver
    $osIps = @(Invoke-DnsQuery -Name $testHost -Server '')
    $osOk = ($osIps.Count -gt 0)
    if ($osOk) {
        Add-RawText "OS Resolver ($($script:ToolDns)) for ${testHost}: SUCCESS -> $($osIps -join ',')"
    }
    else {
        Add-RawText "OS Resolver ($($script:ToolDns)) for ${testHost}: FAILED"
    }

    # 4b. Direct DNS Servers
    $servers = @($script:DnsServers -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
    $dirOk = 0
    $dirFirstIp = ''
    foreach ($srv in $servers) {
        $dIps = @(Invoke-DnsQuery -Name $testHost -Server $srv)
        if ($dIps.Count -gt 0) {
            $dirOk++
            if ([string]::IsNullOrEmpty($dirFirstIp)) { $dirFirstIp = $dIps[0] }
            Add-RawText "Direct DNS @${srv} ($($script:ToolDns)) for ${testHost}: SUCCESS -> $($dIps -join ',')"
        }
        else {
            Add-RawText "Direct DNS @${srv} ($($script:ToolDns)) for ${testHost}: FAILED"
        }
    }

    if ((-not $osOk) -and ($dirOk -gt 0)) {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[FAIL]' 'OS DNS failed; direct DNS ok'
        if ($script:HasVpn) {
            $script:DiagLine1 = "WAN transit works, but OS DNS failed for $testHost while direct DNS ($($script:DnsServers)) succeeded."
            $script:DiagLine2 = "Likely broken local or VPN ($($script:VpnDetail)) DNS resolver configuration."
        }
        else {
            $script:DiagLine1 = "WAN transit works, but OS DNS failed for $testHost while direct DNS ($($script:DnsServers)) succeeded."
            $script:DiagLine2 = 'Check configured Windows/router DNS servers or local DNS Client service.'
        }
        $script:ExitCode = 3
        return $false
    }
    elseif ((-not $osOk) -and ($dirOk -eq 0)) {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[FAIL]' 'Both OS and direct DNS failed'
        $script:DiagLine1 = "WAN IPs are reachable, but both OS DNS and direct DNS ($($script:DnsServers)) failed for $testHost."
        $script:DiagLine2 = 'Check outbound port 53 filtering, DNS server availability, or domain validity.'
        $script:ExitCode = 3
        return $false
    }
    elseif ($osOk -and ($servers.Count -gt 0) -and ($dirOk -eq 0)) {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[FAIL]' 'OS ok; all direct DNS failed'
        $script:DiagLine1 = "OS DNS resolved $testHost ($($osIps -join ',')), but all direct --dns servers ($($script:DnsServers)) failed."
        $script:DiagLine2 = 'Configured --dns servers are unreachable or direct outbound DNS (port 53) is blocked.'
        $script:ExitCode = 3
        return $false
    }

    # Check for OS sinkhole/loopback divergence
    if ($osOk -and ($dirOk -gt 0)) {
        $osFirst = $osIps[0]
        $isOsSink = ($osFirst -eq '0.0.0.0' -or $osFirst -like '127.*' -or $osFirst -eq '::' -or $osFirst -eq '::1')
        $isDirSink = ($dirFirstIp -eq '0.0.0.0' -or $dirFirstIp -like '127.*' -or $dirFirstIp -eq '::' -or $dirFirstIp -eq '::1')
        if ($isOsSink -and (-not $isDirSink)) {
            Add-SummaryRow 'Stage 4' 'DNS Resolution' '[FAIL]' "OS DNS diverged ($osFirst vs $dirFirstIp)"
            $script:DiagLine1 = "OS DNS resolved $testHost to sinkhole/loopback $osFirst while direct DNS returned $dirFirstIp."
            $script:DiagLine2 = 'Check Windows hosts file, local DNS filter, or split-horizon/VPN DNS override.'
            $script:ExitCode = 3
            return $false
        }
    }

    if (($servers.Count -gt 0) -and ($dirOk -lt $servers.Count)) {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[WARN]' "OS ok; $dirOk/$($servers.Count) direct DNS ok"
    }
    else {
        Add-SummaryRow 'Stage 4' 'DNS Resolution' '[PASS]' "$testHost resolved (OS + direct)"
    }
    return $true
}

# ---------------------------------------------------------------------------
# Stage 5: L7 Captive Portal & Dual-Path Proxy/HTTPS Check
# ---------------------------------------------------------------------------
function Invoke-Stage5 {
    Write-ProgressMsg 'Stage 5: Captive portal and HTTPS/proxy L7 checks...'
    Add-SectionHeader 'STAGE 5: L7 CAPTIVE PORTAL & HTTPS / PROXY CHECKS'

    if ($script:ToolHttp -eq 'none') {
        Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[SKIP]' 'No HTTP client available'
        Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[SKIP]' 'No HTTP client available'
        return $true
    }

    # 5a. Captive Portal Check
    $cap = Invoke-HttpProbe -Url $script:CaptiveUrl -Mode 'captive'
    $capCode = $cap.StatusCode
    $capSnippet = ($cap.Body -replace '[\r\n]+', ' ')
    if ($capSnippet.Length -gt 256) { $capSnippet = $capSnippet.Substring(0, 256) }
    Add-RawText "Captive Canary URL: $($script:CaptiveUrl)"
    Add-RawText "Result: success=$($cap.Success) http_code=$capCode err=$($cap.Error)"
    Add-RawText "Body snippet: $capSnippet"

    $captiveDetected = $false
    if ($capCode -in @(301, 302, 307, 308)) {
        $captiveDetected = $true
    }
    elseif ($capCode -eq 200) {
        if ($script:CaptiveUrl -like '*hotspot-detect.html*' -and ($cap.Body -notmatch '(?i)Success')) {
            $captiveDetected = $true
        }
        elseif ($script:CaptiveUrl -like '*generate_204*') {
            $captiveDetected = $true
        }
    }

    if ($captiveDetected) {
        Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[FAIL]' "Captive portal detected (HTTP $capCode)"
        Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[SKIP]' 'Skipped due to captive portal'
        $script:DiagLine1 = "Plaintext HTTP canary ($($script:CaptiveUrl)) was intercepted (HTTP $capCode), indicating a captive portal."
        $script:DiagLine2 = 'Open a browser to complete captive portal login/terms, then re-run netdiag.'
        $script:ExitCode = 4
        return $false
    }
    elseif ($capCode -eq 0) {
        Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[WARN]' 'Canary unreachable (HTTP 0)'
    }
    else {
        Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[PASS]' "No captive portal (HTTP $capCode)"
    }

    # 5b. HTTPS / Dual-Path Proxy Check
    if ($script:HasProxy) {
        Add-RawText ''
        Add-RawText "Dual-Path Check (Proxy configured: $($script:ProxyDetail))"

        $viaProxy = Invoke-HttpProbe -Url $script:TestUrl -Mode 'proxy'
        Add-RawText "Via Proxy    ($($script:TestUrl)): success=$($viaProxy.Success) http_code=$($viaProxy.StatusCode) err=$($viaProxy.Error)"

        $viaDirect = Invoke-HttpProbe -Url $script:TestUrl -Mode 'direct'
        Add-RawText "Bypass Proxy ($($script:TestUrl)): success=$($viaDirect.Success) http_code=$($viaDirect.StatusCode) err=$($viaDirect.Error)"

        $pOk = ($viaProxy.Success -and $viaProxy.StatusCode -ge 200 -and $viaProxy.StatusCode -lt 400)
        $dOk = ($viaDirect.Success -and $viaDirect.StatusCode -ge 200 -and $viaDirect.StatusCode -lt 400)

        if ($pOk -and $dOk) {
            Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[PASS]' "Proxy HTTP $($viaProxy.StatusCode); direct HTTP $($viaDirect.StatusCode)"
        }
        elseif ($pOk -and (-not $dOk)) {
            Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[PASS]' "Proxy HTTP $($viaProxy.StatusCode) (direct blocked)"
        }
        elseif ((-not $pOk) -and $dOk) {
            Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[FAIL]' "Proxy fail ($($viaProxy.StatusCode)); direct ok ($($viaDirect.StatusCode))"
            $script:DiagLine1 = "Direct HTTPS to $($script:TestUrl) succeeded (HTTP $($viaDirect.StatusCode)), but proxy path failed (HTTP $($viaProxy.StatusCode))."
            $script:DiagLine2 = 'Broken proxy settings, proxy authentication (407), or unreachable proxy server.'
            $script:ExitCode = 4
            return $false
        }
        else {
            Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[FAIL]' "Proxy ($($viaProxy.StatusCode)) & direct ($($viaDirect.StatusCode)) failed"
            $script:DiagLine1 = "Both proxy (HTTP $($viaProxy.StatusCode)) and direct bypass (HTTP $($viaDirect.StatusCode)) failed for $($script:TestUrl)."
            $script:DiagLine2 = 'Likely upstream TLS/certificate interception, endpoint outage, or L7 firewall block.'
            $script:ExitCode = 4
            return $false
        }
    }
    else {
        $res = Invoke-HttpProbe -Url $script:TestUrl -Mode 'default'
        Add-RawText ''
        Add-RawText "HTTPS Check ($($script:TestUrl)): success=$($res.Success) http_code=$($res.StatusCode) err=$($res.Error)"

        if ($res.Success -and $res.StatusCode -ge 200 -and $res.StatusCode -lt 400) {
            Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[PASS]' "HTTP $($res.StatusCode) ($($script:TestUrl))"
        }
        else {
            Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[FAIL]' "Failed (HTTP $($res.StatusCode))"
            $script:DiagLine1 = "L7/HTTPS request to $($script:TestUrl) failed (HTTP $($res.StatusCode))."
            if (-not [string]::IsNullOrEmpty($res.Error)) {
                $script:DiagLine2 = 'Client detail: ' + (Invoke-RedactText $res.Error)
            }
            else {
                $script:DiagLine2 = 'Likely TLS inspection/certificate error, firewall block, or endpoint failure.'
            }
            $script:ExitCode = 4
            return $false
        }
    }

    return $true
}

# ---------------------------------------------------------------------------
# Report Rendering & Writing
# ---------------------------------------------------------------------------
function Write-FinalReport {
    if ($script:ExitCode -eq 0 -and [string]::IsNullOrEmpty($script:DiagLine1)) {
        $script:DiagLine1 = 'Core network connectivity is healthy across L1-L7.'
        $script:DiagLine2 = 'Review any [WARN] items above if intermittent issues persist.'
    }

    $sb = New-Object 'System.Text.StringBuilder'
    $sb.AppendLine('================================================================================') | Out-Null
    $sb.AppendLine('netdiag - Cross-Platform Client Network Diagnostics') | Out-Null
    $sb.AppendLine("Host: $($script:HostName) | OS: $($script:OsVersion) | Priv: $($script:PrivLabel)") | Out-Null
    $sb.AppendLine("Time: $($script:RunTimestamp) | Report: $($script:OutPath)") | Out-Null
    $sb.AppendLine('================================================================================') | Out-Null
    $sb.AppendLine('STAGE   CHECK                     STATUS  DETAIL') | Out-Null
    $sb.AppendLine('--------------------------------------------------------------------------------') | Out-Null
    foreach ($row in $script:SummaryRows) {
        $sb.AppendLine($row) | Out-Null
    }
    $sb.AppendLine('--------------------------------------------------------------------------------') | Out-Null
    $sb.AppendLine("DIAGNOSIS (Exit Code $($script:ExitCode)):") | Out-Null
    $sb.AppendLine($script:DiagLine1) | Out-Null
    if (-not [string]::IsNullOrEmpty($script:DiagLine2)) {
        $sb.AppendLine($script:DiagLine2) | Out-Null
    }
    $sb.AppendLine("Report file: $($script:OutPath)") | Out-Null
    $sb.AppendLine('================================================================================') | Out-Null

    $summaryText = $sb.ToString()

    # Print verbatim summary to terminal
    [Console]::Out.Write($summaryText)

    # Save verbatim summary + raw sections to --out file (UTF-8 without BOM)
    try {
        $fullReport = $summaryText + $script:RawBuilder.ToString()
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        if ([System.IO.Path]::IsPathRooted($script:OutPath)) {
            $resolvedOut = [System.IO.Path]::GetFullPath($script:OutPath)
        }
        else {
            $resolvedOut = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PWD.Path, $script:OutPath))
        }
        $parentDir = [System.IO.Path]::GetDirectoryName($resolvedOut)
        if (-not [string]::IsNullOrEmpty($parentDir) -and (-not (Test-Path -LiteralPath $parentDir))) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }
        [System.IO.File]::WriteAllText($resolvedOut, $fullReport, $utf8NoBom)
    }
    catch {
        [Console]::Error.WriteLine("Warning: Could not write report file to $($script:OutPath): $($_.Exception.Message)")
    }

    Wait-IfDoubleClicked
}

# ---------------------------------------------------------------------------
# Main Execution Flow
# ---------------------------------------------------------------------------
Parse-CliArgs -RawArgs $args
Resolve-Configuration

Invoke-Stage0

if (-not (Invoke-Stage1)) {
    Add-SummaryRow 'Stage 2' 'Gateway Reachability' '[SKIP]' 'Skipped due to Stage 1 failure'
    Add-SummaryRow 'Stage 2' 'VPN & Proxy Detection' '[SKIP]' 'Skipped due to Stage 1 failure'
    Add-SummaryRow 'Stage 3' 'WAN Transit (L3/L4)' '[SKIP]' 'Skipped due to Stage 1 failure'
    Add-SummaryRow 'Stage 4' 'DNS Resolution' '[SKIP]' 'Skipped due to Stage 1 failure'
    Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[SKIP]' 'Skipped due to Stage 1 failure'
    Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[SKIP]' 'Skipped due to Stage 1 failure'
    Write-FinalReport
    exit $script:ExitCode
}

if (-not (Invoke-Stage2)) {
    Add-SummaryRow 'Stage 3' 'WAN Transit (L3/L4)' '[SKIP]' 'Skipped due to Stage 2 failure'
    Add-SummaryRow 'Stage 4' 'DNS Resolution' '[SKIP]' 'Skipped due to Stage 2 failure'
    Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[SKIP]' 'Skipped due to Stage 2 failure'
    Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[SKIP]' 'Skipped due to Stage 2 failure'
    Write-FinalReport
    exit $script:ExitCode
}

if (-not (Invoke-Stage3)) {
    Add-SummaryRow 'Stage 4' 'DNS Resolution' '[SKIP]' 'Skipped due to Stage 3 failure'
    Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[SKIP]' 'Skipped due to Stage 3 failure'
    Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[SKIP]' 'Skipped due to Stage 3 failure'
    Write-FinalReport
    exit $script:ExitCode
}

if (-not (Invoke-Stage4)) {
    Add-SummaryRow 'Stage 5' 'Captive Portal Check' '[SKIP]' 'Skipped due to Stage 4 failure'
    Add-SummaryRow 'Stage 5' 'HTTPS / Proxy Path' '[SKIP]' 'Skipped due to Stage 4 failure'
    Write-FinalReport
    exit $script:ExitCode
}

Invoke-Stage5 | Out-Null

Write-FinalReport
exit $script:ExitCode
