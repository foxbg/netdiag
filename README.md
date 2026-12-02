# `netdiag` — Cross-Platform Client Network Diagnostic Suite

`netdiag` is a strictly **read-only**, **dependency-free** client network troubleshooting suite built exclusively with native OS scripting and built-in utilities. It diagnoses client connectivity top-to-bottom from L1/L2 (interfaces, IP/DHCP, passive Wi-Fi) through L3/L4 (gateway, VPN, proxy, WAN transit), DNS, captive portals, and L7 HTTPS/TLS.

## Files

| File | Platform | Description |
| :--- | :--- | :--- |
| `netdiag.sh` | Linux & macOS | Strict POSIX `sh` diagnostic script (no Bashisms, no `jq`, no Python/Node). |
| `netdiag.ps1` | Windows 10 & 11 | PowerShell 5.1+ diagnostic script using native NetTCPIP / .NET / WinINet APIs. |
| `netdiag.cmd` | Windows 10 & 11 | 3-line launcher invoking `powershell.exe -NoProfile -ExecutionPolicy Bypass`. |
| `netdiag.conf.example` | All | Documented `KEY=VALUE` configuration template. |

## Quick Start

### Linux / macOS
```sh
chmod +x netdiag.sh
./netdiag.sh
./netdiag.sh --timeout 5 --out /tmp/report.txt
./netdiag.sh --config ./netdiag.conf --quiet
```

### Windows (Double-Click or `cmd.exe`)
Double-click `netdiag.cmd` (the window automatically stays open until you press a key so you can read the summary), or run from `cmd.exe` (exits immediately with no pause):
```bat
netdiag.cmd
netdiag.cmd --timeout 5 --out C:\Temp\report.txt
netdiag.cmd --config .\netdiag.conf --quiet
```

## CLI Flags & Configuration

Precedence is strictly **CLI Flags > Config File > Built-in Defaults**. Copy `netdiag.conf.example` to `./netdiag.conf` for automatic loading, or pass `--config <path>`.

| CLI Flag | Config Key | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config <path>` | *(N/A)* | `./netdiag.conf` (if exists) | Flat `KEY=VALUE` config (`#` comments, blank lines ignored). |
| `--ip <csv>` | `TARGET_IPS` | `1.1.1.1,9.9.9.9` | Comma-separated external IPs for L3/L4 probes. |
| `--dns <csv>` | `DNS_SERVERS` | `1.1.1.1,8.8.8.8` | Direct upstream DNS resolvers compared against OS resolver. |
| `--url <url>` | `TEST_URL` | `https://example.com` | Target HTTPS URL for DNS host + L7/TLS/proxy checks. |
| `--captive-url <url>` | `CAPTIVE_URL` | `http://captive.apple.com/hotspot-detect.html` | Plaintext HTTP canary for captive portal detection. |
| `--timeout <sec>` | `PROBE_TIMEOUT` | `3` | Per-probe timeout in seconds. |
| `--no-redact` | `REDACT_SECRETS` (`1`/`0`) | Redaction ON (`1`) | Disable masking of proxy credentials and Wi-Fi SSIDs. |
| `--out <path>` | *(N/A)* | `./netdiag_YYYYMMDD_HHMMSS.txt` | Report file path (terminal summary + raw `=== SECTION ===` logs). |
| `--quiet` | *(N/A)* | `false` | Suppress live progress lines; print only summary table and diagnosis. |
| `-h`, `--help` | *(N/A)* | — | Print usage help and exit `0`. |

## Deterministic Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | **Healthy** — Core connectivity succeeded (`[WARN]` items allowed). |
| `1` | **L1/L2 / Wi-Fi / Gateway Failure** — No active NIC, disabled radio, unassociated Wi-Fi, missing IP or APIPA (`169.254.x.x`), missing or unreachable default gateway. |
| `2` | **WAN / Routing Failure** — Gateway reachable, but all `TARGET_IPS` failed ICMP and TCP (`443`/`53`) fallbacks (flags active VPN kill-switch/tunnel drops). |
| `3` | **DNS Failure** — WAN reachable, but OS DNS failed, diverged (sinkhole/loopback), or all direct `--dns` queries failed. |
| `4` | **Proxy / VPN / L7 Failure** — Captive portal interception detected, proxy path failed while direct succeeded, or HTTPS/TLS check failed. |
| `64` | **Usage / Config Error** — Invalid arguments, invalid timeout, or missing/unreadable `--config` file. |

## Architecture & Safety Guarantees

1. **Strictly Read-Only:** Never flushes DNS, renews DHCP, bounces interfaces, or executes active Wi-Fi scans (`iw scan`, `netsh wlan show networks`). Safe over live SSH/RDP sessions.
2. **Staged Short-Circuit Pipeline (Stages 0–5):**
   - **Stage 0 (Capability & Passive Profile Audit):** Detects OS, privilege level, and available built-in tools in fallback order (marking unavailable domains `[SKIP]`). Passively inspects shell profile files (`$PROFILE`, `~/.bashrc`, `~/.zshrc`, `~/.profile`) as plain text for `PROXY`/`ServicePointManager`/`Tls` overrides.
   - **Stage 1 (L1/L2 & Conditional Wi-Fi Gate):** Validates NICs, IPv4/IPv6 (flagging `169.254.x.x` APIPA), and default gateway. Runs passive Wi-Fi checks **only** when a wireless adapter exists AND either Wi-Fi holds the default route or no valid IP/gateway is present.
   - **Stage 2 (Gateway, VPN & Proxy Detection):** Probes gateway via ICMP with TCP/ARP fallbacks; detects active VPN interfaces and `0.0.0.0/1` + `128.0.0.0/1` split routes; inspects environment, macOS `scutil --proxy`, Windows `HKCU` WinINet, and WinHTTP proxies.
   - **Stage 3 (L3/L4 WAN Transit):** Probes `TARGET_IPS` via timeout-bounded ICMP with unprivileged TCP `443` then `53` fallback.
   - **Stage 4 (DNS Resolution):** Compares OS resolver against direct upstream `--dns` queries.
   - **Stage 5 (Captive Portal & Dual-Path HTTPS):** Tests `CAPTIVE_URL` without following redirects, then tests `TEST_URL` (testing **both** proxy and proxy-bypass paths whenever a proxy is detected).
3. **Platform Safeguards:**
   - **macOS:** Uses `scutil --nwi`, `scutil --dns`, `scutil --proxy`, and `route -n get default` for structured logic, dumping raw `ifconfig`/`netstat -rn` directly to the report without regex parsing; uses `networksetup` + `system_profiler SPAirPortDataType` instead of the removed `airport` binary.
   - **Windows:** Uses locale-independent `Get-NetAdapter` for Wi-Fi state decisions while appending raw `netsh wlan show interfaces` output for human review; launches via `powershell.exe -NoProfile -ExecutionPolicy Bypass` to prevent offline `$PROFILE` hangs.
4. **Secret Redaction (ON by default):** Masks URL credentials (`scheme://user:pass@host` -> `scheme://[REDACTED]@host`) and Wi-Fi SSIDs (`MyWiFi` -> `MyW*** [REDACTED]`) in both terminal and report outputs unless `--no-redact` is specified.

## License

MIT — see [LICENSE](LICENSE).

