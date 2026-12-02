#!/bin/sh
# netdiag.sh - Cross-Platform Client Network Diagnostic Suite (Linux & macOS)
# Strictly POSIX sh, read-only, dependency-free (OS built-ins only).
#
# Exit Codes:
#   0  - Healthy (core connectivity works; [WARN] allowed)
#   1  - L1/L2 / Wi-Fi / Gateway failure
#   2  - WAN / Routing failure
#   3  - DNS failure
#   4  - Proxy / VPN / L7 / Captive Portal failure
#   64 - Usage or unreadable --config error

set -u

# ---------------------------------------------------------------------------
# Built-in Defaults
# ---------------------------------------------------------------------------
DEFAULT_TARGET_IPS="1.1.1.1,9.9.9.9"
DEFAULT_DNS_SERVERS="1.1.1.1,8.8.8.8"
DEFAULT_TEST_URL="https://example.com"
DEFAULT_CAPTIVE_URL="http://captive.apple.com/hotspot-detect.html"
DEFAULT_PROBE_TIMEOUT="3"
DEFAULT_REDACT_SECRETS="1"

# Active configuration (filled via Defaults -> Config File -> CLI Flags)
TARGET_IPS="$DEFAULT_TARGET_IPS"
DNS_SERVERS="$DEFAULT_DNS_SERVERS"
TEST_URL="$DEFAULT_TEST_URL"
CAPTIVE_URL="$DEFAULT_CAPTIVE_URL"
PROBE_TIMEOUT="$DEFAULT_PROBE_TIMEOUT"
REDACT_SECRETS="$DEFAULT_REDACT_SECRETS"
OUT_PATH=""
QUIET=0

# CLI override trackers
CLI_CONFIG=""
CLI_CONFIG_SET=0
CLI_TARGET_IPS=""
CLI_TARGET_IPS_SET=0
CLI_DNS_SERVERS=""
CLI_DNS_SERVERS_SET=0
CLI_TEST_URL=""
CLI_TEST_URL_SET=0
CLI_CAPTIVE_URL=""
CLI_CAPTIVE_URL_SET=0
CLI_PROBE_TIMEOUT=""
CLI_PROBE_TIMEOUT_SET=0
CLI_NO_REDACT=0
CLI_OUT_PATH=""
CLI_OUT_PATH_SET=0

# Runtime state
OS_FAMILY="Unknown"
OS_VERSION="Unknown"
HOST_NAME="unknown"
PRIV_LABEL="Standard User"
RUN_TIMESTAMP=""
EXIT_CODE=0
DIAG_LINE1=""
DIAG_LINE2=""

# Tool capabilities
TOOL_NET="none"
TOOL_WIFI="none"
TOOL_PING="none"
TOOL_TCP="none"
TOOL_DNS_OS="none"
TOOL_DNS_DIRECT="none"
TOOL_HTTP="none"

# Cross-stage state
DEFAULT_GW=""
DEFAULT_IFACE=""
PRIMARY_IP=""
HAS_ACTIVE_NIC=0
HAS_VALID_IP=0
HAS_APIPA_ONLY=0
HAS_WIFI=0
WIFI_IFACE=""
WIFI_SSID=""
WIFI_SSID_MASKED=""
HAS_VPN=0
VPN_DETAIL=""
HAS_PROXY=0
PROXY_DETAIL=""
MACOS_PROXY_URL=""

# Temp files for building report cleanly without huge shell variable buffers
TMP_DIR=""
SUMMARY_ROWS_FILE=""
RAW_SECTIONS_FILE=""

# ---------------------------------------------------------------------------
# Cleanup & Usage Helpers
# ---------------------------------------------------------------------------
# Invoked indirectly via trap
# shellcheck disable=SC2329
cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT HUP INT TERM

usage() {
    cat <<'EOF'
Usage: netdiag.sh [OPTIONS]

Read-only client network diagnostic suite for Linux and macOS.
Precedence: CLI Flags > Config File > Built-in Defaults.

Options:
  --config <path>       Flat KEY=VALUE config file (default: ./netdiag.conf if present)
  --ip <csv>            External IPs for L3/L4 probes (default: 1.1.1.1,9.9.9.9)
  --dns <csv>           Direct upstream DNS servers (default: 1.1.1.1,8.8.8.8)
  --url <url>           Target HTTPS URL for L7/TLS checks (default: https://example.com)
  --captive-url <url>   Plaintext HTTP captive portal canary URL
  --timeout <sec>       Per-probe timeout in seconds (default: 3)
  --no-redact           Disable redaction of proxy credentials and Wi-Fi SSIDs
  --out <path>          Output report path (default: ./netdiag_YYYYMMDD_HHMMSS.txt)
  --quiet               Suppress progress output; print only summary and diagnosis
  -h, --help            Show this help message and exit 0

Exit Codes:
  0  Healthy (warnings allowed)
  1  L1/L2 / Wi-Fi / Gateway failure
  2  WAN / Routing failure
  3  DNS failure
  4  Proxy / VPN / Captive Portal / HTTPS failure
  64 Usage or unreadable --config error
EOF
}

progress() {
    if [ "$QUIET" -eq 0 ]; then
        printf '[*] %s\n' "$1" >&2
    fi
}

die_usage() {
    printf 'Error: %s\n' "$1" >&2
    printf 'Run "%s --help" for usage.\n' "$0" >&2
    exit 64
}

# ---------------------------------------------------------------------------
# String, Redaction & Validation Utilities (Strict POSIX)
# ---------------------------------------------------------------------------
is_pos_int() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        0) return 1 ;;
        *) return 0 ;;
    esac
}

trim_ws() {
    printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

# Mask a Wi-Fi SSID: MyWiFi -> MyW*** [REDACTED]
mask_ssid_value() {
    _ms_val="$1"
    if [ "$REDACT_SECRETS" -eq 0 ] || [ -z "$_ms_val" ]; then
        printf '%s' "$_ms_val"
        return 0
    fi
    _ms_len=$(printf '%s' "$_ms_val" | wc -c | tr -d '[:space:]')
    if [ "$_ms_len" -gt 3 ]; then
        _ms_prefix=$(printf '%s' "$_ms_val" | cut -c1-3)
    else
        _ms_prefix=$(printf '%s' "$_ms_val" | cut -c1-1)
    fi
    printf '%s*** [REDACTED]' "$_ms_prefix"
}

# Redact proxy credentials and Wi-Fi SSIDs from stdin -> stdout
redact_stream() {
    if [ "$REDACT_SECRETS" -eq 0 ]; then
        cat
        return 0
    fi
    # 1. Redact scheme://user:pass@host -> scheme://[REDACTED]@host
    # 2. Redact labeled SSID/ESSID lines
    # 3. Redact password fields in proxy output
    awk '
    function mask_ssid(s,   p) {
        gsub(/^[ \t]+|[ \t]+$/, "", s)
        gsub(/^"|"$/, "", s)
        if (length(s) == 0) return s
        if (length(s) > 3) p = substr(s, 1, 3)
        else p = substr(s, 1, 1)
        return p "*** [REDACTED]"
    }
    BEGIN { next_is_sp_ssid = 0 }
    {
        line = $0
        # Redact credentials in URLs: scheme://userinfo@host
        out = ""
        rem = line
        while (match(rem, /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\/@ \t]+@/)) {
            pre = substr(rem, 1, RSTART - 1)
            tok = substr(rem, RSTART, RLENGTH)
            rem = substr(rem, RSTART + RLENGTH)
            idx = index(tok, "://")
            scheme = substr(tok, 1, idx + 2)
            out = out pre scheme "[REDACTED]@"
        }
        line = out rem
        # macOS system_profiler SPAirPortDataType: line right after Current Network Information:
        if (next_is_sp_ssid == 1) {
            next_is_sp_ssid = 0
            if (match(line, /^[ \t]+[^:]+:[ \t]*$/)) {
                match(line, /^[ \t]+/)
                indent = substr(line, 1, RLENGTH)
                val = substr(line, RLENGTH + 1)
                sub(/:[ \t]*$/, "", val)
                if (val != "") {
                    line = indent mask_ssid(val) ":"
                }
            }
        }
        if (match(line, /^[ \t]*Current Network Information:[ \t]*$/)) {
            next_is_sp_ssid = 1
        }
        # Redact known Wi-Fi SSID label patterns
        if (match(line, /^[ \t]*(SSID|Current Wi-Fi Network|Current AirPort Network|GENERAL\.CONNECTION)[ \t]*:[ \t]*/)) {
            prefix = substr(line, 1, RLENGTH)
            val = substr(line, RLENGTH + 1)
            if (val != "" && val != "--" && index(val, "not associated") == 0) {
                line = prefix mask_ssid(val)
            }
        } else if (match(line, /^[^:]+:wifi:connected:/)) {
            # nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status
            prefix = substr(line, 1, RLENGTH)
            val = substr(line, RLENGTH + 1)
            if (val != "" && val != "--") {
                line = prefix mask_ssid(val)
            }
        } else if (match(line, /ESSID:"[^"]*"/)) {
            pre = substr(line, 1, RSTART - 1)
            tok = substr(line, RSTART, RLENGTH)
            post = substr(line, RSTART + RLENGTH)
            val = substr(tok, 8, length(tok) - 8)
            line = pre "ESSID:\"" mask_ssid(val) "\"" post
        } else if (match(line, /^[ \t]*(HTTPPassword|HTTPSPassword|SOCKSPassword|ProxyPassword|Password)[ \t]*:[ \t]*/)) {
            prefix = substr(line, 1, RLENGTH)
            line = prefix "[REDACTED]"
        }
        print line
    }'
}

redact_string() {
    printf '%s' "$1" | redact_stream
}

# Truncate detail text to 38 chars so table stays within 80 columns
trunc_detail() {
    _td_s=$(printf '%s' "$1" | tr '\r\n\t' '   ')
    _td_len=$(printf '%s' "$_td_s" | wc -c | tr -d '[:space:]')
    if [ "$_td_len" -gt 38 ]; then
        printf '%s...' "$(printf '%s' "$_td_s" | cut -c1-35)"
    else
        printf '%s' "$_td_s"
    fi
}

add_row() {
    _ar_stage="$1"
    _ar_check="$2"
    _ar_status="$3"
    _ar_detail=$(redact_string "$4")
    _ar_detail=$(trunc_detail "$_ar_detail")
    printf '%-7s %-25s %-6s  %s\n' "$_ar_stage" "$_ar_check" "$_ar_status" "$_ar_detail" >> "$SUMMARY_ROWS_FILE"
}

append_section_header() {
    printf '\n=== %s ===\n' "$1" >> "$RAW_SECTIONS_FILE"
}

append_raw_text() {
    printf '%s\n' "$1" | redact_stream >> "$RAW_SECTIONS_FILE"
}

# Run a command and append its redacted output under a labeled command line
run_and_log() {
    _ral_label="$1"
    shift
    printf '$ %s\n' "$_ral_label" >> "$RAW_SECTIONS_FILE"
    "$@" 2>&1 | redact_stream >> "$RAW_SECTIONS_FILE"
    _ral_rc=$?
    printf '\n' >> "$RAW_SECTIONS_FILE"
    return "$_ral_rc"
}

# Extract hostname from a URL (handles http/https, userinfo, IPv6, port, path)
extract_url_host() {
    _eu_url="$1"
    # Strip scheme
    _eu_rest="${_eu_url#*://}"
    # Strip path/query/fragment
    _eu_hostport="${_eu_rest%%/*}"
    _eu_hostport="${_eu_hostport%%\?*}"
    _eu_hostport="${_eu_hostport%%#*}"
    # Strip userinfo if any
    case "$_eu_hostport" in
        *@*) _eu_hostport="${_eu_hostport#*@}" ;;
    esac
    # Handle bracketed IPv6 [::1]:8080
    case "$_eu_hostport" in
        \[*\]*)
            _eu_host="${_eu_hostport#\[}"
            _eu_host="${_eu_host%%\]*}"
            ;;
        *)
            _eu_host="${_eu_hostport%%:*}"
            ;;
    esac
    printf '%s' "$_eu_host"
}

is_ip_literal() {
    _ip_val="$1"
    # IPv4 check
    case "$_ip_val" in
        *[!0-9.:a-fA-F]*) return 1 ;;
    esac
    # Simple IPv4 four-octet check
    if printf '%s\n' "$_ip_val" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        return 0
    fi
    # IPv6 contains at least two colons
    case "$_ip_val" in
        *:*:*) return 0 ;;
    esac
    return 1
}

# ---------------------------------------------------------------------------
# CLI Argument & Config File Parsing
# ---------------------------------------------------------------------------
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            --config)
                [ $# -ge 2 ] || die_usage "--config requires a file path"
                CLI_CONFIG="$2"
                CLI_CONFIG_SET=1
                shift 2
                ;;
            --config=*)
                CLI_CONFIG="${1#*=}"
                CLI_CONFIG_SET=1
                shift
                ;;
            --ip)
                [ $# -ge 2 ] || die_usage "--ip requires a comma-separated IP list"
                CLI_TARGET_IPS="$2"
                CLI_TARGET_IPS_SET=1
                shift 2
                ;;
            --ip=*)
                CLI_TARGET_IPS="${1#*=}"
                CLI_TARGET_IPS_SET=1
                shift
                ;;
            --dns)
                [ $# -ge 2 ] || die_usage "--dns requires a comma-separated DNS list"
                CLI_DNS_SERVERS="$2"
                CLI_DNS_SERVERS_SET=1
                shift 2
                ;;
            --dns=*)
                CLI_DNS_SERVERS="${1#*=}"
                CLI_DNS_SERVERS_SET=1
                shift
                ;;
            --url)
                [ $# -ge 2 ] || die_usage "--url requires a URL"
                CLI_TEST_URL="$2"
                CLI_TEST_URL_SET=1
                shift 2
                ;;
            --url=*)
                CLI_TEST_URL="${1#*=}"
                CLI_TEST_URL_SET=1
                shift
                ;;
            --captive-url)
                [ $# -ge 2 ] || die_usage "--captive-url requires a URL"
                CLI_CAPTIVE_URL="$2"
                CLI_CAPTIVE_URL_SET=1
                shift 2
                ;;
            --captive-url=*)
                CLI_CAPTIVE_URL="${1#*=}"
                CLI_CAPTIVE_URL_SET=1
                shift
                ;;
            --timeout)
                [ $# -ge 2 ] || die_usage "--timeout requires a positive integer"
                CLI_PROBE_TIMEOUT="$2"
                CLI_PROBE_TIMEOUT_SET=1
                shift 2
                ;;
            --timeout=*)
                CLI_PROBE_TIMEOUT="${1#*=}"
                CLI_PROBE_TIMEOUT_SET=1
                shift
                ;;
            --no-redact)
                CLI_NO_REDACT=1
                shift
                ;;
            --out)
                [ $# -ge 2 ] || die_usage "--out requires an output file path"
                CLI_OUT_PATH="$2"
                CLI_OUT_PATH_SET=1
                shift 2
                ;;
            --out=*)
                CLI_OUT_PATH="${1#*=}"
                CLI_OUT_PATH_SET=1
                shift
                ;;
            --quiet)
                QUIET=1
                shift
                ;;
            *)
                die_usage "Unknown argument: $1"
                ;;
        esac
    done
}

load_config_file() {
    _cfg_file="$1"
    if [ ! -f "$_cfg_file" ] || [ ! -r "$_cfg_file" ]; then
        die_usage "Config file is missing or unreadable: $_cfg_file"
    fi

    # Parse flat KEY=VALUE safely without executing the file
    while IFS= read -r _cfg_line || [ -n "$_cfg_line" ]; do
        # Strip trailing CR (CRLF compatibility)
        _cfg_line=$(printf '%s' "$_cfg_line" | tr -d '\r')
        # Trim leading/trailing whitespace
        _cfg_trimmed=$(trim_ws "$_cfg_line")
        # Skip blank lines and comments
        case "$_cfg_trimmed" in
            ''|'#'*) continue ;;
        esac
        # Must contain '='
        case "$_cfg_trimmed" in
            *=*) ;;
            *) continue ;;
        esac
        _cfg_key=$(trim_ws "${_cfg_trimmed%%=*}")
        _cfg_val=$(trim_ws "${_cfg_trimmed#*=}")
        case "$_cfg_key" in
            TARGET_IPS)     TARGET_IPS="$_cfg_val" ;;
            DNS_SERVERS)    DNS_SERVERS="$_cfg_val" ;;
            TEST_URL)       TEST_URL="$_cfg_val" ;;
            CAPTIVE_URL)    CAPTIVE_URL="$_cfg_val" ;;
            PROBE_TIMEOUT)  PROBE_TIMEOUT="$_cfg_val" ;;
            REDACT_SECRETS) REDACT_SECRETS="$_cfg_val" ;;
            *) ;;
        esac
    done < "$_cfg_file"
}

resolve_configuration() {
    if [ "$CLI_CONFIG_SET" -eq 1 ]; then
        load_config_file "$CLI_CONFIG"
    elif [ -f "./netdiag.conf" ] && [ -r "./netdiag.conf" ]; then
        load_config_file "./netdiag.conf"
    fi

    # Overlay CLI flags (CLI > Config > Defaults)
    [ "$CLI_TARGET_IPS_SET" -eq 1 ] && TARGET_IPS="$CLI_TARGET_IPS"
    [ "$CLI_DNS_SERVERS_SET" -eq 1 ] && DNS_SERVERS="$CLI_DNS_SERVERS"
    [ "$CLI_TEST_URL_SET" -eq 1 ] && TEST_URL="$CLI_TEST_URL"
    [ "$CLI_CAPTIVE_URL_SET" -eq 1 ] && CAPTIVE_URL="$CLI_CAPTIVE_URL"
    [ "$CLI_PROBE_TIMEOUT_SET" -eq 1 ] && PROBE_TIMEOUT="$CLI_PROBE_TIMEOUT"
    [ "$CLI_NO_REDACT" -eq 1 ] && REDACT_SECRETS="0"

    if ! is_pos_int "$PROBE_TIMEOUT"; then
        die_usage "Invalid timeout value: $PROBE_TIMEOUT (must be a positive integer)"
    fi
    case "$REDACT_SECRETS" in
        0|1) ;;
        *) die_usage "Invalid REDACT_SECRETS value: $REDACT_SECRETS (must be 0 or 1)" ;;
    esac

    RUN_TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || date)
    if [ "$CLI_OUT_PATH_SET" -eq 1 ]; then
        OUT_PATH="$CLI_OUT_PATH"
    else
        _ts_file=$(date '+%Y%m%d_%H%M%S' 2>/dev/null || printf 'report')
        OUT_PATH="./netdiag_${_ts_file}.txt"
    fi
}

# ---------------------------------------------------------------------------
# Probe Primitives (OS-Aware, Privilege-Aware, Timeout-Bounded)
# ---------------------------------------------------------------------------
probe_icmp() {
    _pi_target="$1"
    if [ "$TOOL_PING" = "none" ]; then
        return 1
    fi
    if [ "$OS_FAMILY" = "Darwin" ]; then
        _pi_ms=$((PROBE_TIMEOUT * 1000))
        ping -c 1 -W "$_pi_ms" "$_pi_target" >/dev/null 2>&1
        return $?
    else
        ping -c 1 -W "$PROBE_TIMEOUT" "$_pi_target" >/dev/null 2>&1
        return $?
    fi
}

probe_tcp() {
    _pt_host="$1"
    _pt_port="$2"
    if [ "$TOOL_TCP" = "nc" ]; then
        nc -z -w "$PROBE_TIMEOUT" "$_pt_host" "$_pt_port" >/dev/null 2>&1
        return $?
    elif [ "$TOOL_TCP" = "curl" ]; then
        # curl telnet:// returns 0 on EOF after TCP connect succeeds
        curl -s --connect-timeout "$PROBE_TIMEOUT" -m "$PROBE_TIMEOUT" --noproxy "*" "telnet://${_pt_host}:${_pt_port}" </dev/null >/dev/null 2>&1
        _pt_rc=$?
        if [ "$_pt_rc" -eq 0 ]; then
            return 0
        fi
        # Secondary check for port 443: curl HTTPS returns non-7/non-28 (e.g., 60 TLS mismatch) when TCP connected
        if [ "$_pt_port" = "443" ]; then
            curl -s -o /dev/null --connect-timeout "$PROBE_TIMEOUT" -m "$PROBE_TIMEOUT" --noproxy "*" "https://${_pt_host}:443/" >/dev/null 2>&1
            _pt_rc2=$?
            case "$_pt_rc2" in
                0|35|51|52|56|60) return 0 ;;
                *) return 1 ;;
            esac
        fi
        return 1
    fi
    return 1
}

# Resolve hostname using OS resolver -> prints IP(s) on stdout, returns 0 on success
dns_resolve_os() {
    _do_host="$1"
    _do_ips=""
    case "$TOOL_DNS_OS" in
        dig)
            _do_ips=$(dig +short +tries=1 +time="$PROBE_TIMEOUT" "$_do_host" A 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')
            if [ -z "$_do_ips" ]; then
                _do_ips=$(dig +short +tries=1 +time="$PROBE_TIMEOUT" "$_do_host" AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$')
            fi
            ;;
        host)
            _do_ips=$(host -W "$PROBE_TIMEOUT" "$_do_host" 2>/dev/null | awk '/has address/ {print $4} /has IPv6 address/ {print $5}')
            ;;
        nslookup)
            _do_ips=$(nslookup -timeout="$PROBE_TIMEOUT" "$_do_host" 2>/dev/null | awk '
                /^Name:/ { found=1; next }
                found && /^Address/ {
                    sub(/^Address[^:]*:[ \t]*/, "")
                    sub(/#.*/, "")
                    if ($0 != "") print $0
                }')
            ;;
        getent)
            _do_ips=$(getent hosts "$_do_host" 2>/dev/null | awk '{print $1}')
            ;;
        *)
            return 2
            ;;
    esac
    if [ -n "$_do_ips" ]; then
        printf '%s\n' "$_do_ips"
        return 0
    fi
    return 1
}

# Resolve hostname directly against a specific DNS server IP
dns_resolve_direct() {
    _dd_host="$1"
    _dd_server="$2"
    _dd_ips=""
    case "$TOOL_DNS_DIRECT" in
        dig)
            _dd_ips=$(dig +short +tries=1 +time="$PROBE_TIMEOUT" "@${_dd_server}" "$_dd_host" A 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')
            if [ -z "$_dd_ips" ]; then
                _dd_ips=$(dig +short +tries=1 +time="$PROBE_TIMEOUT" "@${_dd_server}" "$_dd_host" AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$')
            fi
            ;;
        host)
            _dd_ips=$(host -W "$PROBE_TIMEOUT" "$_dd_host" "$_dd_server" 2>/dev/null | awk '/has address/ {print $4} /has IPv6 address/ {print $5}')
            ;;
        nslookup)
            _dd_ips=$(nslookup -timeout="$PROBE_TIMEOUT" "$_dd_host" "$_dd_server" 2>/dev/null | awk '
                /^Name:/ { found=1; next }
                found && /^Address/ {
                    sub(/^Address[^:]*:[ \t]*/, "")
                    sub(/#.*/, "")
                    if ($0 != "") print $0
                }')
            ;;
        *)
            return 2
            ;;
    esac
    if [ -n "$_dd_ips" ]; then
        printf '%s\n' "$_dd_ips"
        return 0
    fi
    return 1
}

# ---------------------------------------------------------------------------
# Stage 0: Capability Discovery & Passive Profile Audit
# ---------------------------------------------------------------------------
run_stage0() {
    progress "Stage 0: Capability discovery and passive profile audit..."
    append_section_header "STAGE 0: CAPABILITY DISCOVERY & PROFILE AUDIT"

    OS_FAMILY=$(uname -s 2>/dev/null || printf 'Unknown')
    HOST_NAME=$(hostname 2>/dev/null || uname -n 2>/dev/null || printf 'unknown')
    _uid=$(id -u 2>/dev/null || printf '1000')
    if [ "$_uid" = "0" ]; then
        PRIV_LABEL="Root (euid 0)"
    else
        PRIV_LABEL="Standard User"
    fi

    if [ "$OS_FAMILY" = "Linux" ]; then
        if [ -r /etc/os-release ]; then
            _pretty=$(awk -F= '/^PRETTY_NAME=/ { gsub(/^"|"$/, "", $2); print $2; exit }' /etc/os-release)
            OS_VERSION="${_pretty:-Linux $(uname -r)}"
        else
            OS_VERSION="Linux $(uname -r 2>/dev/null || true)"
        fi
    elif [ "$OS_FAMILY" = "Darwin" ]; then
        _mac_ver=$(sw_vers -productVersion 2>/dev/null || uname -r 2>/dev/null)
        OS_VERSION="macOS ${_mac_ver}"
    else
        OS_VERSION="${OS_FAMILY} $(uname -r 2>/dev/null || true)"
    fi

    # Tool discovery in strict fallback order
    if [ "$OS_FAMILY" = "Darwin" ]; then
        if command -v scutil >/dev/null 2>&1 && command -v route >/dev/null 2>&1; then
            TOOL_NET="scutil+route"
        elif command -v ifconfig >/dev/null 2>&1 && command -v netstat >/dev/null 2>&1; then
            TOOL_NET="ifconfig+netstat"
        fi

        if command -v networksetup >/dev/null 2>&1 && command -v system_profiler >/dev/null 2>&1; then
            TOOL_WIFI="networksetup+system_profiler"
        elif command -v networksetup >/dev/null 2>&1; then
            TOOL_WIFI="networksetup"
        fi

        command -v ping >/dev/null 2>&1 && TOOL_PING="ping"
        if command -v nc >/dev/null 2>&1; then
            TOOL_TCP="nc"
        elif command -v curl >/dev/null 2>&1; then
            TOOL_TCP="curl"
        fi

        if command -v dig >/dev/null 2>&1; then
            TOOL_DNS_OS="dig"; TOOL_DNS_DIRECT="dig"
        elif command -v host >/dev/null 2>&1; then
            TOOL_DNS_OS="host"; TOOL_DNS_DIRECT="host"
        elif command -v nslookup >/dev/null 2>&1; then
            TOOL_DNS_OS="nslookup"; TOOL_DNS_DIRECT="nslookup"
        fi

        if command -v curl >/dev/null 2>&1; then
            TOOL_HTTP="curl"
        elif command -v wget >/dev/null 2>&1; then
            TOOL_HTTP="wget"
        fi
    else
        # Linux (and generic POSIX fallback)
        if command -v ip >/dev/null 2>&1; then
            TOOL_NET="ip"
        elif command -v ifconfig >/dev/null 2>&1 && command -v netstat >/dev/null 2>&1; then
            TOOL_NET="ifconfig+netstat"
        fi

        if command -v nmcli >/dev/null 2>&1; then
            TOOL_WIFI="nmcli"
        elif command -v iw >/dev/null 2>&1; then
            if command -v rfkill >/dev/null 2>&1; then
                TOOL_WIFI="iw+rfkill"
            else
                TOOL_WIFI="iw"
            fi
        elif [ -r /proc/net/wireless ]; then
            TOOL_WIFI="proc-wireless"
        fi

        command -v ping >/dev/null 2>&1 && TOOL_PING="ping"
        if command -v nc >/dev/null 2>&1; then
            TOOL_TCP="nc"
        elif command -v curl >/dev/null 2>&1; then
            TOOL_TCP="curl"
        fi

        if command -v dig >/dev/null 2>&1; then
            TOOL_DNS_OS="dig"; TOOL_DNS_DIRECT="dig"
        elif command -v host >/dev/null 2>&1; then
            TOOL_DNS_OS="host"; TOOL_DNS_DIRECT="host"
        elif command -v nslookup >/dev/null 2>&1; then
            TOOL_DNS_OS="nslookup"; TOOL_DNS_DIRECT="nslookup"
        elif command -v getent >/dev/null 2>&1; then
            TOOL_DNS_OS="getent"; TOOL_DNS_DIRECT="none"
        fi

        if command -v curl >/dev/null 2>&1; then
            TOOL_HTTP="curl"
        elif command -v wget >/dev/null 2>&1; then
            TOOL_HTTP="wget"
        fi
    fi

    append_raw_text "OS Family      : $OS_FAMILY"
    append_raw_text "OS Version     : $OS_VERSION"
    append_raw_text "Hostname       : $HOST_NAME"
    append_raw_text "Privilege      : $PRIV_LABEL"
    append_raw_text "Tools Resolved : net=$TOOL_NET wifi=$TOOL_WIFI ping=$TOOL_PING tcp=$TOOL_TCP dns_os=$TOOL_DNS_OS dns_direct=$TOOL_DNS_DIRECT http=$TOOL_HTTP"
    append_raw_text "Config Targets : TARGET_IPS=$TARGET_IPS DNS_SERVERS=$DNS_SERVERS TEST_URL=$TEST_URL CAPTIVE_URL=$CAPTIVE_URL TIMEOUT=${PROBE_TIMEOUT}s REDACT=$REDACT_SECRETS"

    # Passive profile/rc audit for proxy/TLS overrides
    _prof_hits=""
    _prof_files=""
    if [ -n "${HOME:-}" ]; then
        for _pf in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile" "$HOME/.bash_profile" "$HOME/.zprofile"; do
            if [ -f "$_pf" ] && [ -r "$_pf" ]; then
                _match=$(grep -inE '(^|[^A-Za-z0-9_])(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|FTP_PROXY|PROXY|ServicePointManager|Tls|SSL_CERT_FILE|CURL_CA_BUNDLE|NODE_EXTRA_CA_CERTS)[[:space:]]*(=|:|\.)' "$_pf" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' || true)
                if [ -n "$_match" ]; then
                    _prof_files="${_prof_files} $(basename "$_pf")"
                    _prof_hits="${_prof_hits}
File: $_pf
$_match"
                fi
            fi
        done
    fi

    if [ -n "$_prof_hits" ]; then
        append_raw_text ""
        append_raw_text "Passive Shell Profile Override Matches:$_prof_hits"
        _pf_clean=$(trim_ws "$_prof_files")
        add_row "Stage 0" "Capability & Profile" "[WARN]" "Overrides in: $_pf_clean"
    else
        append_raw_text "Passive Shell Profile Audit: No proxy/TLS overrides found."
        add_row "Stage 0" "Capability & Profile" "[PASS]" "Tools ok; no profile overrides"
    fi
}

# ---------------------------------------------------------------------------
# Stage 1: L1/L2 Host, Interface & Conditional Wi-Fi Gate
# ---------------------------------------------------------------------------
linux_detect_wifi_iface() {
    # 1. Check sysfs (100% passive, zero external deps)
    for _wpath in /sys/class/net/*/wireless /sys/class/net/*/phy80211; do
        if [ -e "$_wpath" ]; then
            _wdir="${_wpath%/*}"
            WIFI_IFACE="${_wdir##*/}"
            HAS_WIFI=1
            return 0
        fi
    done
    # 2. Check nmcli (passive device status)
    if command -v nmcli >/dev/null 2>&1; then
        _nm_w=$(nmcli -t -f DEVICE,TYPE device status 2>/dev/null | awk -F: '$2=="wifi" {print $1; exit}')
        if [ -n "$_nm_w" ]; then
            WIFI_IFACE="$_nm_w"
            HAS_WIFI=1
            return 0
        fi
    fi
    # 3. Check iw dev (passive)
    if command -v iw >/dev/null 2>&1; then
        _iw_w=$(iw dev 2>/dev/null | awk '/Interface/ {print $2; exit}')
        if [ -n "$_iw_w" ]; then
            WIFI_IFACE="$_iw_w"
            HAS_WIFI=1
            return 0
        fi
    fi
    # 4. Check /proc/net/wireless
    if [ -r /proc/net/wireless ]; then
        _pw_w=$(awk -F: 'NR>2 && $1 ~ /[a-zA-Z0-9]/ { gsub(/^[ \t]+|[ \t]+$/, "", $1); print $1; exit }' /proc/net/wireless)
        if [ -n "$_pw_w" ]; then
            WIFI_IFACE="$_pw_w"
            HAS_WIFI=1
            return 0
        fi
    fi
    return 1
}

macos_detect_wifi_iface() {
    if command -v networksetup >/dev/null 2>&1; then
        _mac_w=$(networksetup -listallhardwareports 2>/dev/null | awk '
            /Hardware Port: (Wi-Fi|AirPort)/ { found=1; next }
            found && /Device:/ { print $2; exit }
            /^$/ { found=0 }')
        if [ -n "$_mac_w" ]; then
            WIFI_IFACE="$_mac_w"
            HAS_WIFI=1
            return 0
        fi
    fi
    return 1
}

run_stage1_wifi() {
    if [ "$HAS_WIFI" -eq 0 ]; then
        add_row "Stage 1" "Wi-Fi Diagnostics" "[SKIP]" "No wireless adapter detected"
        return 0
    fi

    # Conditional trigger: Wi-Fi holds default route OR no valid IP / APIPA / no default gateway
    _trigger_wifi=0
    if [ -n "$DEFAULT_IFACE" ] && [ "$DEFAULT_IFACE" = "$WIFI_IFACE" ]; then
        _trigger_wifi=1
    elif [ "$HAS_VALID_IP" -eq 0 ] || [ "$HAS_APIPA_ONLY" -eq 1 ] || [ -z "$DEFAULT_GW" ]; then
        _trigger_wifi=1
    fi

    if [ "$_trigger_wifi" -eq 0 ]; then
        add_row "Stage 1" "Wi-Fi Diagnostics" "[SKIP]" "Non-Wi-Fi default route ($DEFAULT_IFACE)"
        return 0
    fi

    append_section_header "STAGE 1B: CONDITIONAL WI-FI DIAGNOSTICS (PASSIVE ONLY)"

    if [ "$OS_FAMILY" = "Darwin" ]; then
        _w_power=""
        _w_net=""
        _w_rssi=""
        if command -v networksetup >/dev/null 2>&1; then
            run_and_log "networksetup -listallhardwareports" networksetup -listallhardwareports || true
            _w_power=$(networksetup -getairportpower "$WIFI_IFACE" 2>&1 || true)
            append_raw_text "\$ networksetup -getairportpower $WIFI_IFACE"
            append_raw_text "$_w_power"
            _w_net=$(networksetup -getairportnetwork "$WIFI_IFACE" 2>&1 || true)
            append_raw_text "\$ networksetup -getairportnetwork $WIFI_IFACE"
            append_raw_text "$_w_net"
        fi
        if command -v system_profiler >/dev/null 2>&1; then
            _sp_out=$(system_profiler SPAirPortDataType 2>&1 || true)
            append_raw_text "\$ system_profiler SPAirPortDataType"
            append_raw_text "$_sp_out"
            _w_rssi=$(printf '%s\n' "$_sp_out" | awk '/Signal \/ Noise:/ {
                for (i=1; i<=NF; i++) if ($i ~ /^-[0-9]+$/) { print $i; exit }
            }')
        fi

        if printf '%s' "$_w_power" | grep -qi ': Off'; then
            add_row "Stage 1" "Wi-Fi Diagnostics" "[FAIL]" "Wi-Fi radio is turned Off ($WIFI_IFACE)"
            DIAG_LINE1="Wi-Fi radio on $WIFI_IFACE is powered off."
            DIAG_LINE2="Enable Wi-Fi on the host and re-run netdiag."
            return 1
        fi

        if printf '%s' "$_w_net" | grep -qi 'not associated'; then
            add_row "Stage 1" "Wi-Fi Diagnostics" "[FAIL]" "Wi-Fi not associated ($WIFI_IFACE)"
            DIAG_LINE1="Wireless adapter $WIFI_IFACE is not associated with any SSID."
            DIAG_LINE2="Connect to a wireless network or verify Wi-Fi credentials."
            return 1
        fi

        WIFI_SSID=$(printf '%s' "$_w_net" | sed -n 's/^Current .* Network:[[:space:]]*//p')
        WIFI_SSID_MASKED=$(mask_ssid_value "$WIFI_SSID")

        if [ "$HAS_VALID_IP" -eq 0 ] || [ "$HAS_APIPA_ONLY" -eq 1 ]; then
            add_row "Stage 1" "Wi-Fi Diagnostics" "[FAIL]" "Associated ($WIFI_SSID_MASKED) no DHCP IP"
            DIAG_LINE1="Wi-Fi ($WIFI_IFACE) is associated with ${WIFI_SSID_MASKED:-SSID} but has no valid IP (APIPA/DHCP failure)."
            DIAG_LINE2="Check router DHCP pool, Wi-Fi authentication/802.1X, or MAC filtering."
            return 1
        fi

        if [ -n "$_w_rssi" ] && [ "$_w_rssi" -lt -75 ] 2>/dev/null; then
            add_row "Stage 1" "Wi-Fi Diagnostics" "[WARN]" "Weak signal (${_w_rssi} dBm) $WIFI_SSID_MASKED"
        else
            add_row "Stage 1" "Wi-Fi Diagnostics" "[PASS]" "Associated ${WIFI_SSID_MASKED:-ok} ${_w_rssi:+${_w_rssi} dBm}"
        fi
        return 0
    fi

    # Linux passive Wi-Fi inspection (NO active scans!)
    _radio_blocked=0
    if command -v rfkill >/dev/null 2>&1; then
        _rf_out=$(rfkill list wifi 2>&1 || true)
        append_raw_text "\$ rfkill list wifi"
        append_raw_text "$_rf_out"
        if printf '%s\n' "$_rf_out" | grep -qiE '(Soft|Hard) blocked:[[:space:]]*yes'; then
            _radio_blocked=1
        fi
    fi
    if [ "$_radio_blocked" -eq 0 ] && command -v nmcli >/dev/null 2>&1; then
        _nm_rad=$(nmcli radio wifi 2>&1 || true)
        append_raw_text "\$ nmcli radio wifi"
        append_raw_text "$_nm_rad"
        if printf '%s' "$_nm_rad" | grep -qi 'disabled'; then
            _radio_blocked=1
        fi
    fi

    if [ "$_radio_blocked" -eq 1 ]; then
        add_row "Stage 1" "Wi-Fi Diagnostics" "[FAIL]" "Wi-Fi radio disabled/rfkill blocked"
        DIAG_LINE1="Wireless radio on $WIFI_IFACE is disabled or blocked by rfkill."
        DIAG_LINE2="Check hardware Wi-Fi switch or OS wireless toggle."
        return 1
    fi

    _w_assoc=0
    _w_rssi=""
    _w_pct=""

    if command -v iw >/dev/null 2>&1; then
        _iw_link=$(iw dev "$WIFI_IFACE" link 2>&1 || true)
        append_raw_text "\$ iw dev $WIFI_IFACE link"
        append_raw_text "$_iw_link"
        if printf '%s\n' "$_iw_link" | grep -q '^Connected to '; then
            _w_assoc=1
            WIFI_SSID=$(printf '%s\n' "$_iw_link" | awk -F': ' '/^[ \t]*SSID:/ {print $2; exit}')
            _w_rssi=$(printf '%s\n' "$_iw_link" | awk '/^[ \t]*signal:/ {print $2; exit}' | cut -d. -f1)
        fi
    fi

    if command -v nmcli >/dev/null 2>&1; then
        _nm_dev=$(nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status 2>&1 || true)
        append_raw_text "\$ nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status"
        append_raw_text "$_nm_dev"
        _nm_state=$(printf '%s\n' "$_nm_dev" | awk -F: -v dev="$WIFI_IFACE" '$1==dev {print $3; exit}')
        if [ "$_nm_state" = "connected" ]; then
            _w_assoc=1
            if [ -z "$WIFI_SSID" ]; then
                WIFI_SSID=$(printf '%s\n' "$_nm_dev" | awk -F: -v dev="$WIFI_IFACE" '$1==dev {print $4; exit}')
            fi
        fi
    fi

    if [ -r /proc/net/wireless ]; then
        _pw_out=$(cat /proc/net/wireless 2>/dev/null || true)
        append_raw_text "\$ cat /proc/net/wireless"
        append_raw_text "$_pw_out"
        _pw_line=$(printf '%s\n' "$_pw_out" | awk -v dev="${WIFI_IFACE}:" '$1==dev {print $0; exit}')
        if [ -n "$_pw_line" ]; then
            _pw_link=$(printf '%s\n' "$_pw_line" | awk '{gsub(/\./, "", $3); print $3}')
            _pw_lvl=$(printf '%s\n' "$_pw_line" | awk '{gsub(/\./, "", $4); print $4}')
            if [ -n "$_pw_link" ] && [ "$_pw_link" -gt 0 ] 2>/dev/null; then
                _w_assoc=1
                _w_pct=$((_pw_link * 100 / 70))
                [ "$_w_pct" -gt 100 ] && _w_pct=100
            fi
            if [ -z "$_w_rssi" ] && [ -n "$_pw_lvl" ] && [ "$_pw_lvl" -lt 0 ] 2>/dev/null; then
                _w_rssi="$_pw_lvl"
            fi
        fi
    fi

    WIFI_SSID_MASKED=$(mask_ssid_value "$WIFI_SSID")

    if [ "$_w_assoc" -eq 0 ]; then
        add_row "Stage 1" "Wi-Fi Diagnostics" "[FAIL]" "Wi-Fi unassociated ($WIFI_IFACE)"
        DIAG_LINE1="Wireless interface $WIFI_IFACE is not associated with an access point."
        DIAG_LINE2="Verify Wi-Fi network selection, passphrase, or AP availability."
        return 1
    fi

    if [ "$HAS_VALID_IP" -eq 0 ] || [ "$HAS_APIPA_ONLY" -eq 1 ]; then
        add_row "Stage 1" "Wi-Fi Diagnostics" "[FAIL]" "Associated (${WIFI_SSID_MASKED:-Wi-Fi}) no DHCP"
        DIAG_LINE1="Wi-Fi ($WIFI_IFACE) is associated with ${WIFI_SSID_MASKED:-SSID} but lacks a valid IP (DHCP/APIPA failure)."
        DIAG_LINE2="Likely L2/DHCP authentication failure, VLAN mismatch, or exhausted DHCP pool."
        return 1
    fi

    _weak=0
    if [ -n "$_w_rssi" ] && [ "$_w_rssi" -lt -75 ] 2>/dev/null; then
        _weak=1
    elif [ -n "$_w_pct" ] && [ "$_w_pct" -lt 30 ] 2>/dev/null; then
        _weak=1
    fi

    if [ "$_weak" -eq 1 ]; then
        add_row "Stage 1" "Wi-Fi Diagnostics" "[WARN]" "Weak signal ${_w_rssi:+${_w_rssi} dBm }${_w_pct:+(${_w_pct}%)}"
    else
        add_row "Stage 1" "Wi-Fi Diagnostics" "[PASS]" "Associated ${WIFI_SSID_MASKED:-ok} ${_w_rssi:+${_w_rssi} dBm}"
    fi
    return 0
}

run_stage1() {
    progress "Stage 1: L1/L2 interface, IP, and conditional Wi-Fi checks..."
    append_section_header "STAGE 1: L1/L2 HOST, INTERFACES & ROUTING"

    if [ "$TOOL_NET" = "none" ]; then
        add_row "Stage 1" "L1/L2 Interface & IP" "[SKIP]" "No network inspection tool found"
        add_row "Stage 1" "Wi-Fi Diagnostics" "[SKIP]" "Skipped (no network tool)"
        return 0
    fi

    _dev_only_default=0

    if [ "$OS_FAMILY" = "Darwin" ]; then
        # macOS Safeguard: Use scutil --nwi and route -n get default for structured logic;
        # dump raw ifconfig and netstat -rn without regex-parsing them.
        _nwi_out=$(scutil --nwi 2>&1 || true)
        append_raw_text "\$ scutil --nwi"
        append_raw_text "$_nwi_out"

        _rt_out=$(route -n get default 2>&1 || true)
        append_raw_text "\$ route -n get default"
        append_raw_text "$_rt_out"

        if command -v ifconfig >/dev/null 2>&1; then
            run_and_log "ifconfig" ifconfig || true
        fi
        if command -v netstat >/dev/null 2>&1; then
            run_and_log "netstat -rn" netstat -rn || true
        fi

        DEFAULT_GW=$(printf '%s\n' "$_rt_out" | awk '/^[ \t]*gateway:/ {print $2; exit}')
        DEFAULT_IFACE=$(printf '%s\n' "$_rt_out" | awk '/^[ \t]*interface:/ {print $2; exit}')

        # Structured IP inspection from scutil --nwi
        _nwi_ips=$(printf '%s\n' "$_nwi_out" | awk '/^[ \t]*address[ \t]*:/ {print $3}')
        if printf '%s\n' "$_nwi_out" | grep -q 'Reach'; then
            HAS_ACTIVE_NIC=1
        fi
        _any_apipa=0
        set -f
        # shellcheck disable=SC2086
        for _ip in $_nwi_ips; do
            case "$_ip" in
                127.*|::1|fe80:*) continue ;;
                169.254.*) _any_apipa=1; HAS_ACTIVE_NIC=1 ;;
                *)
                    HAS_ACTIVE_NIC=1
                    HAS_VALID_IP=1
                    if [ -z "$PRIMARY_IP" ]; then PRIMARY_IP="$_ip"; fi
                    ;;
            esac
        done
        set +f
        if [ "$HAS_VALID_IP" -eq 0 ] && [ "$_any_apipa" -eq 1 ]; then
            HAS_APIPA_ONLY=1
            PRIMARY_IP="169.254.x.x"
        fi
        macos_detect_wifi_iface || true
    else
        # Linux
        if [ "$TOOL_NET" = "ip" ]; then
            run_and_log "ip -br link" ip -br link || true
            run_and_log "ip addr" ip addr || true
            run_and_log "ip route" ip route || true
            run_and_log "ip -6 route" ip -6 route || true

            # Active non-loopback interfaces
            _up_nics=$(ip -br link 2>/dev/null | awk '$1 != "lo" && ($2 == "UP" || $2 == "UNKNOWN") {print $1}')
            if [ -n "$_up_nics" ]; then
                HAS_ACTIVE_NIC=1
            fi

            # Default IPv4 route
            _def_rt=$(ip -4 route show default 2>/dev/null | head -n 1)
            if [ -n "$_def_rt" ]; then
                DEFAULT_GW=$(printf '%s\n' "$_def_rt" | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}')
                DEFAULT_IFACE=$(printf '%s\n' "$_def_rt" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
                if [ -z "$DEFAULT_GW" ] && [ -n "$DEFAULT_IFACE" ]; then
                    _dev_only_default=1
                fi
            fi

            # Non-loopback IPv4 & global IPv6 addresses
            _v4_addrs=$(ip -4 -o addr show 2>/dev/null | awk '$2 != "lo" {sub(/\/.*/, "", $4); print $4}')
            _v6_addrs=$(ip -6 -o addr show scope global 2>/dev/null | awk '$2 != "lo" {sub(/\/.*/, "", $4); print $4}')
            _any_apipa=0
            set -f
            # shellcheck disable=SC2086
            for _ip in $_v4_addrs $_v6_addrs; do
                case "$_ip" in
                    127.*|::1|fe80:*) continue ;;
                    169.254.*) _any_apipa=1 ;;
                    *)
                        HAS_VALID_IP=1
                        if [ -z "$PRIMARY_IP" ]; then PRIMARY_IP="$_ip"; fi
                        ;;
                esac
            done
            set +f
            if [ "$HAS_VALID_IP" -eq 0 ] && [ "$_any_apipa" -eq 1 ]; then
                HAS_APIPA_ONLY=1
                PRIMARY_IP="169.254.x.x"
            fi
        else
            # Fallback: ifconfig + netstat
            run_and_log "ifconfig -a" ifconfig -a || true
            run_and_log "netstat -rn" netstat -rn || true

            _def_rt=$(netstat -rn 2>/dev/null | awk '$1=="0.0.0.0" || $1=="default" {print $2, $NF; exit}')
            if [ -n "$_def_rt" ]; then
                DEFAULT_GW=$(printf '%s\n' "$_def_rt" | awk '{print $1}')
                DEFAULT_IFACE=$(printf '%s\n' "$_def_rt" | awk '{print $2}')
            fi
            _if_ips=$(ifconfig 2>/dev/null | awk '/inet / {
                for(i=1;i<=NF;i++) {
                    if ($i=="inet") { ip=$(i+1); sub(/^addr:/, "", ip); print ip }
                }
            }')
            _any_apipa=0
            set -f
            # shellcheck disable=SC2086
            for _ip in $_if_ips; do
                case "$_ip" in
                    127.*) continue ;;
                    169.254.*) _any_apipa=1; HAS_ACTIVE_NIC=1 ;;
                    *)
                        HAS_ACTIVE_NIC=1
                        HAS_VALID_IP=1
                        if [ -z "$PRIMARY_IP" ]; then PRIMARY_IP="$_ip"; fi
                        ;;
                esac
            done
            set +f
            if [ "$HAS_VALID_IP" -eq 0 ] && [ "$_any_apipa" -eq 1 ]; then
                HAS_APIPA_ONLY=1
                PRIMARY_IP="169.254.x.x"
            fi
        fi
        linux_detect_wifi_iface || true
    fi

    # Evaluate L1/L2 state
    _s1_failed=0
    if [ "$HAS_ACTIVE_NIC" -eq 0 ]; then
        add_row "Stage 1" "L1/L2 Interface & IP" "[FAIL]" "No active non-loopback NIC found"
        DIAG_LINE1="No active network interface detected on this host."
        DIAG_LINE2="Verify Ethernet cable, adapter status, or wireless radio."
        _s1_failed=1
    elif [ "$HAS_APIPA_ONLY" -eq 1 ]; then
        add_row "Stage 1" "L1/L2 Interface & IP" "[FAIL]" "APIPA only (169.254.x.x) - DHCP fail"
        DIAG_LINE1="Interface has only an APIPA link-local IP (169.254.x.x), indicating DHCP failure."
        DIAG_LINE2="Check DHCP server reachability, cable/VLAN, or Wi-Fi association."
        _s1_failed=1
    elif [ "$HAS_VALID_IP" -eq 0 ]; then
        add_row "Stage 1" "L1/L2 Interface & IP" "[FAIL]" "Active NIC has no IP address"
        DIAG_LINE1="Active network interface has no IPv4 or global IPv6 address assigned."
        DIAG_LINE2="Check DHCP service or static IP configuration on the host."
        _s1_failed=1
    elif [ -z "$DEFAULT_GW" ] && [ "$_dev_only_default" -eq 0 ]; then
        add_row "Stage 1" "L1/L2 Interface & IP" "[FAIL]" "IP $PRIMARY_IP but no default gateway"
        DIAG_LINE1="Host has IP $PRIMARY_IP but no default gateway route is configured."
        DIAG_LINE2="Check DHCP router option or static routing configuration."
        _s1_failed=1
    else
        if [ "$_dev_only_default" -eq 1 ]; then
            add_row "Stage 1" "L1/L2 Interface & IP" "[PASS]" "${DEFAULT_IFACE} ${PRIMARY_IP} (dev route)"
        else
            add_row "Stage 1" "L1/L2 Interface & IP" "[PASS]" "${DEFAULT_IFACE} ${PRIMARY_IP} gw ${DEFAULT_GW}"
        fi
    fi

    # Conditional Wi-Fi Gate
    if ! run_stage1_wifi; then
        _s1_failed=1
    fi

    if [ "$_s1_failed" -eq 1 ]; then
        EXIT_CODE=1
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Stage 2: Gateway Reachability & VPN / Proxy Detection
# ---------------------------------------------------------------------------
run_stage2() {
    progress "Stage 2: Gateway reachability, VPN, and proxy detection..."
    append_section_header "STAGE 2: GATEWAY REACHABILITY, VPN & PROXY DETECTION"

    # 2a. Gateway Reachability
    _gw_ok=0
    _gw_method=""
    if [ -z "$DEFAULT_GW" ]; then
        # Dev-only default route (e.g., PPP/VPN/p2p container)
        add_row "Stage 2" "Gateway Reachability" "[PASS]" "Direct dev route via $DEFAULT_IFACE"
        append_raw_text "Gateway Check: Point-to-point / dev-only default route on $DEFAULT_IFACE (no gateway IP)."
        _gw_ok=1
    else
        append_raw_text "Probing default gateway: $DEFAULT_GW"
        if probe_icmp "$DEFAULT_GW"; then
            _gw_ok=1
            _gw_method="ICMP"
            append_raw_text "Gateway ICMP ping: SUCCESS"
        else
            append_raw_text "Gateway ICMP ping: FAILED (may be blocked or unprivileged)"
            # Fallback 1: TCP connect on common router ports (443, 80, 53)
            for _gport in 443 80 53; do
                if probe_tcp "$DEFAULT_GW" "$_gport"; then
                    _gw_ok=1
                    _gw_method="TCP/${_gport}"
                    append_raw_text "Gateway TCP/${_gport} fallback: SUCCESS"
                    break
                fi
            done
            # Fallback 2: ARP / Neighbor table L2 reachability
            if [ "$_gw_ok" -eq 0 ]; then
                if [ "$OS_FAMILY" = "Linux" ] && command -v ip >/dev/null 2>&1; then
                    _arp_out=$(ip neigh show "$DEFAULT_GW" 2>&1 || true)
                    append_raw_text "\$ ip neigh show $DEFAULT_GW"
                    append_raw_text "$_arp_out"
                    if printf '%s\n' "$_arp_out" | grep -qE 'lladdr [0-9a-fA-F:]+ (REACHABLE|STALE|DELAY|PROBE|PERMANENT)'; then
                        _gw_ok=1
                        _gw_method="ARP"
                    fi
                elif command -v arp >/dev/null 2>&1; then
                    _arp_out=$(arp -n "$DEFAULT_GW" 2>&1 || true)
                    append_raw_text "\$ arp -n $DEFAULT_GW"
                    append_raw_text "$_arp_out"
                    if printf '%s\n' "$_arp_out" | grep -qE '([0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}' && ! printf '%s\n' "$_arp_out" | grep -qi 'incomplete'; then
                        _gw_ok=1
                        _gw_method="ARP"
                    fi
                fi
            fi
        fi

        if [ "$_gw_ok" -eq 1 ]; then
            add_row "Stage 2" "Gateway Reachability" "[PASS]" "$DEFAULT_GW reachable ($_gw_method)"
        else
            add_row "Stage 2" "Gateway Reachability" "[FAIL]" "$DEFAULT_GW unreachable (ICMP/TCP/ARP)"
            DIAG_LINE1="Default gateway $DEFAULT_GW is unreachable via ICMP, TCP, and ARP."
            DIAG_LINE2="Likely local LAN, switch/VLAN, AP isolation, or router outage."
            EXIT_CODE=1
            return 1
        fi
    fi

    # 2b. VPN Detection
    _vpn_ifaces=""
    _vpn_split=0

    if [ "$OS_FAMILY" = "Darwin" ]; then
        # Check macOS VPN services & active utun/ppp/tun/wg interfaces with IPv4/routes
        if command -v scutil >/dev/null 2>&1; then
            _nc_list=$(scutil --nc list 2>&1 || true)
            append_raw_text "\$ scutil --nc list"
            append_raw_text "$_nc_list"
            if printf '%s\n' "$_nc_list" | grep -qi '(Connected)'; then
                _vpn_ifaces="macOS-VPN-Service"
            fi
        fi
        # Check default route interface name
        case "$DEFAULT_IFACE" in
            utun*|tun*|tap*|wg*|ppp*)
                _vpn_ifaces="${_vpn_ifaces:+$_vpn_ifaces,}$DEFAULT_IFACE"
                ;;
        esac
        # Check split routes (0/1 and 128.0/1) in netstat -rn (status check only)
        if command -v netstat >/dev/null 2>&1; then
            _ns_out=$(netstat -rn -f inet 2>/dev/null || true)
            if printf '%s\n' "$_ns_out" | grep -qE '^(0/1|0\.0\.0\.0/1)[[:space:]]' && \
               printf '%s\n' "$_ns_out" | grep -qE '^(128\.0/1|128\.0\.0\.0/1)[[:space:]]'; then
                _vpn_split=1
            fi
        fi
    else
        # Linux VPN interface & split-route detection
        if [ "$TOOL_NET" = "ip" ]; then
            _vpn_ifaces=$(ip -br link 2>/dev/null | awk '$2=="UP" || $2=="UNKNOWN" {print $1}' | grep -E '^(tun|tap|wg|utun|ppp|tailscale|nordlynx|zt|cscotun)[0-9A-Za-z._-]*$' | tr '\n' ',' | sed 's/,$//')
            _rt_all=$(ip -4 route show 2>/dev/null || true)
            if printf '%s\n' "$_rt_all" | grep -q '^0\.0\.0\.0/1 ' && \
               printf '%s\n' "$_rt_all" | grep -q '^128\.0\.0\.0/1 '; then
                _vpn_split=1
            fi
        elif command -v ifconfig >/dev/null 2>&1; then
            _vpn_ifaces=$(ifconfig 2>/dev/null | awk -F: '/^[a-zA-Z0-9._-]+:/ {print $1}' | grep -E '^(tun|tap|wg|utun|ppp)' | tr '\n' ',' | sed 's/,$//')
        fi
    fi

    if [ -n "$_vpn_ifaces" ] || [ "$_vpn_split" -eq 1 ]; then
        HAS_VPN=1
        VPN_DETAIL="${_vpn_ifaces:-split-route}"
        if [ "$_vpn_split" -eq 1 ]; then
            VPN_DETAIL="${VPN_DETAIL} (0/1+128/1 split)"
        fi
        append_raw_text "VPN Detected: $VPN_DETAIL"
    else
        append_raw_text "VPN Detected: None"
    fi

    # 2c. Proxy Detection
    _proxy_envs=""
    for _pvar in HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy; do
        case "$_pvar" in
            HTTP_PROXY)  _pval="${HTTP_PROXY:-}" ;;
            http_proxy)  _pval="${http_proxy:-}" ;;
            HTTPS_PROXY) _pval="${HTTPS_PROXY:-}" ;;
            https_proxy) _pval="${https_proxy:-}" ;;
            ALL_PROXY)   _pval="${ALL_PROXY:-}" ;;
            all_proxy)   _pval="${all_proxy:-}" ;;
            NO_PROXY)    _pval="${NO_PROXY:-}" ;;
            no_proxy)    _pval="${no_proxy:-}" ;;
            *)           _pval="" ;;
        esac
        if [ -n "$_pval" ]; then
            _pval_red=$(redact_string "$_pval")
            append_raw_text "Env ${_pvar}=${_pval_red}"
            case "$_pvar" in
                NO_PROXY|no_proxy) ;;
                *)
                    HAS_PROXY=1
                    if [ -z "$_proxy_envs" ]; then
                        _proxy_envs="${_pvar}=${_pval_red}"
                    fi
                    ;;
            esac
        fi
    done

    if [ "$OS_FAMILY" = "Darwin" ] && command -v scutil >/dev/null 2>&1; then
        _sc_proxy=$(scutil --proxy 2>&1 || true)
        append_raw_text "\$ scutil --proxy"
        append_raw_text "$_sc_proxy"
        _http_en=$(printf '%s\n' "$_sc_proxy" | awk '/HTTPEnable[ \t]*:/ {print $3; exit}')
        _https_en=$(printf '%s\n' "$_sc_proxy" | awk '/HTTPSEnable[ \t]*:/ {print $3; exit}')
        _pac_en=$(printf '%s\n' "$_sc_proxy" | awk '/ProxyAutoConfigEnable[ \t]*:/ {print $3; exit}')
        if [ "$_https_en" = "1" ]; then
            HAS_PROXY=1
            _ph=$(printf '%s\n' "$_sc_proxy" | awk '/HTTPSProxy[ \t]*:/ {print $3; exit}')
            _pp=$(printf '%s\n' "$_sc_proxy" | awk '/HTTPSPort[ \t]*:/ {print $3; exit}')
            if [ -n "$_ph" ]; then
                MACOS_PROXY_URL="http://${_ph}${_pp:+:${_pp}}"
                PROXY_DETAIL="macOS HTTPS proxy ${_ph}${_pp:+:${_pp}}"
            fi
        elif [ "$_http_en" = "1" ]; then
            HAS_PROXY=1
            _ph=$(printf '%s\n' "$_sc_proxy" | awk '/HTTPProxy[ \t]*:/ {print $3; exit}')
            _pp=$(printf '%s\n' "$_sc_proxy" | awk '/HTTPPort[ \t]*:/ {print $3; exit}')
            if [ -n "$_ph" ]; then
                MACOS_PROXY_URL="http://${_ph}${_pp:+:${_pp}}"
                PROXY_DETAIL="macOS HTTP proxy ${_ph}${_pp:+:${_pp}}"
            fi
        elif [ "$_pac_en" = "1" ]; then
            HAS_PROXY=1
            PROXY_DETAIL="macOS PAC configured"
        fi
    fi

    if [ -n "$_proxy_envs" ] && [ -z "$PROXY_DETAIL" ]; then
        PROXY_DETAIL="$_proxy_envs"
    fi

    # Stage 2 VPN & Proxy summary row
    if [ "$HAS_VPN" -eq 1 ] && [ "$HAS_PROXY" -eq 1 ]; then
        add_row "Stage 2" "VPN & Proxy Detection" "[WARN]" "VPN ($VPN_DETAIL) + Proxy active"
    elif [ "$HAS_VPN" -eq 1 ]; then
        add_row "Stage 2" "VPN & Proxy Detection" "[WARN]" "VPN active: $VPN_DETAIL"
    elif [ "$HAS_PROXY" -eq 1 ]; then
        add_row "Stage 2" "VPN & Proxy Detection" "[WARN]" "Proxy active: $PROXY_DETAIL"
    else
        add_row "Stage 2" "VPN & Proxy Detection" "[PASS]" "No VPN; no proxy configured"
    fi

    return 0
}

# ---------------------------------------------------------------------------
# Stage 3: L3/L4 WAN Transit (TARGET_IPS)
# ---------------------------------------------------------------------------
run_stage3() {
    progress "Stage 3: L3/L4 WAN transit probes ($TARGET_IPS)..."
    append_section_header "STAGE 3: L3/L4 WAN TRANSIT PROBES"

    if [ "$TOOL_PING" = "none" ] && [ "$TOOL_TCP" = "none" ]; then
        add_row "Stage 3" "WAN Transit (L3/L4)" "[SKIP]" "No ping or TCP probe tool available"
        return 0
    fi

    _wan_total=0
    _wan_ok=0
    _wan_methods=""

    _old_ifs="$IFS"
    set -f
    IFS=','
    # shellcheck disable=SC2086
    for _tip in $TARGET_IPS; do
        IFS="$_old_ifs"
        set +f
        _tip=$(trim_ws "$_tip")
        [ -z "$_tip" ] && { set -f; IFS=','; continue; }
        _wan_total=$((_wan_total + 1))

        if probe_icmp "$_tip"; then
            _wan_ok=$((_wan_ok + 1))
            append_raw_text "Target $_tip: REACHABLE via ICMP"
            _wan_methods="ICMP"
        elif probe_tcp "$_tip" 443; then
            _wan_ok=$((_wan_ok + 1))
            append_raw_text "Target $_tip: ICMP failed; REACHABLE via TCP/443"
            [ -z "$_wan_methods" ] && _wan_methods="TCP/443"
        elif probe_tcp "$_tip" 53; then
            _wan_ok=$((_wan_ok + 1))
            append_raw_text "Target $_tip: ICMP & TCP/443 failed; REACHABLE via TCP/53"
            [ -z "$_wan_methods" ] && _wan_methods="TCP/53"
        else
            append_raw_text "Target $_tip: UNREACHABLE (ICMP, TCP/443, TCP/53 all failed)"
        fi
        set -f
        IFS=','
    done
    IFS="$_old_ifs"
    set +f

    if [ "$_wan_total" -eq 0 ]; then
        add_row "Stage 3" "WAN Transit (L3/L4)" "[SKIP]" "No target IPs configured"
        return 0
    fi

    if [ "$_wan_ok" -eq 0 ]; then
        add_row "Stage 3" "WAN Transit (L3/L4)" "[FAIL]" "0/${_wan_total} targets reachable"
        if [ "$HAS_VPN" -eq 1 ]; then
            DIAG_LINE1="Gateway is reachable, but all WAN targets ($TARGET_IPS) failed while VPN ($VPN_DETAIL) is active."
            DIAG_LINE2="Probable VPN tunnel drop or VPN kill-switch blocking outbound transit."
        else
            DIAG_LINE1="Default gateway is reachable, but all external WAN targets ($TARGET_IPS) failed ICMP and TCP probes."
            DIAG_LINE2="Likely upstream ISP outage, WAN link down on router, or outbound firewall block."
        fi
        EXIT_CODE=2
        return 1
    elif [ "$_wan_ok" -lt "$_wan_total" ]; then
        add_row "Stage 3" "WAN Transit (L3/L4)" "[WARN]" "${_wan_ok}/${_wan_total} targets ok (${_wan_methods})"
    else
        add_row "Stage 3" "WAN Transit (L3/L4)" "[PASS]" "${_wan_ok}/${_wan_total} targets ok (${_wan_methods})"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Stage 4: DNS Resolution
# ---------------------------------------------------------------------------
run_stage4() {
    progress "Stage 4: DNS resolution checks..."
    append_section_header "STAGE 4: DNS RESOLUTION"

    if [ "$OS_FAMILY" = "Darwin" ] && command -v scutil >/dev/null 2>&1; then
        run_and_log "scutil --dns" scutil --dns || true
    elif [ -r /etc/resolv.conf ]; then
        run_and_log "cat /etc/resolv.conf" cat /etc/resolv.conf || true
    fi

    _test_host=$(extract_url_host "$TEST_URL")
    append_raw_text "Target Host from TEST_URL: $_test_host"

    if [ -z "$_test_host" ]; then
        add_row "Stage 4" "DNS Resolution" "[SKIP]" "Could not parse host from TEST_URL"
        return 0
    fi

    if is_ip_literal "$_test_host"; then
        add_row "Stage 4" "DNS Resolution" "[SKIP]" "TEST_URL uses IP literal ($_test_host)"
        append_raw_text "Skipping DNS resolution because target host is an IP literal."
        return 0
    fi

    if [ "$TOOL_DNS_OS" = "none" ]; then
        add_row "Stage 4" "DNS Resolution" "[SKIP]" "No DNS lookup utility available"
        return 0
    fi

    # 4a. OS Resolver
    _os_ips=""
    _os_ok=0
    if _os_ips=$(dns_resolve_os "$_test_host"); then
        _os_ok=1
        _os_flat=$(printf '%s\n' "$_os_ips" | tr '\n' ',' | sed 's/,$//')
        append_raw_text "OS Resolver ($TOOL_DNS_OS) for $_test_host: SUCCESS -> $_os_flat"
    else
        _os_flat=""
        append_raw_text "OS Resolver ($TOOL_DNS_OS) for $_test_host: FAILED"
    fi

    # 4b. Direct DNS Servers
    _dir_total=0
    _dir_ok=0
    _dir_first_ip=""
    if [ "$TOOL_DNS_DIRECT" != "none" ]; then
        _old_ifs="$IFS"
        set -f
        IFS=','
        # shellcheck disable=SC2086
        for _ds in $DNS_SERVERS; do
            IFS="$_old_ifs"
            set +f
            _ds=$(trim_ws "$_ds")
            [ -z "$_ds" ] && { set -f; IFS=','; continue; }
            _dir_total=$((_dir_total + 1))
            if _d_ips=$(dns_resolve_direct "$_test_host" "$_ds"); then
                _dir_ok=$((_dir_ok + 1))
                _d_flat=$(printf '%s\n' "$_d_ips" | tr '\n' ',' | sed 's/,$//')
                append_raw_text "Direct DNS @$_ds ($TOOL_DNS_DIRECT) for $_test_host: SUCCESS -> $_d_flat"
                if [ -z "$_dir_first_ip" ]; then
                    _dir_first_ip=$(printf '%s\n' "$_d_ips" | head -n 1)
                fi
            else
                append_raw_text "Direct DNS @$_ds ($TOOL_DNS_DIRECT) for $_test_host: FAILED"
            fi
            set -f
            IFS=','
        done
        IFS="$_old_ifs"
        set +f
    else
        append_raw_text "Direct DNS queries skipped: no dig/host/nslookup installed (only getent available)."
    fi

    # Evaluate OS vs Direct DNS
    if [ "$_os_ok" -eq 0 ] && [ "$_dir_ok" -gt 0 ]; then
        add_row "Stage 4" "DNS Resolution" "[FAIL]" "OS DNS failed; direct DNS ok"
        if [ "$HAS_VPN" -eq 1 ]; then
            DIAG_LINE1="WAN transit works, but OS DNS failed for $_test_host while direct DNS ($DNS_SERVERS) succeeded."
            DIAG_LINE2="Likely broken local or VPN ($VPN_DETAIL) DNS resolver configuration."
        else
            DIAG_LINE1="WAN transit works, but OS DNS failed for $_test_host while direct DNS ($DNS_SERVERS) succeeded."
            DIAG_LINE2="Check configured system/router DNS servers or local DNS stub resolver."
        fi
        EXIT_CODE=3
        return 1
    elif [ "$_os_ok" -eq 0 ] && [ "$_dir_ok" -eq 0 ]; then
        add_row "Stage 4" "DNS Resolution" "[FAIL]" "Both OS and direct DNS failed"
        DIAG_LINE1="WAN IPs are reachable, but both OS DNS and direct DNS queries ($DNS_SERVERS) failed for $_test_host."
        DIAG_LINE2="Check outbound UDP/TCP port 53 filtering, DNS server availability, or domain validity."
        EXIT_CODE=3
        return 1
    elif [ "$_os_ok" -eq 1 ] && [ "$_dir_total" -gt 0 ] && [ "$_dir_ok" -eq 0 ]; then
        add_row "Stage 4" "DNS Resolution" "[FAIL]" "OS ok; all direct DNS failed"
        DIAG_LINE1="OS DNS resolved $_test_host ($_os_flat), but all direct --dns servers ($DNS_SERVERS) failed."
        DIAG_LINE2="Configured --dns servers are unreachable or direct outbound DNS (port 53) is blocked."
        EXIT_CODE=3
        return 1
    fi

    # Check for suspicious OS DNS sinkhole/divergence (OS returned 0.0.0.0/127.* while direct returned non-loopback)
    if [ "$_os_ok" -eq 1 ] && [ "$_dir_ok" -gt 0 ]; then
        _os_first=$(printf '%s\n' "$_os_ips" | head -n 1)
        case "$_os_first" in
            0.0.0.0|127.*|::|::1)
                case "$_dir_first_ip" in
                    0.0.0.0|127.*|::|::1) ;;
                    *)
                        add_row "Stage 4" "DNS Resolution" "[FAIL]" "OS DNS diverged ($_os_first vs $_dir_first_ip)"
                        DIAG_LINE1="OS DNS resolved $_test_host to sinkhole/loopback $_os_first while direct DNS returned $_dir_first_ip."
                        DIAG_LINE2="Check /etc/hosts, local DNS blocker, or split-horizon/VPN DNS override."
                        EXIT_CODE=3
                        return 1
                        ;;
                esac
                ;;
        esac
    fi

    if [ "$_dir_total" -gt 0 ] && [ "$_dir_ok" -lt "$_dir_total" ]; then
        add_row "Stage 4" "DNS Resolution" "[WARN]" "OS ok; ${_dir_ok}/${_dir_total} direct DNS ok"
    else
        add_row "Stage 4" "DNS Resolution" "[PASS]" "$_test_host resolved (OS + direct)"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Stage 5: L7 Captive Portal & Dual-Path Proxy/HTTPS Check
# ---------------------------------------------------------------------------
# Fetch URL with curl or wget.
# Args: $1=url, $2=mode ("captive" | "direct" | "proxy" | "default")
# Sets globals: HTTP_RC, HTTP_CODE, HTTP_ERR, HTTP_BODY_FILE
http_fetch() {
    _hf_url="$1"
    _hf_mode="$2"
    HTTP_RC=1
    HTTP_CODE="000"
    HTTP_ERR=""
    HTTP_BODY_FILE="$TMP_DIR/http_body.tmp"
    _hf_err_file="$TMP_DIR/http_err.tmp"
    : > "$HTTP_BODY_FILE"
    : > "$_hf_err_file"
    _hf_max=$((PROBE_TIMEOUT * 2))

    if [ "$TOOL_HTTP" = "curl" ]; then
        if [ "$_hf_mode" = "captive" ]; then
            HTTP_CODE=$(curl -sS --connect-timeout "$PROBE_TIMEOUT" -m "$_hf_max" -o "$HTTP_BODY_FILE" -w '%{http_code}' "$_hf_url" 2>"$_hf_err_file")
            HTTP_RC=$?
        elif [ "$_hf_mode" = "direct" ]; then
            HTTP_CODE=$(curl -sSL --max-redirs 5 --noproxy "*" --connect-timeout "$PROBE_TIMEOUT" -m "$_hf_max" -o "$HTTP_BODY_FILE" -w '%{http_code}' "$_hf_url" 2>"$_hf_err_file")
            HTTP_RC=$?
        elif [ "$_hf_mode" = "proxy" ] && [ -n "$MACOS_PROXY_URL" ] && [ -z "${HTTP_PROXY:-}${http_proxy:-}${HTTPS_PROXY:-}${https_proxy:-}${ALL_PROXY:-}${all_proxy:-}" ]; then
            HTTP_CODE=$(curl -sSL --max-redirs 5 -x "$MACOS_PROXY_URL" --connect-timeout "$PROBE_TIMEOUT" -m "$_hf_max" -o "$HTTP_BODY_FILE" -w '%{http_code}' "$_hf_url" 2>"$_hf_err_file")
            HTTP_RC=$?
        else
            HTTP_CODE=$(curl -sSL --max-redirs 5 --connect-timeout "$PROBE_TIMEOUT" -m "$_hf_max" -o "$HTTP_BODY_FILE" -w '%{http_code}' "$_hf_url" 2>"$_hf_err_file")
            HTTP_RC=$?
        fi
        HTTP_ERR=$(tr '\r\n' '  ' < "$_hf_err_file")
        [ -z "$HTTP_CODE" ] && HTTP_CODE="000"
        return "$HTTP_RC"
    elif [ "$TOOL_HTTP" = "wget" ]; then
        if [ "$_hf_mode" = "captive" ]; then
            wget --timeout="$PROBE_TIMEOUT" --tries=1 --max-redirect=0 -S -O "$HTTP_BODY_FILE" "$_hf_url" 2>"$_hf_err_file"
            HTTP_RC=$?
        elif [ "$_hf_mode" = "direct" ]; then
            wget --timeout="$PROBE_TIMEOUT" --tries=1 --no-proxy -S -O "$HTTP_BODY_FILE" "$_hf_url" 2>"$_hf_err_file"
            HTTP_RC=$?
        else
            wget --timeout="$PROBE_TIMEOUT" --tries=1 -S -O "$HTTP_BODY_FILE" "$_hf_url" 2>"$_hf_err_file"
            HTTP_RC=$?
        fi
        HTTP_CODE=$(awk '/HTTP\/[0-9.]+ [0-9][0-9][0-9]/ {code=$2} END {print code}' "$_hf_err_file")
        [ -z "$HTTP_CODE" ] && HTTP_CODE="000"
        HTTP_ERR=$(tail -n 3 "$_hf_err_file" | tr '\r\n' '  ')
        return "$HTTP_RC"
    fi
    return 2
}

run_stage5() {
    progress "Stage 5: Captive portal and HTTPS/proxy L7 checks..."
    append_section_header "STAGE 5: L7 CAPTIVE PORTAL & HTTPS / PROXY CHECKS"

    if [ "$TOOL_HTTP" = "none" ]; then
        add_row "Stage 5" "Captive Portal Check" "[SKIP]" "No HTTP client (curl/wget) available"
        add_row "Stage 5" "HTTPS / Proxy Path" "[SKIP]" "No HTTP client (curl/wget) available"
        return 0
    fi

    # 5a. Captive Portal Check
    http_fetch "$CAPTIVE_URL" "captive" || true
    _cap_code="$HTTP_CODE"
    _cap_rc="$HTTP_RC"
    _cap_err="$HTTP_ERR"
    _cap_snippet=$(awk '{ s = s $0 " "; if (length(s) >= 256) exit } END { print substr(s, 1, 256) }' "$HTTP_BODY_FILE" 2>/dev/null | tr '\r\n' '  ')
    append_raw_text "Captive Canary URL: $CAPTIVE_URL"
    append_raw_text "Result: rc=$_cap_rc http_code=$_cap_code err=$_cap_err"
    append_raw_text "Body snippet: $_cap_snippet"

    _captive_detected=0
    case "$_cap_code" in
        301|302|307|308)
            _captive_detected=1
            ;;
        200)
            case "$CAPTIVE_URL" in
                *hotspot-detect.html*)
                    if ! grep -qi 'Success' "$HTTP_BODY_FILE" 2>/dev/null; then
                        _captive_detected=1
                    fi
                    ;;
                *generate_204*)
                    _captive_detected=1
                    ;;
            esac
            ;;
    esac

    if [ "$_captive_detected" -eq 1 ]; then
        add_row "Stage 5" "Captive Portal Check" "[FAIL]" "Captive portal detected (HTTP $_cap_code)"
        add_row "Stage 5" "HTTPS / Proxy Path" "[SKIP]" "Skipped due to captive portal"
        DIAG_LINE1="Plaintext HTTP canary ($CAPTIVE_URL) was intercepted (HTTP $_cap_code), indicating a captive portal."
        DIAG_LINE2="Open a browser to complete captive portal login/terms, then re-run netdiag."
        EXIT_CODE=4
        return 1
    elif [ "$_cap_code" = "000" ]; then
        add_row "Stage 5" "Captive Portal Check" "[WARN]" "Canary unreachable (HTTP 000)"
    else
        add_row "Stage 5" "Captive Portal Check" "[PASS]" "No captive portal (HTTP $_cap_code)"
    fi

    # 5b. HTTPS / Dual-Path Proxy Check
    if [ "$HAS_PROXY" -eq 1 ]; then
        append_raw_text ""
        append_raw_text "Dual-Path Check (Proxy configured: $PROXY_DETAIL)"

        http_fetch "$TEST_URL" "proxy" || true
        _p_rc="$HTTP_RC"
        _p_code="$HTTP_CODE"
        _p_err="$HTTP_ERR"
        append_raw_text "Via Proxy  ($TEST_URL): rc=$_p_rc http_code=$_p_code err=$_p_err"

        http_fetch "$TEST_URL" "direct" || true
        _d_rc="$HTTP_RC"
        _d_code="$HTTP_CODE"
        _d_err="$HTTP_ERR"
        append_raw_text "Bypass Proxy ($TEST_URL): rc=$_d_rc http_code=$_d_code err=$_d_err"

        _p_ok=0
        _d_ok=0
        if [ "$_p_rc" -eq 0 ] && [ "$_p_code" -ge 200 ] 2>/dev/null && [ "$_p_code" -lt 400 ] 2>/dev/null; then
            _p_ok=1
        fi
        if [ "$_d_rc" -eq 0 ] && [ "$_d_code" -ge 200 ] 2>/dev/null && [ "$_d_code" -lt 400 ] 2>/dev/null; then
            _d_ok=1
        fi

        if [ "$_p_ok" -eq 1 ] && [ "$_d_ok" -eq 1 ]; then
            add_row "Stage 5" "HTTPS / Proxy Path" "[PASS]" "Proxy HTTP $_p_code; direct HTTP $_d_code"
        elif [ "$_p_ok" -eq 1 ] && [ "$_d_ok" -eq 0 ]; then
            add_row "Stage 5" "HTTPS / Proxy Path" "[PASS]" "Proxy HTTP $_p_code (direct blocked)"
        elif [ "$_p_ok" -eq 0 ] && [ "$_d_ok" -eq 1 ]; then
            add_row "Stage 5" "HTTPS / Proxy Path" "[FAIL]" "Proxy fail ($_p_code); direct ok ($_d_code)"
            DIAG_LINE1="Direct HTTPS to $TEST_URL succeeded (HTTP $_d_code), but proxy path failed (HTTP $_p_code / rc $_p_rc)."
            DIAG_LINE2="Broken proxy settings, proxy authentication (407), or unreachable proxy server."
            EXIT_CODE=4
            return 1
        else
            add_row "Stage 5" "HTTPS / Proxy Path" "[FAIL]" "Proxy ($_p_code) & direct ($_d_code) failed"
            DIAG_LINE1="Both proxy (HTTP $_p_code) and direct bypass (HTTP $_d_code) HTTPS checks failed for $TEST_URL."
            DIAG_LINE2="Likely upstream TLS/certificate interception, endpoint outage, or L7 firewall block."
            EXIT_CODE=4
            return 1
        fi
    else
        http_fetch "$TEST_URL" "default" || true
        _h_rc="$HTTP_RC"
        _h_code="$HTTP_CODE"
        _h_err="$HTTP_ERR"
        append_raw_text ""
        append_raw_text "HTTPS Check ($TEST_URL): rc=$_h_rc http_code=$_h_code err=$_h_err"

        if [ "$_h_rc" -eq 0 ] && [ "$_h_code" -ge 200 ] 2>/dev/null && [ "$_h_code" -lt 400 ] 2>/dev/null; then
            add_row "Stage 5" "HTTPS / Proxy Path" "[PASS]" "HTTP $_h_code ($TEST_URL)"
        else
            add_row "Stage 5" "HTTPS / Proxy Path" "[FAIL]" "Failed (HTTP $_h_code, rc $_h_rc)"
            DIAG_LINE1="L7/HTTPS request to $TEST_URL failed (HTTP $_h_code, client rc $_h_rc)."
            if [ -n "$_h_err" ]; then
                DIAG_LINE2="Client detail: $(redact_string "$_h_err")"
            else
                DIAG_LINE2="Likely TLS inspection/certificate error, firewall block, or endpoint failure."
            fi
            EXIT_CODE=4
            return 1
        fi
    fi

    return 0
}

# ---------------------------------------------------------------------------
# Report Rendering & Writing
# ---------------------------------------------------------------------------
build_summary() {
    _sum_file="$1"
    if [ "$EXIT_CODE" -eq 0 ] && [ -z "$DIAG_LINE1" ]; then
        DIAG_LINE1="Core network connectivity is healthy across L1-L7."
        DIAG_LINE2="Review any [WARN] items above if intermittent issues persist."
    fi

    {
        printf '================================================================================\n'
        printf 'netdiag - Cross-Platform Client Network Diagnostics\n'
        printf 'Host: %s | OS: %s | Priv: %s\n' "$HOST_NAME" "$OS_VERSION" "$PRIV_LABEL"
        printf 'Time: %s | Report: %s\n' "$RUN_TIMESTAMP" "$OUT_PATH"
        printf '================================================================================\n'
        printf 'STAGE   CHECK                     STATUS  DETAIL\n'
        printf -- '--------------------------------------------------------------------------------\n'
        cat "$SUMMARY_ROWS_FILE"
        printf -- '--------------------------------------------------------------------------------\n'
        printf 'DIAGNOSIS (Exit Code %s):\n' "$EXIT_CODE"
        printf '%s\n' "$DIAG_LINE1"
        if [ -n "$DIAG_LINE2" ]; then
            printf '%s\n' "$DIAG_LINE2"
        fi
        printf 'Report file: %s\n' "$OUT_PATH"
        printf '================================================================================\n'
    } > "$_sum_file"
}

write_final_report() {
    _sum_tmp="$TMP_DIR/summary.txt"
    build_summary "$_sum_tmp"

    # Output verbatim summary to terminal
    cat "$_sum_tmp"

    # Write verbatim summary + raw === SECTION === outputs to --out report file
    if { cat "$_sum_tmp"; cat "$RAW_SECTIONS_FILE"; } > "$OUT_PATH" 2>/dev/null; then
        :
    else
        printf 'Warning: Could not write report file to %s\n' "$OUT_PATH" >&2
    fi
}

# ---------------------------------------------------------------------------
# Main Orchestration
# ---------------------------------------------------------------------------
main() {
    parse_args "$@"
    resolve_configuration

    # Create private temporary workspace
    if command -v mktemp >/dev/null 2>&1; then
        TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/netdiag.XXXXXX")
    else
        TMP_DIR="${TMPDIR:-/tmp}/netdiag.$$"
        mkdir -p "$TMP_DIR"
    fi
    SUMMARY_ROWS_FILE="$TMP_DIR/summary_rows.txt"
    RAW_SECTIONS_FILE="$TMP_DIR/raw_sections.txt"
    : > "$SUMMARY_ROWS_FILE"
    : > "$RAW_SECTIONS_FILE"

    run_stage0

    if ! run_stage1; then
        add_row "Stage 2" "Gateway Reachability" "[SKIP]" "Skipped due to Stage 1 failure"
        add_row "Stage 2" "VPN & Proxy Detection" "[SKIP]" "Skipped due to Stage 1 failure"
        add_row "Stage 3" "WAN Transit (L3/L4)" "[SKIP]" "Skipped due to Stage 1 failure"
        add_row "Stage 4" "DNS Resolution" "[SKIP]" "Skipped due to Stage 1 failure"
        add_row "Stage 5" "Captive Portal Check" "[SKIP]" "Skipped due to Stage 1 failure"
        add_row "Stage 5" "HTTPS / Proxy Path" "[SKIP]" "Skipped due to Stage 1 failure"
        write_final_report
        exit "$EXIT_CODE"
    fi

    if ! run_stage2; then
        add_row "Stage 3" "WAN Transit (L3/L4)" "[SKIP]" "Skipped due to Stage 2 failure"
        add_row "Stage 4" "DNS Resolution" "[SKIP]" "Skipped due to Stage 2 failure"
        add_row "Stage 5" "Captive Portal Check" "[SKIP]" "Skipped due to Stage 2 failure"
        add_row "Stage 5" "HTTPS / Proxy Path" "[SKIP]" "Skipped due to Stage 2 failure"
        write_final_report
        exit "$EXIT_CODE"
    fi

    if ! run_stage3; then
        add_row "Stage 4" "DNS Resolution" "[SKIP]" "Skipped due to Stage 3 failure"
        add_row "Stage 5" "Captive Portal Check" "[SKIP]" "Skipped due to Stage 3 failure"
        add_row "Stage 5" "HTTPS / Proxy Path" "[SKIP]" "Skipped due to Stage 3 failure"
        write_final_report
        exit "$EXIT_CODE"
    fi

    if ! run_stage4; then
        add_row "Stage 5" "Captive Portal Check" "[SKIP]" "Skipped due to Stage 4 failure"
        add_row "Stage 5" "HTTPS / Proxy Path" "[SKIP]" "Skipped due to Stage 4 failure"
        write_final_report
        exit "$EXIT_CODE"
    fi

    run_stage5 || true

    write_final_report
    exit "$EXIT_CODE"
}

main "$@"
