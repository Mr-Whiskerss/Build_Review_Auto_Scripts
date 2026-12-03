#!/usr/bin/env bash
#===============================================================================
# Linux Build Review Script
# Based on CIS Benchmarks, DISA STIGs and real-world build review findings.
# For authorised penetration testing and security assessments only.
#===============================================================================
# Usage: sudo ./linux-build-review.sh [options]
#
# Options:
#   -o, --output FILE    Write the text report to FILE (or into FILE if it is a
#                        directory). Default: ./linux-review-<host>-<timestamp>.txt
#   -q, --quiet          No terminal output; write the report files only
#       --no-color       Disable colours
#       --json           Also write findings as JSON   (<report>.json)
#       --csv            Also write findings as CSV    (<report>.csv)
#       --html           Also write an HTML report     (<report>.html)
#       --all-formats    Shorthand for --json --csv --html
#       --skip-updates   Skip the package update check (can need network access)
#       --quick          Skip slow filesystem-wide scans (SUID, world-writable,
#                        credential keyword search)
#   -V, --version        Print the version and exit
#   -h, --help           Show this help message
#
# Exit codes:
#   0  no Critical or High findings     1  High findings present
#   2  Critical findings present        64 bad command-line usage
#
# The report contains host identifiers and possible credential material, so all
# output files are created with 0600 permissions.
#===============================================================================

set -o pipefail
umask 077
export LC_ALL=C

VERSION="3.0.0"
SCRIPT_TITLE="Linux Build Review"
TOOL_ID="linux-build-review"
ID_PREFIX="LNX"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
HOSTNAME_SHORT=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo "unknown")

OUTPUT_FILE=""
QUIET=false
USE_COLOR=true
WANT_JSON=false
WANT_CSV=false
WANT_HTML=false
SKIP_UPDATES=false
QUICK=false

WORKDIR=""
FINDINGS_DB=""
EVIDENCE_DB=""
CURRENT_SECTION="General"
FINDING_SEQ=0
LAST_ID=""

CRITICAL_COUNT=0
HIGH_COUNT=0
MEDIUM_COUNT=0
LOW_COUNT=0
CHECK_COUNT=0
INFO_COUNT=0
PASS_COUNT=0

# Populated by init_context
OS_ID=""
OS_VERSION_ID=""
OS_PRETTY=""
DISTRO_FAMILY="unknown"
HOME_DIRS=""
SSHD_CFG=""
SSHD_CFG_SOURCE=""
FS_SCAN=""

RED='' ORANGE='' YELLOW='' GREEN='' BLUE='' CYAN='' MAGENTA='' WHITE='' GREY='' NC='' BOLD=''

#===============================================================================
# Argument handling
#===============================================================================

show_help() {
    cat <<EOF
${SCRIPT_TITLE} Script v${VERSION}

Usage: sudo $0 [options]

Options:
  -o, --output FILE    Write the text report to FILE (or into FILE if it is a directory)
  -q, --quiet          No terminal output; write the report files only
      --no-color       Disable colours
      --json           Also write findings as JSON   (<report>.json)
      --csv            Also write findings as CSV    (<report>.csv)
      --html           Also write an HTML report     (<report>.html)
      --all-formats    Shorthand for --json --csv --html
      --skip-updates   Skip the package update check
      --quick          Skip slow filesystem-wide scans
  -V, --version        Print the version and exit
  -h, --help           Show this help message

Exit codes: 0 = no Critical/High, 1 = High present, 2 = Critical present, 64 = usage error

Example:
  sudo $0 --all-formats -o /tmp/
EOF
}

usage_error() {
    echo "Error: $1" >&2
    echo "Run '$0 --help' for usage." >&2
    exit 64
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -o|--output)
                { [ -n "${2:-}" ] && [ "${2#-}" = "$2" ]; } || usage_error "$1 requires a file name"
                OUTPUT_FILE="$2"; shift 2 ;;
            --output=*)
                OUTPUT_FILE="${1#*=}"
                [ -n "$OUTPUT_FILE" ] || usage_error "--output requires a file name"
                shift ;;
            -q|--quiet)       QUIET=true; USE_COLOR=false; shift ;;
            --no-color|--no-colour) USE_COLOR=false; shift ;;
            --json)           WANT_JSON=true; shift ;;
            --csv)            WANT_CSV=true; shift ;;
            --html)           WANT_HTML=true; shift ;;
            --all-formats)    WANT_JSON=true; WANT_CSV=true; WANT_HTML=true; shift ;;
            --skip-updates)   SKIP_UPDATES=true; shift ;;
            --quick)          QUICK=true; shift ;;
            -V|--version)     echo "${SCRIPT_TITLE} v${VERSION}"; exit 0 ;;
            -h|--help)        show_help; exit 0 ;;
            *)                usage_error "unknown option: $1" ;;
        esac
    done
}

enable_colors() {
    RED=$'\033[0;31m'; ORANGE=$'\033[0;33m'; YELLOW=$'\033[1;33m'; GREEN=$'\033[0;32m'
    BLUE=$'\033[0;34m'; CYAN=$'\033[0;36m'; MAGENTA=$'\033[0;35m'; WHITE=$'\033[1;37m'
    GREY=$'\033[0;90m'; NC=$'\033[0m'; BOLD=$'\033[1m'
}

#===============================================================================
# Output & findings
#===============================================================================

banner() {
    local rule="==============================================================================="
    echo ""
    printf '%s\n' "${BOLD}${WHITE}${rule}${NC}" "${BOLD}${WHITE} $1${NC}" "${BOLD}${WHITE}${rule}${NC}"
}

section() {
    CURRENT_SECTION="$1"
    echo ""
    printf '%s\n' "${BOLD}${CYAN}--- $1 ---${NC}"
    echo ""
}

subsection() {
    echo ""
    printf '%s\n' "${BOLD}${MAGENTA}>> $1${NC}"
}

# Strip tabs, newlines and control characters so a value fits in one TSV field.
sanitize() {
    printf '%s' "$1" | tr '\t\r\n' '   ' | tr -d '\000-\010\013-\037'
}

# finding <critical|high|medium|low|check|info|pass> <title> [detail]
finding() {
    local sev="$1" title="$2" detail="${3:-}" tag color
    case "$sev" in
        critical) tag="[CRITICAL]"; color="${RED}${BOLD}"; CRITICAL_COUNT=$((CRITICAL_COUNT + 1)) ;;
        high)     tag="[HIGH]";     color="$ORANGE";       HIGH_COUNT=$((HIGH_COUNT + 1)) ;;
        medium)   tag="[MEDIUM]";   color="$YELLOW";       MEDIUM_COUNT=$((MEDIUM_COUNT + 1)) ;;
        low)      tag="[LOW]";      color="$CYAN";         LOW_COUNT=$((LOW_COUNT + 1)) ;;
        check)    tag="[CHECK]";    color="$MAGENTA";      CHECK_COUNT=$((CHECK_COUNT + 1)) ;;
        pass)     tag="[PASS]";     color="$GREEN";        PASS_COUNT=$((PASS_COUNT + 1)) ;;
        *)        tag="[INFO]";     color="$BLUE";         INFO_COUNT=$((INFO_COUNT + 1)) ;;
    esac

    FINDING_SEQ=$((FINDING_SEQ + 1))
    LAST_ID=$(printf '%s-%03d' "$ID_PREFIX" "$FINDING_SEQ")

    case "$sev" in
        critical|high|medium|low) printf '%s %s\n' "${color}${tag}${NC}" "${BOLD}${title}${NC}" ;;
        *)                        printf '%s %s\n' "${color}${tag}${NC}" "$title" ;;
    esac
    [ -n "$detail" ] && printf '    %s\n' "${GREY}${detail}${NC}"

    printf '%s\t%s\t%s\t%s\t%s\n' "$LAST_ID" "${tag//[\[\]]/}" "$(sanitize "$CURRENT_SECTION")" \
        "$(sanitize "$title")" "$(sanitize "$detail")" >> "$FINDINGS_DB"
}

# cmd_output <text> [max_lines]: print evidence lines and attach them to the
# most recent finding.
cmd_output() {
    local text="$1" max="${2:-0}" total
    [ -z "$text" ] && return
    total=$(printf '%s\n' "$text" | grep -c '[^[:space:]]')
    if [ "$max" -gt 0 ] && [ "$total" -gt "$max" ]; then
        text=$(printf '%s\n' "$text" | grep '[^[:space:]]' | head -n "$max")
    fi
    printf '%s\n' "$text" | grep '[^[:space:]]' | sed "s/^/    ${GREY//\//\\/}/; s/\$/${NC//\//\\/}/"
    if [ "$max" -gt 0 ] && [ "$total" -gt "$max" ]; then
        printf '    %s\n' "${GREY}... and $((total - max)) more${NC}"
    fi
    [ -n "$LAST_ID" ] && printf '%s\n' "$text" | tr '\t\r' '  ' | tr -d '\000-\010\013-\037' | \
        awk -v id="$LAST_ID" 'NF { print id "\t" $0 }' >> "$EVIDENCE_DB"
}

count_lines() {
    [ -z "$1" ] && { echo 0; return; }
    printf '%s\n' "$1" | grep -c '[^[:space:]]'
}

#===============================================================================
# Helpers
#===============================================================================

is_root() { [ "${EUID:-$(id -u)}" -eq 0 ]; }
have() { command -v "$1" >/dev/null 2>&1; }
is_service_running() { have systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }
is_service_enabled() { have systemctl && systemctl is-enabled --quiet "$1" 2>/dev/null; }
service_present() { is_service_running "$1" || is_service_enabled "$1"; }

run_timeout() {
    local secs="$1"; shift
    if have timeout; then timeout "$secs" "$@"; else "$@"; fi
}

# ver_lt A B: true when version A sorts before version B.
ver_lt() {
    [ "$1" = "$2" ] && return 1
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]
}

# ver_in_range V LOW HIGH: LOW <= V < HIGH
ver_in_range() { ! ver_lt "$1" "$2" && ver_lt "$1" "$3"; }

sysctl_val() { sysctl -n "$1" 2>/dev/null; }

# Permission bits granted beyond an allowed maximum (octal), e.g.
# extra_perms 664 644 -> 20
extra_perms() { printf '%o' $(( (8#$1 & ~8#$2) & 8#7777 )); }

# check_mode <file> <max_octal> <severity> <description>
check_mode() {
    local file="$1" max="$2" sev="$3" desc="$4" mode owner extra
    [ -e "$file" ] || return
    mode=$(stat -c '%a' "$file" 2>/dev/null) || return
    owner=$(stat -c '%U:%G' "$file" 2>/dev/null)
    extra=$(extra_perms "$mode" "$max")
    if [ "$extra" != "0" ]; then
        finding "$sev" "${desc}: ${file} has permissive mode ${mode}" "Expected ${max} or stricter (owner ${owner})"
    elif [ "${owner%%:*}" != "root" ]; then
        finding "$sev" "${desc}: ${file} is not owned by root" "Owner: ${owner}, mode ${mode}"
    else
        finding pass "${file} permissions OK (${mode} ${owner})"
    fi
}

# Writable by someone other than root (world-writable, group-writable by a
# non-root group, or owned by a non-root user).
unsafe_writable() {
    local info mode user group
    info=$(stat -L -c '%a %U %G' "$1" 2>/dev/null) || return 1
    read -r mode user group <<< "$info"
    [ $(( 8#$mode & 8#0002 )) -ne 0 ] && return 0
    [ $(( 8#$mode & 8#0020 )) -ne 0 ] && [ "$group" != "root" ] && return 0
    [ "$user" != "root" ] && return 0
    return 1
}

# Lines from the filesystem scan of a given type (SUID, SGID, WWF, WWD, UNOWNED).
fs_scan_type() {
    printf '%s\n' "$FS_SCAN" | awk -F'\t' -v t="$1" '$1 == t { print $4 " (owner " $2 ", mode " $3 ")" }'
}

fs_scan_paths() {
    printf '%s\n' "$FS_SCAN" | awk -F'\t' -v t="$1" '$1 == t { print $4 }'
}

init_context() {
    if [ -r /etc/os-release ]; then
        OS_ID=$(. /etc/os-release && echo "${ID:-unknown}")
        OS_VERSION_ID=$(. /etc/os-release && echo "${VERSION_ID:-}")
        OS_PRETTY=$(. /etc/os-release && echo "${PRETTY_NAME:-$ID}")
        local like
        like=$(. /etc/os-release && echo "${ID_LIKE:-}")
    elif [ -f /etc/redhat-release ]; then
        OS_ID="rhel"; OS_PRETTY=$(cat /etc/redhat-release)
    elif [ -f /etc/debian_version ]; then
        OS_ID="debian"; OS_PRETTY="Debian $(cat /etc/debian_version)"
    else
        OS_ID="unknown"; OS_PRETTY="$(uname -s) $(uname -r)"
    fi

    case "$OS_ID $like" in
        *ubuntu*|*debian*|*kali*|*linuxmint*|*pop*|*raspbian*) DISTRO_FAMILY="debian" ;;
        *rhel*|*centos*|*fedora*|*rocky*|*alma*|*ol\ *|*oracle*|*amzn*) DISTRO_FAMILY="rhel" ;;
        *suse*|*sles*) DISTRO_FAMILY="suse" ;;
        *arch*|*manjaro*) DISTRO_FAMILY="arch" ;;
        *alpine*) DISTRO_FAMILY="alpine" ;;
    esac

    # Root plus every regular user's home directory, not only /home/*.
    HOME_DIRS=$(awk -F: '($3 == 0 || $3 >= 1000) && $6 != "" && $6 != "/" { print $6 }' /etc/passwd 2>/dev/null | sort -u | \
        while IFS= read -r d; do [ -d "$d" ] && printf '%s\n' "$d"; done)

    load_sshd_config
}

# Effective sshd settings as "key value" lines with lowercase keys. Uses
# `sshd -T` when possible (handles Include, Match defaults and built-in
# defaults); otherwise parses the files with first-match-wins semantics.
load_sshd_config() {
    SSHD_CFG=""
    if is_root && have sshd; then
        SSHD_CFG=$(sshd -T 2>/dev/null)
        [ -n "$SSHD_CFG" ] && SSHD_CFG_SOURCE="sshd -T (effective configuration)"
    fi
    if [ -z "$SSHD_CFG" ] && [ -r /etc/ssh/sshd_config ]; then
        local files=""
        if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d' /etc/ssh/sshd_config 2>/dev/null; then
            files=$(ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null)
        fi
        # shellcheck disable=SC2086
        SSHD_CFG=$(awk '
            FNR == 1 { inmatch = 0 }
            /^[[:space:]]*#/ || NF == 0 { next }
            tolower($1) == "match" { inmatch = 1 }
            inmatch { next }
            { k = tolower($1); if (!(k in seen)) { seen[k] = 1; $1 = ""; sub(/^[ \t]+/, ""); print k " " $0 } }
        ' $files /etc/ssh/sshd_config 2>/dev/null)
        SSHD_CFG_SOURCE="parsed from config files (run as root for the effective configuration)"
    fi
}

ssh_get() {
    printf '%s\n' "$SSHD_CFG" | awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }'
}

#===============================================================================
# PHASE 1: SYSTEM INFORMATION
#===============================================================================

in_container() {
    [ -f /.dockerenv ] || [ -f /run/.containerenv ] && return 0
    have systemd-detect-virt && systemd-detect-virt -cq 2>/dev/null && return 0
    grep -qaE 'docker|kubepods|containerd|lxc' /proc/1/cgroup 2>/dev/null
}

# Compare today against a published end-of-support date (YYYYMMDD).
eol_report() {
    local name="$1" end="$2" today
    today=$(date +%Y%m%d)
    local pretty="${end:0:4}-${end:4:2}-${end:6:2}"
    if [ "$today" -gt "$end" ]; then
        finding high "End-of-Life OS: ${name}" "Vendor support ended ${pretty}; no further security updates"
    elif [ "$today" -gt "$(( ${end:0:4} - 1 ))${end:4:4}" ]; then
        finding low "${name} reaches end of support on ${pretty}" "Plan an upgrade within the next year"
    else
        finding pass "${name} is in vendor support (until ${pretty})"
    fi
}

check_os_eol() {
    local major="${OS_VERSION_ID%%.*}"
    case "$OS_ID" in
        ubuntu)
            local yy="${OS_VERSION_ID%%.*}" mm="${OS_VERSION_ID#*.}"
            case "$yy$mm" in *[!0-9]*|'') finding check "Could not parse Ubuntu version '${OS_VERSION_ID}'"; return ;; esac
            yy=$((10#$yy)); mm=$((10#${mm:0:2}))
            if [ "$mm" -eq 4 ] && [ $((yy % 2)) -eq 0 ]; then
                local std_end="$((2000 + yy + 5))0531" esm_end="$((2000 + yy + 10))0430" today
                today=$(date +%Y%m%d)
                if [ "$today" -gt "$esm_end" ]; then
                    eol_report "Ubuntu ${OS_VERSION_ID} LTS" "$esm_end"
                elif [ "$today" -gt "$std_end" ]; then
                    if have pro && pro status 2>/dev/null | grep -qE '^esm-infra +yes +enabled'; then
                        finding low "Ubuntu ${OS_VERSION_ID} LTS standard support has ended" "Covered by Ubuntu Pro ESM until ${esm_end:0:4}; plan an upgrade"
                    else
                        finding high "Ubuntu ${OS_VERSION_ID} LTS standard support has ended" "Ended ${std_end:0:4}-05; Ubuntu Pro ESM is not enabled, so most packages get no security fixes"
                    fi
                else
                    eol_report "Ubuntu ${OS_VERSION_ID} LTS" "$std_end"
                fi
            else
                # Interim releases are supported for nine months.
                local m=$(( (2000 + yy) * 12 + mm - 1 + 9 ))
                eol_report "Ubuntu ${OS_VERSION_ID} (interim)" "$(printf '%04d%02d28' $((m / 12)) $((m % 12 + 1)))"
            fi
            ;;
        debian)
            case "$major" in
                [1-7]) eol_report "Debian ${major}" 20180601 ;;
                8)  eol_report "Debian 8 (jessie)" 20200630 ;;
                9)  eol_report "Debian 9 (stretch)" 20220630 ;;
                10) eol_report "Debian 10 (buster)" 20240630 ;;
                11) eol_report "Debian 11 (bullseye)" 20260831 ;;
                12) eol_report "Debian 12 (bookworm)" 20280630 ;;
                13) eol_report "Debian 13 (trixie)" 20300630 ;;
                *)  finding info "Debian ${OS_VERSION_ID:-testing/unstable}: verify support status" ;;
            esac
            ;;
        centos)
            if printf '%s' "$OS_PRETTY" | grep -qi stream; then
                case "$major" in
                    8) eol_report "CentOS Stream 8" 20240531 ;;
                    9) eol_report "CentOS Stream 9" 20270531 ;;
                    *) finding info "CentOS Stream ${major}: verify support status" ;;
                esac
            else
                case "$major" in
                    [1-6]) eol_report "CentOS ${major}" 20201130 ;;
                    7) eol_report "CentOS 7" 20240630 ;;
                    8) eol_report "CentOS Linux 8" 20211231 ;;
                    *) finding info "CentOS ${major}: verify support status" ;;
                esac
            fi
            ;;
        rhel|rocky|almalinux|ol)
            case "$major" in
                [1-6]) eol_report "${OS_PRETTY}" 20201130 ;;
                7) eol_report "${OS_PRETTY}" 20240630 ;;
                8) eol_report "${OS_PRETTY}" 20290531 ;;
                9) eol_report "${OS_PRETTY}" 20320531 ;;
                10) eol_report "${OS_PRETTY}" 20350531 ;;
                *) finding info "${OS_PRETTY}: verify support status" ;;
            esac
            ;;
        amzn)
            case "$OS_VERSION_ID" in
                2018*|1) eol_report "Amazon Linux AMI ${OS_VERSION_ID}" 20231231 ;;
                2)    eol_report "Amazon Linux 2" 20260630 ;;
                2023) eol_report "Amazon Linux 2023" 20290630 ;;
                *)    finding info "Amazon Linux ${OS_VERSION_ID}: verify support status" ;;
            esac
            ;;
        *)
            finding check "Support status of ${OS_PRETTY} not evaluated" "Verify against the vendor lifecycle page"
            ;;
    esac
}

phase1_system_info() {
    banner "PHASE 1: SYSTEM INFORMATION"

    section "1.1 Operating System"
    finding info "OS: ${OS_PRETTY}"
    finding info "Kernel: $(uname -srm 2>/dev/null)"
    finding info "Hostname: $(hostname -f 2>/dev/null || hostname)"
    finding info "Uptime: $(uptime -p 2>/dev/null || uptime)"
    if have systemd-detect-virt; then
        finding info "Virtualisation: $(systemd-detect-virt 2>/dev/null || echo none)"
    fi
    if in_container; then
        finding check "Running inside a container" "Results describe the container, not the underlying host"
    fi
    check_os_eol

    section "1.2 Running Services"
    if have systemctl; then
        local services
        services=$(systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1}')
        finding info "Running services (systemd): $(count_lines "$services")"
        cmd_output "$services" 60
    else
        finding info "systemd not available"
        cmd_output "$(ps -eo user,pid,comm 2>/dev/null | head -40)"
    fi

    section "1.3 Listening Ports"
    local listening=""
    if have ss; then
        listening=$(ss -tulnp 2>/dev/null)
    elif have netstat; then
        listening=$(netstat -tulnp 2>/dev/null)
    fi
    if [ -n "$listening" ]; then
        finding info "Listening sockets:"
        cmd_output "$listening"
        is_root || finding info "Process names for other users' sockets are only visible as root"
    else
        finding check "Could not enumerate listening ports (ss/netstat missing)"
    fi

    # Sensitive services bound to a non-loopback address.
    local socks=""
    if have ss; then
        socks=$(ss -Htuln 2>/dev/null | awk '{ print $1, $5 }')
    elif have netstat; then
        socks=$(netstat -tuln 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ { print $1, $4 }')
    fi
    if [ -n "$socks" ]; then
        local exposed
        exposed=$(printf '%s\n' "$socks" | awk '
            BEGIN {
                split("21:FTP 23:Telnet 69:TFTP 111:RPCbind 135:MSRPC 139:NetBIOS 445:SMB 512:rexec 513:rlogin 514:rsh 873:rsync 2049:NFS 2375:Docker-API 3306:MySQL 3389:RDP 5432:PostgreSQL 5900:VNC 5984:CouchDB 6379:Redis 9200:Elasticsearch 11211:Memcached 27017:MongoDB", a, " ")
                for (i in a) { split(a[i], p, ":"); svc[p[1]] = p[2] }
            }
            {
                addr = $2; port = addr; sub(/.*:/, "", port); host = addr; sub(/:[^:]*$/, "", host)
                if (host ~ /^(127\.|\[::1\]|::1)/) next
                if (port in svc) print svc[port] " on " $1 " " addr
            }' | sort -u)
        if [ -n "$exposed" ]; then
            finding medium "Sensitive services listening on non-loopback interfaces" "Confirm each is required and restricted by firewall"
            cmd_output "$exposed"
            if printf '%s\n' "$exposed" | grep -q '^Docker-API'; then
                finding critical "Port 2375 (plaintext Docker API) listening on a non-loopback interface" \
                    "An unauthenticated Docker API gives remote root; confirm with: curl http://<host>:2375/version"
            fi
        else
            finding pass "No commonly abused services listening on external interfaces"
        fi
    fi
}

#===============================================================================
# PHASE 2: PATCH MANAGEMENT
#===============================================================================

phase2_patching() {
    banner "PHASE 2: PATCH MANAGEMENT"

    section "2.1 Pending Package Updates"
    if [ "$SKIP_UPDATES" = true ]; then
        finding info "Skipped (--skip-updates)"
    else
        case "$DISTRO_FAMILY" in
            debian)
                if have apt; then
                    local upd n s
                    upd=$(apt list --upgradable 2>/dev/null | grep -v '^Listing')
                    n=$(count_lines "$upd")
                    s=$(printf '%s\n' "$upd" | grep -c -- '-security')
                    if [ "$s" -gt 0 ]; then
                        finding high "${s} security update(s) pending (${n} total)" "Apply outstanding security updates"
                        cmd_output "$(printf '%s\n' "$upd" | grep -- '-security')" 25
                    elif [ "$n" -gt 0 ]; then
                        finding medium "${n} package update(s) pending"
                        cmd_output "$upd" 25
                    else
                        finding pass "No pending package updates"
                    fi
                    if [ -z "$(find /var/lib/apt/lists -maxdepth 1 -name '*Release' -mtime -7 2>/dev/null | head -1)" ]; then
                        finding low "APT package lists are more than 7 days old" "Pending update results may be incomplete; run apt update"
                    fi
                fi
                ;;
            rhel)
                local pm=""
                have dnf && pm=dnf
                [ -z "$pm" ] && have yum && pm=yum
                if [ -n "$pm" ]; then
                    local out rc sec_out s n
                    out=$(run_timeout 180 "$pm" -q check-update 2>/dev/null); rc=$?
                    n=$(printf '%s\n' "$out" | grep -cE '^[[:alnum:]_.+-]+\.[[:alnum:]_]+[[:space:]]+[[:alnum:]]')
                    sec_out=$(run_timeout 180 "$pm" -q updateinfo list --security 2>/dev/null | grep -iE 'sec|important|critical|moderate')
                    s=$(count_lines "$sec_out")
                    if [ "$s" -gt 0 ]; then
                        finding high "${s} security advisory update(s) pending (${n} packages total)"
                        cmd_output "$sec_out" 25
                    elif [ "$rc" -eq 100 ] && [ "$n" -gt 0 ]; then
                        finding medium "${n} package update(s) pending"
                        cmd_output "$out" 25
                    elif [ "$rc" -eq 0 ]; then
                        finding pass "No pending package updates"
                    else
                        finding check "Could not query ${pm} for updates (exit ${rc}; repository access may be required)"
                    fi
                fi
                ;;
            suse)
                if have zypper; then
                    local p
                    p=$(run_timeout 180 zypper --non-interactive --quiet list-patches --category security 2>/dev/null | grep -c '|.*security')
                    if [ "$p" -gt 0 ]; then finding high "${p} security patch(es) pending"; else finding pass "No pending security patches reported by zypper"; fi
                fi
                ;;
            *)
                finding check "Package update check not implemented for ${OS_PRETTY}" "Verify patch level manually"
                ;;
        esac
    fi

    section "2.2 Automatic Updates"
    case "$DISTRO_FAMILY" in
        debian)
            if have apt-config && apt-config dump 2>/dev/null | grep -q 'APT::Periodic::Unattended-Upgrade "1"'; then
                finding pass "Unattended security upgrades are enabled"
            else
                finding low "Unattended security upgrades are not enabled" "Enable unattended-upgrades or confirm a managed patch process exists"
            fi
            ;;
        rhel)
            if is_service_enabled dnf-automatic.timer || is_service_enabled dnf-automatic-install.timer || \
               is_service_enabled dnf5-automatic.timer || is_service_enabled yum-cron; then
                finding pass "Automatic updates (dnf-automatic/yum-cron) are enabled"
            else
                finding low "Automatic updates are not enabled" "Enable dnf-automatic or confirm a managed patch process exists"
            fi
            ;;
        *) finding info "Automatic update configuration not evaluated for this distribution" ;;
    esac

    section "2.3 Restart Status"
    local running newest
    running=$(uname -r)
    if [ -f /var/run/reboot-required ]; then
        finding medium "A system restart is pending to complete updates"
        cmd_output "$(cat /var/run/reboot-required.pkgs 2>/dev/null | sort -u)" 15
    elif have needs-restarting && ! needs-restarting -r >/dev/null 2>&1; then
        finding medium "A system restart is pending to complete updates (needs-restarting)"
    fi
    newest=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's|/boot/vmlinuz-||' | grep -v rescue | sort -V | tail -1)
    if [ -n "$newest" ] && [ "$newest" != "$running" ] && ver_lt "$running" "$newest"; then
        finding medium "Newer kernel installed but not running" "Running ${running}; installed ${newest}"
    else
        finding pass "Running the newest installed kernel (${running})"
    fi
}

#===============================================================================
# PHASE 3: USER AND AUTHENTICATION REVIEW
#===============================================================================

phase3_users() {
    banner "PHASE 3: USER AND AUTHENTICATION REVIEW"

    section "3.1 User Accounts"
    local uid0 uid0_count dups
    uid0=$(awk -F: '$3 == 0 { print $1 }' /etc/passwd 2>/dev/null)
    uid0_count=$(count_lines "$uid0")
    if [ "$uid0_count" -gt 1 ]; then
        finding critical "Multiple UID 0 accounts" "Only root should have UID 0"
        cmd_output "$uid0"
    elif [ "$uid0" = "root" ]; then
        finding pass "Only root has UID 0"
    fi

    dups=$(cut -d: -f3 /etc/passwd 2>/dev/null | sort | uniq -d)
    if [ -n "$dups" ]; then
        finding medium "Duplicate UIDs in /etc/passwd" "UIDs: $(printf '%s' "$dups" | tr '\n' ' ')"
    else
        finding pass "No duplicate UIDs"
    fi
    dups=$(cut -d: -f1 /etc/passwd 2>/dev/null | sort | uniq -d)
    [ -n "$dups" ] && finding medium "Duplicate user names in /etc/passwd" "$(printf '%s' "$dups" | tr '\n' ' ')"

    subsection "Accounts with interactive shells"
    local shells
    shells=$(awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7 != "" { print $1 " (uid " $3 ") -> " $7 }' /etc/passwd 2>/dev/null)
    finding info "Accounts with login shells: $(count_lines "$shells")"
    cmd_output "$shells"

    local uid_min sys_shells
    uid_min=$(awk '/^UID_MIN/ { print $2 }' /etc/login.defs 2>/dev/null)
    uid_min=${uid_min:-1000}
    sys_shells=$(awk -F: -v m="$uid_min" '$3 > 0 && $3 < m && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7 != "" { print $1 " -> " $7 }' /etc/passwd 2>/dev/null)
    if [ -n "$sys_shells" ]; then
        finding low "System accounts with interactive shells" "Service accounts should use nologin"
        cmd_output "$sys_shells"
    fi

    subsection "Password hashes"
    if is_root && [ -r /etc/shadow ]; then
        local empty weak locked
        empty=$(awk -F: '$2 == "" { print $1 }' /etc/shadow)
        if [ -n "$empty" ]; then
            finding critical "Accounts with empty passwords" "Anyone can log in as these users"
            cmd_output "$empty"
        else
            finding pass "No accounts with empty passwords"
        fi
        weak=$(awk -F: '$2 ~ /^\$1\$/ { print $1 " (MD5)" } $2 ~ /^[A-Za-z0-9.\/]{13}$/ { print $1 " (DES)" } $2 ~ /^\$2a?\$/ { print $1 " (legacy bcrypt)" }' /etc/shadow)
        if [ -n "$weak" ]; then
            finding high "Passwords stored with weak hash algorithms" "Reset these passwords after setting ENCRYPT_METHOD to SHA512 or YESCRYPT"
            cmd_output "$weak"
        else
            finding pass "No passwords use MD5/DES hashes"
        fi
        locked=$(awk -F: '$2 ~ /^[!*]/ { print $1 }' /etc/shadow)
        finding info "Locked / no-login accounts: $(count_lines "$locked")"
    else
        finding info "Cannot read /etc/shadow (not root) - password hash checks skipped"
    fi

    section "3.2 Privileged Group Membership"
    local g members
    for g in sudo wheel admin root adm shadow docker lxd lxc disk libvirt kvm; do
        members=$(getent group "$g" 2>/dev/null | cut -d: -f4)
        [ -z "$members" ] && continue
        case "$g" in
            docker|lxd|lxc|disk)
                finding high "Users in '${g}' group (root-equivalent)" "Members: ${members}" ;;
            libvirt|kvm|shadow)
                finding medium "Users in '${g}' group (privilege escalation risk)" "Members: ${members}" ;;
            *)
                finding info "Group '${g}': ${members}" ;;
        esac
    done

    section "3.3 SSH Server Configuration"
    if [ -z "$SSHD_CFG" ]; then
        finding info "OpenSSH server configuration not found"
    else
        finding info "Source: ${SSHD_CFG_SOURCE}"
        if ! service_present ssh && ! service_present sshd && ! service_present ssh.socket; then
            finding info "SSH server appears to be installed but not running"
        fi
        check_sshd
    fi

    section "3.4 Sudo Configuration"
    check_sudo

    section "3.5 Trust Files and Home Directories"
    local trust
    trust=$( { [ -f /etc/hosts.equiv ] && echo /etc/hosts.equiv; \
               printf '%s\n' "$HOME_DIRS" | while IFS= read -r d; do
                   [ -n "$d" ] && for f in .rhosts .shosts .netrc; do [ -f "$d/$f" ] && echo "$d/$f"; done
               done; } 2>/dev/null)
    if [ -n "$trust" ]; then
        finding medium "Legacy trust / plaintext credential files present (.rhosts, .netrc, hosts.equiv)"
        cmd_output "$trust"
    else
        finding pass "No .rhosts, .shosts, .netrc or hosts.equiv files"
    fi

    local ww_homes="" wr_homes="" d mode
    while IFS= read -r d; do
        [ -z "$d" ] && continue
        mode=$(stat -c '%a' "$d" 2>/dev/null) || continue
        [ $(( 8#$mode & 8#0002 )) -ne 0 ] && ww_homes+="$d ($mode)"$'\n'
        [ $(( 8#$mode & 8#0004 )) -ne 0 ] && wr_homes+="$d ($mode)"$'\n'
    done <<< "$HOME_DIRS"
    if [ -n "$ww_homes" ]; then
        finding high "World-writable home directories" "Other users can plant files (e.g. .bashrc, .ssh/authorized_keys)"
        cmd_output "$ww_homes"
    fi
    if [ -n "$wr_homes" ]; then
        finding low "World-readable home directories" "Consider mode 750 or stricter"
        cmd_output "$wr_homes"
    fi
    [ -z "$ww_homes$wr_homes" ] && finding pass "Home directories are not world-readable or world-writable"
}

check_sshd() {
    local v
    v=$(ssh_get permitrootlogin); v=${v:-prohibit-password}
    case "${v,,}" in
        no) finding pass "PermitRootLogin: no" ;;
        prohibit-password|without-password|forced-commands-only)
            finding low "PermitRootLogin: ${v}" "Root can log in with keys; prefer 'no' and use sudo" ;;
        yes) finding high "SSH root login with password permitted" "PermitRootLogin yes" ;;
        *) finding check "PermitRootLogin: ${v}" ;;
    esac

    v=$(ssh_get passwordauthentication); v=${v:-yes}
    if [ "${v,,}" = "yes" ]; then
        finding medium "SSH password authentication enabled" "Enforce key-based or certificate authentication"
    else
        finding pass "PasswordAuthentication: no"
    fi

    v=$(ssh_get permitemptypasswords)
    if [ "${v,,}" = "yes" ]; then
        finding critical "SSH permits empty passwords" "PermitEmptyPasswords yes"
    else
        finding pass "PermitEmptyPasswords: no"
    fi

    v=$(ssh_get hostbasedauthentication)
    [ "${v,,}" = "yes" ] && finding medium "SSH host-based authentication enabled" "HostbasedAuthentication yes"
    v=$(ssh_get ignorerhosts)
    [ "${v,,}" = "no" ] && finding medium "SSH honours .rhosts files" "IgnoreRhosts no"
    v=$(ssh_get permituserenvironment)
    [ "${v,,}" = "yes" ] && finding medium "SSH PermitUserEnvironment enabled" "Users can set LD_PRELOAD etc. via ~/.ssh/environment"

    v=$(ssh_get x11forwarding)
    if [ "${v,,}" = "yes" ]; then finding low "X11 forwarding enabled" "Disable unless required"; else finding pass "X11Forwarding: no"; fi

    v=$(ssh_get maxauthtries); v=${v:-6}
    case "$v" in
        *[!0-9]*|'') finding check "MaxAuthTries: ${v}" ;;
        *) if [ "$v" -le 4 ]; then finding pass "MaxAuthTries: ${v}"
           else finding low "MaxAuthTries is ${v}" "Recommended: 4 or fewer"; fi ;;
    esac

    v=$(ssh_get logingracetime)
    case "$v" in
        ''|*[!0-9]*) ;;
        *) [ "$v" -eq 0 ] || [ "$v" -gt 60 ] && finding low "LoginGraceTime is ${v}s" "Recommended: 60 seconds or less" ;;
    esac

    v=$(ssh_get clientaliveinterval)
    case "$v" in
        ''|0) finding low "No SSH idle session timeout" "Set ClientAliveInterval/ClientAliveCountMax" ;;
    esac

    v=$(ssh_get protocol)
    [ "$v" = "1" ] || [ "$v" = "2,1" ] || [ "$v" = "1,2" ] && finding critical "SSH protocol 1 enabled"

    local weak
    if [ "${SSHD_CFG_SOURCE#sshd -T}" != "$SSHD_CFG_SOURCE" ]; then
        weak=$( {
            ssh_get ciphers | tr ',' '\n' | grep -E 'cbc|arcfour|3des|blowfish|cast128' | sed 's/^/cipher: /'
            ssh_get macs | tr ',' '\n' | grep -E 'md5|-96|umac-64[@-]|^hmac-sha1(-etm@openssh.com)?$' | sed 's/^/mac: /'
            ssh_get kexalgorithms | tr ',' '\n' | grep -E 'group1-sha1|group14-sha1|group-exchange-sha1|gss-.*sha1' | sed 's/^/kex: /'
        } )
        if [ -n "$weak" ]; then
            finding medium "SSH server offers weak cryptographic algorithms"
            cmd_output "$weak"
        else
            finding pass "No weak SSH ciphers, MACs or key exchange algorithms offered"
        fi
    fi

    local ver
    ver=$(sshd -V 2>&1 | head -1)
    [ -z "$ver" ] || printf '%s' "$ver" | grep -qi 'illegal\|unknown' && ver=$(ssh -V 2>&1 | head -1)
    [ -n "$ver" ] && finding info "OpenSSH version: ${ver}"
}

check_sudo() {
    local sudo_ver
    sudo_ver=$(sudo -V 2>/dev/null | head -1)
    if [ -z "$sudo_ver" ]; then
        finding info "sudo is not installed"
        return
    fi
    finding info "${sudo_ver}"

    if is_root || [ -r /etc/sudoers ]; then
        local nopasswd noauth all_all
        nopasswd=$(grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null)
        if [ -n "$nopasswd" ]; then
            finding high "NOPASSWD sudo rules" "Commands can be run as root without re-authentication"
            cmd_output "$nopasswd"
        else
            finding pass "No NOPASSWD sudo rules"
        fi
        noauth=$(grep -rhE '^[^#]*Defaults.*!authenticate' /etc/sudoers /etc/sudoers.d 2>/dev/null)
        [ -n "$noauth" ] && { finding high "sudo authentication disabled globally (!authenticate)"; cmd_output "$noauth"; }

        all_all=$(grep -rhE '^[^#]*ALL[[:space:]]*=[[:space:]]*\(ALL' /etc/sudoers /etc/sudoers.d 2>/dev/null)
        if [ -n "$all_all" ]; then
            finding info "Users/groups with full sudo rights:"
            cmd_output "$all_all"
        fi

        if ! grep -rqhE '^[^#]*Defaults.*(use_pty|logfile|log_output)' /etc/sudoers /etc/sudoers.d 2>/dev/null; then
            finding low "sudo does not set use_pty or a dedicated logfile" "Consider 'Defaults use_pty' and 'Defaults logfile=/var/log/sudo.log'"
        fi

        local f bad=""
        for f in /etc/sudoers /etc/sudoers.d/*; do
            [ -e "$f" ] || continue
            unsafe_writable "$f" && bad+="$(stat -c '%a %U:%G %n' "$f")"$'\n'
        done
        if [ -n "$bad" ]; then
            finding critical "sudoers files writable by non-root users" "Direct path to root"
            cmd_output "$bad"
        else
            finding pass "sudoers files are only writable by root"
        fi
    else
        finding info "Cannot read /etc/sudoers (not root)"
        local mine
        mine=$(sudo -n -l 2>/dev/null)
        [ -n "$mine" ] && { finding info "sudo -l for current user:"; cmd_output "$mine"; }
    fi
}

#===============================================================================
# PHASE 4: PAM AND PASSWORD POLICY
#===============================================================================

login_defs() { awk -v k="$1" '$1 == k { print $2; exit }' /etc/login.defs 2>/dev/null; }

phase4_pam() {
    banner "PHASE 4: PAM AND PASSWORD POLICY"

    section "4.1 Password Complexity"
    local pwq_files minlen pam_pwq
    pwq_files=$(ls /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null)
    pam_pwq=$(grep -rhE '^[^#]*pam_(pwquality|cracklib|passwdqc)\.so' /etc/pam.d 2>/dev/null)
    if [ -n "$pwq_files" ]; then
        # shellcheck disable=SC2086
        local settings
        settings=$(grep -hvE '^[[:space:]]*(#|$)' $pwq_files 2>/dev/null)
        # shellcheck disable=SC2086
        minlen=$(grep -hE '^[[:space:]]*minlen' $pwq_files 2>/dev/null | tail -1 | sed 's/.*=[[:space:]]*//')
        [ -n "$settings" ] && { finding info "pwquality settings:"; cmd_output "$settings"; }
    fi
    local pam_minlen
    pam_minlen=$(printf '%s\n' "$pam_pwq" | grep -oE 'minlen=[0-9]+' | tail -1 | cut -d= -f2)
    [ -n "$pam_minlen" ] && minlen="$pam_minlen"

    if [ -z "$pam_pwq" ]; then
        finding medium "No password quality module (pam_pwquality/cracklib/passwdqc) in PAM" "Password complexity is not enforced"
    else
        finding pass "Password quality module configured in PAM"
    fi
    case "${minlen:-}" in
        '') finding medium "Password minimum length not configured" "pwquality default is 8 (or 9 with credits); CIS recommends 14" ;;
        *[!0-9]*) finding check "Password minlen: ${minlen}" ;;
        *) if [ "$minlen" -ge 14 ]; then finding pass "Password minimum length: ${minlen}"
           else finding medium "Password minimum length is ${minlen}" "CIS recommends 14 or more"; fi ;;
    esac

    local nullok
    nullok=$(grep -rlE '^[^#]*pam_unix\.so.*nullok' /etc/pam.d 2>/dev/null)
    if [ -n "$nullok" ]; then
        finding medium "pam_unix 'nullok' allows login to accounts with empty passwords" "Remove nullok from the listed PAM files"
        cmd_output "$nullok"
    fi

    section "4.2 Account Lockout"
    local lockout
    lockout=$(grep -rhE '^[^#]*(pam_faillock|pam_tally2?)\.so' /etc/pam.d 2>/dev/null)
    if [ -n "$lockout" ]; then
        finding pass "Account lockout module configured"
        cmd_output "$lockout" 10
        if [ -f /etc/security/faillock.conf ]; then
            local deny
            deny=$(grep -E '^[[:space:]]*deny' /etc/security/faillock.conf | tail -1 | sed 's/.*=[[:space:]]*//')
            [ -n "$deny" ] && finding info "faillock deny = ${deny}"
            [ "${deny:-3}" = "0" ] && finding medium "faillock deny = 0 disables lockout"
        fi
    else
        finding medium "No account lockout policy (pam_faillock/pam_tally2)" "Password brute force is not throttled"
    fi

    section "4.3 Password Aging and Defaults (login.defs)"
    if [ -r /etc/login.defs ]; then
        local max min warn umask_v hash
        max=$(login_defs PASS_MAX_DAYS); min=$(login_defs PASS_MIN_DAYS); warn=$(login_defs PASS_WARN_AGE)
        umask_v=$(login_defs UMASK); hash=$(login_defs ENCRYPT_METHOD)
        finding info "PASS_MAX_DAYS=${max:-unset} PASS_MIN_DAYS=${min:-unset} PASS_WARN_AGE=${warn:-unset} UMASK=${umask_v:-unset}"
        if [ -n "$max" ] && [ "$max" -gt 365 ] 2>/dev/null; then
            finding low "Passwords never effectively expire (PASS_MAX_DAYS=${max})" "Align with your password policy (NCSC: expire on suspicion of compromise)"
        fi
        case "$umask_v" in
            ''|022|0022|002|0002) finding low "Default UMASK is ${umask_v:-unset}" "CIS recommends 027 or stricter" ;;
        esac
        case "${hash^^}" in
            SHA512|YESCRYPT) finding pass "Password hashing: ${hash}" ;;
            '') finding info "ENCRYPT_METHOD not set (PAM configuration decides)" ;;
            *) finding medium "Weak password hashing algorithm: ${hash}" "Use SHA512 or YESCRYPT" ;;
        esac
    fi
}

#===============================================================================
# PHASE 5: FILESYSTEM AND PERMISSIONS
#===============================================================================

run_fs_scan() {
    [ "$QUICK" = true ] && return
    local prune=( \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap \
                     -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /var/lib/containers \
                     -o -fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype smbfs -o -fstype fuse.sshfs \
                     -o -fstype squashfs -o -fstype autofs -o -fstype proc \) -prune -o )
    if find / -maxdepth 0 -printf '' >/dev/null 2>&1; then
        FS_SCAN=$(find / "${prune[@]}" \( \
            \( -type f -perm -4000 -printf 'SUID\t%u\t%m\t%p\n' \) , \
            \( -type f -perm -2000 -printf 'SGID\t%u\t%m\t%p\n' \) , \
            \( -type f -perm -0002 -printf 'WWF\t%u\t%m\t%p\n' \) , \
            \( -type d -perm -0002 ! -perm -1000 -printf 'WWD\t%u\t%m\t%p\n' \) , \
            \( \( -nouser -o -nogroup \) -printf 'UNOWNED\t%u\t%m\t%p\n' \) \
        \) 2>/dev/null)
    else
        # Non-GNU find (e.g. BusyBox): slower, path-only scan.
        FS_SCAN=$( {
            find / "${prune[@]}" -type f -perm -4000 -print 2>/dev/null | sed 's/^/SUID\t?\t?\t/'
            find / "${prune[@]}" -type f -perm -2000 -print 2>/dev/null | sed 's/^/SGID\t?\t?\t/'
            find / "${prune[@]}" -type f -perm -0002 -print 2>/dev/null | sed 's/^/WWF\t?\t?\t/'
            find / "${prune[@]}" -type d -perm -0002 ! -perm -1000 -print 2>/dev/null | sed 's/^/WWD\t?\t?\t/'
        } )
    fi
}

phase5_filesystem() {
    banner "PHASE 5: FILESYSTEM AND PERMISSIONS"

    section "5.1 SUID / SGID Binaries"
    if [ "$QUICK" = true ]; then
        finding info "Skipped (--quick)"
    else
        local suid sgid unusual
        suid=$(fs_scan_paths SUID)
        sgid=$(fs_scan_paths SGID)
        finding info "SUID binaries: $(count_lines "$suid")"
        cmd_output "$suid" 80
        finding info "SGID binaries: $(count_lines "$sgid")"
        cmd_output "$sgid" 40

        unusual=$(printf '%s\n' "$suid" | awk -F/ '
            BEGIN {
                n = split("ping ping6 sudo sudoedit su passwd chsh chfn chage expiry mount umount newgrp sg gpasswd pkexec crontab ssh-keysign Xorg Xorg.wrap unix_chkpwd pam_timestamp_check at fusermount fusermount3 staprun dbus-daemon-launch-helper polkit-agent-helper-1 userhelper mount.nfs mount.cifs mount.ecryptfs_private umount.nfs pppd snap-confine ntfs-3g traceroute6.iputils vmware-user-suid-wrapper chrome-sandbox Xvnc newuidmap newgidmap usernetctl grub2-set-bootflag ksu", k, " ")
                for (i = 1; i <= n; i++) known[k[i]] = 1
            }
            NF && !($NF in known)')
        if [ -n "$unusual" ]; then
            finding check "Non-standard SUID binaries" "Cross-reference with GTFOBins and package ownership (dpkg -S / rpm -qf)"
            cmd_output "$unusual"
        else
            finding pass "No non-standard SUID binaries"
        fi
    fi

    section "5.2 World-Writable Files and Directories"
    if [ "$QUICK" = true ]; then
        finding info "Skipped (--quick)"
    else
        local wwf wwd unowned
        wwf=$(fs_scan_type WWF | grep -vE '^/(tmp|var/tmp|dev/shm)/')
        wwd=$(fs_scan_type WWD)
        unowned=$(fs_scan_type UNOWNED)
        if [ -n "$wwf" ]; then
            finding medium "World-writable files: $(count_lines "$wwf")" "Excludes /tmp, /var/tmp and /dev/shm"
            cmd_output "$wwf" 40
        else
            finding pass "No world-writable files outside temporary directories"
        fi
        if [ -n "$wwd" ]; then
            finding medium "World-writable directories without the sticky bit: $(count_lines "$wwd")" "Any user can delete or replace other users' files"
            cmd_output "$wwd" 30
        else
            finding pass "All world-writable directories have the sticky bit set"
        fi
        if [ -n "$unowned" ]; then
            finding low "Files with no owning user or group: $(count_lines "$unowned")" "Often left behind by deleted accounts; a new account could inherit them"
            cmd_output "$unowned" 20
        fi
    fi

    section "5.3 Sensitive File Permissions"
    check_mode /etc/passwd 644 critical "Account database"
    check_mode /etc/group 644 high "Group database"
    check_mode /etc/shadow 640 high "Shadow password file"
    check_mode /etc/gshadow 640 high "Group shadow file"
    check_mode /etc/sudoers 440 high "sudoers"
    check_mode /etc/ssh/sshd_config 644 medium "SSH server config"
    local hk
    for hk in /etc/ssh/ssh_host_*_key; do
        [ -f "$hk" ] && check_mode "$hk" 640 high "SSH host private key"
    done
    if ! is_root && [ -w /etc/passwd ]; then
        finding critical "/etc/passwd is writable by the current user" "Privilege escalation possible"
    fi

    section "5.4 Mount Options"
    local mp opts
    for mp in /tmp /var/tmp /dev/shm; do
        if have findmnt; then
            opts=$(findmnt -kn -o OPTIONS "$mp" 2>/dev/null)
        else
            opts=$(awk -v m="$mp" '$2 == m { print $4 }' /proc/mounts 2>/dev/null)
        fi
        if [ -z "$opts" ]; then
            if [ "$mp" = "/dev/shm" ]; then
                finding info "${mp} is not a separate mount"
            else
                finding low "${mp} is not a separate partition" "Mount it separately with nodev,nosuid,noexec"
            fi
            continue
        fi
        local missing="" o
        for o in nodev nosuid noexec; do
            printf ',%s,' "$opts" | grep -q ",${o}," || missing+="$o "
        done
        if [ -n "$missing" ]; then
            finding medium "${mp} is missing mount options: ${missing}" "Current: ${opts}"
        else
            finding pass "${mp} is mounted nodev,nosuid,noexec"
        fi
    done

    section "5.5 File Capabilities"
    if have getcap; then
        local caps dangerous
        caps=$(getcap -r /usr /bin /sbin /lib /lib64 /opt /home /root /srv /var/www 2>/dev/null | sort -u)
        if [ -n "$caps" ]; then
            finding info "Files with capabilities: $(count_lines "$caps")"
            cmd_output "$caps" 40
            dangerous=$(printf '%s\n' "$caps" | grep -E 'cap_(setuid|setgid|sys_admin|sys_ptrace|sys_module|dac_override|dac_read_search|chown|fowner)')
            if [ -n "$dangerous" ]; then
                finding high "Binaries with dangerous capabilities" "Review for privilege escalation (see GTFOBins 'Capabilities')"
                cmd_output "$dangerous"
            fi
        else
            finding pass "No file capabilities found"
        fi
    else
        finding info "getcap not available - capability check skipped"
    fi
}

#===============================================================================
# PHASE 6: NETWORK CONFIGURATION
#===============================================================================

# check_sysctl <key> <allowed regex> <severity> <title> [detail]
check_sysctl() {
    local key="$1" ok="$2" sev="$3" title="$4" detail="${5:-}" val
    val=$(sysctl_val "$key")
    [ -z "$val" ] && return
    if printf '%s' "$val" | grep -qxE "$ok"; then
        finding pass "${key} = ${val}"
    else
        finding "$sev" "${title} (${key} = ${val})" "$detail"
    fi
}

phase6_network() {
    banner "PHASE 6: NETWORK CONFIGURATION"

    section "6.1 Kernel Network Parameters"
    local fwd_note="Expected on routers, container and Kubernetes hosts; otherwise disable"
    check_sysctl net.ipv4.ip_forward 0 medium "IPv4 forwarding enabled" "$fwd_note"
    check_sysctl net.ipv6.conf.all.forwarding 0 medium "IPv6 forwarding enabled" "$fwd_note"
    check_sysctl net.ipv4.conf.all.accept_source_route 0 medium "Source-routed packets accepted"
    check_sysctl net.ipv4.conf.all.accept_redirects 0 low "ICMP redirects accepted"
    check_sysctl net.ipv6.conf.all.accept_redirects 0 low "IPv6 ICMP redirects accepted"
    check_sysctl net.ipv4.conf.all.secure_redirects 0 low "Secure ICMP redirects accepted"
    check_sysctl net.ipv4.conf.all.send_redirects 0 low "ICMP redirects sent"
    check_sysctl net.ipv4.conf.all.rp_filter '1|2' low "Reverse path filtering disabled"
    check_sysctl net.ipv4.conf.all.log_martians 1 low "Martian packets not logged"
    check_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1 low "Broadcast ICMP echo answered"
    check_sysctl net.ipv4.tcp_syncookies 1 medium "TCP SYN cookies disabled" "Host is more exposed to SYN floods"

    section "6.2 Host Firewall"
    check_firewall

    section "6.3 Legacy and Insecure Services"
    local svc found_legacy=false
    for svc in telnet.socket telnetd rsh.socket rlogin.socket rexec.socket tftp.socket tftpd-hpa tftp xinetd inetd ypbind ypserv nis; do
        if service_present "$svc"; then
            finding high "Insecure legacy service enabled: ${svc}" "Cleartext protocol; disable and remove"
            found_legacy=true
        fi
    done
    for svc in in.telnetd in.rshd in.rlogind in.tftpd; do
        if have "$svc" || [ -x "/usr/sbin/$svc" ]; then
            finding medium "Legacy server binary installed: ${svc}"
            found_legacy=true
        fi
    done
    [ "$found_legacy" = false ] && finding pass "No telnet, r-services, TFTP or NIS services found"

    if [ -r /etc/vsftpd.conf ] || [ -r /etc/vsftpd/vsftpd.conf ]; then
        if grep -hqiE '^[[:space:]]*anonymous_enable[[:space:]]*=[[:space:]]*YES' /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null; then
            finding high "vsftpd allows anonymous FTP"
        fi
        service_present vsftpd && finding medium "FTP server (vsftpd) enabled" "Cleartext credentials; prefer SFTP"
    fi
    if service_present snmpd; then
        if grep -hqiE '^[[:space:]]*(rocommunity|rwcommunity|com2sec).*[[:space:]](public|private)([[:space:]]|$)' /etc/snmp/snmpd.conf 2>/dev/null; then
            finding high "SNMP uses a default community string (public/private)"
        elif grep -hqiE '^[[:space:]]*(rocommunity|rwcommunity|com2sec)' /etc/snmp/snmpd.conf 2>/dev/null; then
            finding medium "SNMP v1/v2c community authentication in use" "Prefer SNMPv3 with authPriv"
        else
            finding info "snmpd is enabled"
        fi
    fi
    service_present avahi-daemon && finding low "Avahi (mDNS) daemon enabled" "Disable on servers"
    if service_present rpcbind && ! service_present nfs-server && ! service_present nfs-kernel-server; then
        finding low "rpcbind enabled without an NFS server" "Disable if not required"
    fi

    section "6.4 NFS Exports"
    if [ -s /etc/exports ]; then
        local exports
        exports=$(grep -vE '^[[:space:]]*(#|$)' /etc/exports 2>/dev/null)
        finding info "NFS exports:"
        cmd_output "$exports"
        printf '%s\n' "$exports" | grep -q 'no_root_squash' && \
            finding high "NFS export with no_root_squash" "Remote root can create SUID files on the export"
        printf '%s\n' "$exports" | grep -qE '[[:space:]]\*(\(|[[:space:]]|$)' && \
            finding medium "NFS export available to any host (*)"
    else
        finding info "No NFS exports configured"
    fi
}

check_firewall() {
    local active=false
    if ! is_root; then
        finding check "Firewall rules can only be fully read as root"
    fi

    if have ufw; then
        local ufw_s
        ufw_s=$(ufw status verbose 2>/dev/null)
        if printf '%s' "$ufw_s" | grep -q "Status: active"; then
            active=true
            finding pass "UFW is active"
            cmd_output "$ufw_s" 40
            printf '%s' "$ufw_s" | grep -q 'allow (incoming)' && finding high "UFW default incoming policy is ALLOW"
        fi
    fi
    if have firewall-cmd && [ "$(firewall-cmd --state 2>/dev/null)" = "running" ]; then
        active=true
        finding pass "firewalld is running"
        cmd_output "$(firewall-cmd --list-all 2>/dev/null)"
    fi
    if [ "$active" = false ] && have nft; then
        local rs
        rs=$(nft list ruleset 2>/dev/null)
        if printf '%s' "$rs" | grep -qE 'hook input.*policy drop'; then
            active=true
            finding pass "nftables input chain with default-drop policy"
            cmd_output "$rs" 40
        elif printf '%s' "$rs" | grep -q 'hook input'; then
            active=true
            finding info "nftables input chain present (default accept) - review rules:"
            cmd_output "$rs" 40
        fi
    fi
    if [ "$active" = false ] && have iptables; then
        local in_rules policy
        in_rules=$(iptables -S INPUT 2>/dev/null)
        policy=$(printf '%s\n' "$in_rules" | awk '$1 == "-P" { print $3 }')
        if [ "$policy" = "DROP" ] || [ "$policy" = "REJECT" ] || printf '%s\n' "$in_rules" | grep -q '^-A INPUT'; then
            active=true
            finding pass "iptables INPUT chain is filtering (policy ${policy:-unknown})"
            cmd_output "$(iptables -L INPUT -n -v 2>/dev/null)" 40
            if have ip6tables && [ "$(sysctl_val net.ipv6.conf.all.disable_ipv6)" = "0" ]; then
                local in6
                in6=$(ip6tables -S INPUT 2>/dev/null)
                if printf '%s\n' "$in6" | grep -q '^-P INPUT ACCEPT' && ! printf '%s\n' "$in6" | grep -q '^-A INPUT'; then
                    finding medium "IPv6 traffic is not filtered (ip6tables INPUT is empty with ACCEPT policy)"
                fi
            fi
        fi
    fi
    if [ "$active" = false ]; then
        if is_root; then
            finding high "No active host firewall" "Implement nftables, iptables, UFW or firewalld with a default-deny inbound policy"
        else
            finding check "No host firewall detected (rerun as root to confirm)"
        fi
    fi
}

#===============================================================================
# PHASE 7: LOGGING AND AUDITING
#===============================================================================

phase7_logging() {
    banner "PHASE 7: LOGGING AND AUDITING"

    section "7.1 Audit Daemon"
    if is_service_running auditd; then
        finding pass "auditd is running"
        if is_root && have auditctl; then
            local rules n
            rules=$(auditctl -l 2>/dev/null)
            n=$(printf '%s\n' "$rules" | grep -vc '^No rules')
            if [ "$n" -eq 0 ] || [ -z "$rules" ]; then
                finding medium "auditd is running with no rules loaded"
            else
                finding info "Audit rules loaded: ${n}"
                cmd_output "$rules" 20
                printf '%s\n' "$rules" | grep -q '/etc/passwd\|/etc/shadow' || \
                    finding low "No audit watch on identity files (/etc/passwd, /etc/shadow)"
                printf '%s\n' "$rules" | grep -q 'sudoers' || \
                    finding low "No audit watch on /etc/sudoers"
            fi
            auditctl -s 2>/dev/null | grep -q 'enabled 2' && finding pass "Audit configuration is immutable (-e 2)"
        fi
    else
        finding high "Audit daemon (auditd) is not running" "Required for security monitoring and incident response"
    fi

    section "7.2 System Logging"
    local syslog=false
    if is_service_running rsyslog; then finding pass "rsyslog is running"; syslog=true
    elif is_service_running syslog-ng; then finding pass "syslog-ng is running"; syslog=true
    fi
    if is_service_running systemd-journald; then
        local persistent
        if [ -d /var/log/journal ] || grep -hqE '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*persistent' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null; then
            persistent=yes
        fi
        if [ "$persistent" = yes ]; then
            finding pass "systemd-journald stores logs persistently"
        else
            finding low "systemd-journald logs are volatile" "Logs are lost on reboot unless forwarded; set Storage=persistent"
        fi
        syslog=true
    fi
    [ "$syslog" = false ] && finding high "No system logging service detected"

    local remote agents
    remote=$(grep -rhE '^[^#]*(@@?[A-Za-z0-9\[]|omfwd|omrelp)' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null; \
             grep -rhE '^[^#]*(network|tcp|udp|syslog)[[:space:]]*\(' /etc/syslog-ng 2>/dev/null)
    agents=""
    local a
    for a in splunkd filebeat elastic-agent fluent-bit fluentd td-agent wazuh-agentd ossec-agentd nxlog datadog-agent vector otelcol-contrib cribl google-fluentd amazon-cloudwatch-agent falcon-sensor; do
        pgrep -x "$a" >/dev/null 2>&1 && agents+="$a "
    done
    if is_service_running systemd-journal-upload; then agents+="systemd-journal-upload "; fi
    if [ -n "$remote" ] || [ -n "$agents" ]; then
        finding pass "Logs are forwarded off-host"
        [ -n "$remote" ] && cmd_output "$remote" 10
        [ -n "$agents" ] && finding info "Log shipping agents running: ${agents}"
    else
        finding medium "No remote log forwarding detected" "Ship logs to a central SIEM so they survive host compromise"
    fi

    section "7.3 Log File Permissions"
    local lf wr=""
    for lf in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages /var/log/audit/audit.log; do
        [ -f "$lf" ] || continue
        [ $(( 8#$(stat -c '%a' "$lf") & 8#0004 )) -ne 0 ] && wr+="$(stat -c '%a %U:%G %n' "$lf")"$'\n'
    done
    if [ -n "$wr" ]; then
        finding low "World-readable security log files" "May expose usernames, mistyped passwords and command history"
        cmd_output "$wr"
    else
        finding pass "Security log files are not world-readable"
    fi

    section "7.4 Time Synchronisation"
    local ts
    for ts in chronyd chrony systemd-timesyncd ntpd ntp ntpsec openntpd; do
        is_service_running "$ts" && { finding pass "Time synchronisation running (${ts})"; break; }
        ts=""
    done
    if [ -z "$ts" ]; then
        finding low "No time synchronisation service running" "Accurate time is required for log correlation and Kerberos"
    fi

    section "7.5 File Integrity Monitoring"
    if have aide || have tripwire || have samhain || pgrep -x wazuh-syscheckd >/dev/null 2>&1 || pgrep -x ossec-syscheckd >/dev/null 2>&1; then
        finding pass "File integrity monitoring tool installed"
    else
        finding low "No file integrity monitoring (AIDE, Tripwire, Wazuh) detected"
    fi
}

#===============================================================================
# PHASE 8: KERNEL AND BOOT SECURITY
#===============================================================================

phase8_kernel() {
    banner "PHASE 8: KERNEL AND BOOT SECURITY"

    section "8.1 Mandatory Access Control"
    local mac=false
    if have getenforce; then
        case "$(getenforce 2>/dev/null)" in
            Enforcing)  finding pass "SELinux is enforcing"; mac=true ;;
            Permissive) finding medium "SELinux is permissive" "Policy violations are logged but not blocked"; mac=true ;;
            Disabled)   finding high "SELinux is disabled" ;;
        esac
    fi
    if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then
        mac=true
        if have aa-status && is_root; then
            local enforcing complain
            enforcing=$(aa-status 2>/dev/null | awk '/profiles are in enforce mode/ { print $1 }')
            complain=$(aa-status 2>/dev/null | awk '/profiles are in complain mode/ { print $1 }')
            if [ "${enforcing:-0}" -gt 0 ]; then
                finding pass "AppArmor enabled with ${enforcing} profile(s) enforcing (${complain:-0} complain)"
            else
                finding medium "AppArmor enabled but no profiles are enforcing"
            fi
        else
            finding pass "AppArmor is enabled in the kernel"
        fi
    fi
    [ "$mac" = false ] && finding high "No mandatory access control (SELinux/AppArmor) active"

    section "8.2 Kernel Hardening Parameters"
    local aslr
    aslr=$(sysctl_val kernel.randomize_va_space)
    case "$aslr" in
        2) finding pass "kernel.randomize_va_space = 2 (full ASLR)" ;;
        1) finding medium "ASLR only partially enabled (kernel.randomize_va_space = 1)" ;;
        0) finding high "ASLR disabled (kernel.randomize_va_space = 0)" ;;
    esac
    check_sysctl kernel.kptr_restrict '1|2' low "Kernel pointers exposed to users"
    check_sysctl kernel.dmesg_restrict 1 low "Unprivileged users can read the kernel log"
    check_sysctl kernel.yama.ptrace_scope '1|2|3' low "Unrestricted ptrace (processes can attach to siblings)"
    check_sysctl kernel.unprivileged_bpf_disabled '1|2' low "Unprivileged eBPF allowed"
    check_sysctl fs.suid_dumpable 0 low "SUID programs can dump core"
    check_sysctl fs.protected_hardlinks 1 low "Hardlink protection disabled"
    check_sysctl fs.protected_symlinks 1 low "Symlink protection disabled"
    local lockdown
    lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null | grep -o '\[[a-z]*\]' | tr -d '[]')
    [ -n "$lockdown" ] && finding info "Kernel lockdown mode: ${lockdown}"

    section "8.3 CPU Vulnerability Mitigations"
    if [ -d /sys/devices/system/cpu/vulnerabilities ]; then
        local vuln
        vuln=$(grep -H 'Vulnerable' /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null | sed 's|.*/||')
        if [ -n "$vuln" ]; then
            finding medium "CPU vulnerabilities without full mitigation" "Update microcode/kernel or review mitigation boot flags"
            cmd_output "$vuln"
        else
            finding pass "Kernel reports all known CPU vulnerabilities as mitigated or not affected"
        fi
    fi

    section "8.4 Kernel Modules"
    if have modprobe; then
        local mod not_disabled=""
        for mod in cramfs freevxfs jffs2 hfs hfsplus udf dccp sctp rds tipc usb-storage firewire-core; do
            local out
            out=$(modprobe -n -v "$mod" 2>/dev/null) || continue
            printf '%s' "$out" | grep -qE 'install +/(usr/)?bin/(true|false)' && continue
            not_disabled+="$mod "
        done
        if [ -n "$not_disabled" ]; then
            finding low "Uncommon filesystem/protocol/USB storage modules are loadable" "Blacklist if not required: ${not_disabled}"
        else
            finding pass "Uncommon kernel modules are disabled"
        fi
    fi
    check_sysctl kernel.modules_disabled 1 info "Kernel module loading not locked"

    section "8.5 Bootloader and Secure Boot"
    local grub_cfgs
    grub_cfgs=$(ls /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/efi/EFI/*/grub.cfg 2>/dev/null)
    if [ -n "$grub_cfgs" ]; then
        # shellcheck disable=SC2086
        if grep -qsE '^[[:space:]]*password(_pbkdf2)?[[:space:]]' $grub_cfgs /etc/grub.d/* /boot/grub2/user.cfg 2>/dev/null; then
            finding pass "GRUB bootloader password configured"
        else
            finding medium "No GRUB bootloader password" "Physical/console access allows editing boot parameters (e.g. init=/bin/sh)"
        fi
        local cfg
        for cfg in $grub_cfgs; do check_mode "$cfg" 600 low "Bootloader config"; done
    elif [ -d /boot/loader/entries ]; then
        finding info "systemd-boot detected - verify the boot menu is protected"
    fi

    if [ -d /sys/firmware/efi ]; then
        local sb=""
        have mokutil && sb=$(mokutil --sb-state 2>/dev/null)
        if [ -z "$sb" ]; then
            local f
            f=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1)
            [ -n "$f" ] && [ "$(od -An -t u1 "$f" 2>/dev/null | awk '{ print $NF }')" = "1" ] && sb="SecureBoot enabled"
        fi
        if printf '%s' "$sb" | grep -qi 'enabled'; then
            finding pass "UEFI Secure Boot is enabled"
        else
            finding medium "UEFI Secure Boot is not enabled" "${sb:-state unknown}"
        fi
    else
        finding info "Legacy BIOS boot (Secure Boot not available)"
    fi

    section "8.6 Core Dumps"
    if grep -hqsE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null || \
       grep -hqsE '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*none' /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf 2>/dev/null; then
        finding pass "Core dumps are restricted"
    else
        finding low "Core dumps are not restricted" "Core files can contain passwords and keys from process memory"
    fi

    section "8.7 Kernel Version"
    finding info "Running kernel: $(uname -r)"
    finding check "Cross-reference the kernel version with vendor advisories for local privilege escalation CVEs"
}

#===============================================================================
# PHASE 9: CREDENTIAL EXPOSURE
#===============================================================================

# True when a private key file is not protected by a passphrase. Reads the
# cipher name from the key itself, so it also works on keys with loose
# permissions that ssh-keygen refuses to load.
key_unencrypted() {
    local f="$1" cipher
    if grep -q 'OPENSSH PRIVATE KEY' "$f" 2>/dev/null; then
        cipher=$(sed -n '2p' "$f" | cut -c1-68 | openssl base64 -d 2>/dev/null | head -c 40 | tr -c '[:alnum:]-' ' ')
        if [ -n "$cipher" ]; then
            printf '%s' "$cipher" | grep -q ' none ' && return 0
            return 1
        fi
        ssh-keygen -y -P '' -f "$f" >/dev/null 2>&1
    elif grep -q 'PuTTY-User-Key-File' "$f" 2>/dev/null; then
        grep -q '^Encryption: none' "$f"
    else
        ! grep -q 'ENCRYPTED' "$f" 2>/dev/null
    fi
}

find_in_homes() {
    [ -z "$HOME_DIRS" ] && return
    local dirs=()
    while IFS= read -r d; do [ -n "$d" ] && dirs+=("$d"); done <<< "$HOME_DIRS"
    find "${dirs[@]}" "$@" 2>/dev/null
}

phase9_credentials() {
    banner "PHASE 9: CREDENTIAL EXPOSURE"
    is_root || finding info "Not root: only files readable by the current user are checked"

    section "9.1 SSH Private Keys"
    local keys
    keys=$(find_in_homes -maxdepth 4 -type f \( -name 'id_rsa' -o -name 'id_dsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' \
            -o -name 'id_ecdsa_sk' -o -name 'id_ed25519_sk' -o -name '*.pem' -o -name '*.key' -o -name '*.ppk' \) -size -20k \
            -exec grep -l -E 'PRIVATE KEY|PuTTY-User-Key-File' {} + 2>/dev/null | sort -u)
    if [ -n "$keys" ]; then
        finding info "Private keys in home directories: $(count_lines "$keys")"
        cmd_output "$keys" 40
        local k perms weak="" plain=""
        while IFS= read -r k; do
            [ -z "$k" ] && continue
            perms=$(stat -c '%a' "$k" 2>/dev/null)
            [ $(( 8#$perms & 8#0077 )) -ne 0 ] && weak+="$k ($perms)"$'\n'
            key_unencrypted "$k" && plain+="$k"$'\n'
        done <<< "$keys"
        if [ -n "$weak" ]; then
            finding high "Private keys readable by group/other" "Should be mode 600 or 400"
            cmd_output "$weak"
        fi
        if [ -n "$plain" ]; then
            finding medium "Private keys without a passphrase: $(count_lines "$plain")" "Anyone who obtains the file can use the key"
            cmd_output "$plain" 20
        fi
    else
        finding pass "No private keys found in home directories"
    fi

    local ak
    ak=$(find_in_homes -maxdepth 3 -type f \( -name authorized_keys -o -name authorized_keys2 \))
    if [ -n "$ak" ]; then
        local f summary=""
        while IFS= read -r f; do
            [ -z "$f" ] && continue
            summary+="$f: $(grep -cE '^[^#]*(ssh-|ecdsa-|sk-)' "$f" 2>/dev/null) key(s), mode $(stat -c '%a' "$f")"$'\n'
        done <<< "$ak"
        finding info "authorized_keys files:"
        cmd_output "$summary"
    fi

    section "9.2 Cloud, Container and Tool Credentials"
    local creds
    creds=$(find_in_homes -maxdepth 4 -type f \( \
        -path '*/.aws/credentials' -o -path '*/.config/gcloud/credentials.db' -o -path '*/.config/gcloud/application_default_credentials.json' \
        -o -path '*/.config/gcloud/legacy_credentials/*' -o -path '*/.azure/accessTokens.json' -o -path '*/.azure/msal_token_cache.*' \
        -o -path '*/.kube/config' -o -path '*/.docker/config.json' -o -name '.git-credentials' -o -name '.pgpass' \
        -o -name '.my.cnf' -o -path '*/.config/hub' -o -path '*/.config/gh/hosts.yml' -o -name '.vault-token' \
        -o -path '*/.terraform.d/credentials.tfrc.json' -o -name '.npmrc' -o -name '.pypirc' \) 2>/dev/null)
    if [ -n "$creds" ]; then
        local c report="" wr=""
        while IFS= read -r c; do
            [ -z "$c" ] && continue
            case "$c" in
                */.docker/config.json) grep -q '"auth"' "$c" 2>/dev/null || continue ;;
                */.npmrc) grep -qE '_authToken|_auth|_password' "$c" 2>/dev/null || continue ;;
                */.my.cnf) grep -qiE '^[[:space:]]*password' "$c" 2>/dev/null || continue ;;
            esac
            report+="$c"$'\n'
            [ $(( 8#$(stat -c '%a' "$c") & 8#0044 )) -ne 0 ] && wr+="$c ($(stat -c '%a' "$c"))"$'\n'
        done <<< "$creds"
        if [ -n "$report" ]; then
            finding high "Stored cloud/service credentials found: $(count_lines "$report")" "Confirm they are needed on this host, least-privilege, and rotated"
            cmd_output "$report"
        else
            finding pass "No stored cloud or tool credentials found"
        fi
        if [ -n "$wr" ]; then
            finding high "Credential files readable by other users"
            cmd_output "$wr"
        fi
    else
        finding pass "No stored cloud or tool credentials found"
    fi

    section "9.3 Shell History"
    local hist
    hist=$(find_in_homes -maxdepth 2 -type f \( -name '.*_history' -o -name '.history' -o -name '.mysql_history' -o -name '.psql_history' \))
    if [ -n "$hist" ]; then
        finding info "History files: $(count_lines "$hist")"
        cmd_output "$hist" 20
        local hits="" h
        while IFS= read -r h; do
            [ -z "$h" ] && continue
            hits+=$(grep -HiE -- '(pass(word|wd)?|secret|token|api[_-]?key)[[:space:]]*[=:]|--password|sshpass|curl .*-u [^ ]+:|mysql .*-p[^ ]|BEGIN .*PRIVATE KEY|AKIA[0-9A-Z]{16}' "$h" 2>/dev/null | cut -c1-200 | head -10)
            hits+=$'\n'
        done <<< "$hist"
        if [ -n "$(printf '%s' "$hits" | tr -d '[:space:]')" ]; then
            finding high "Possible credentials in shell history" "Review, rotate the credentials and clear the history"
            cmd_output "$hits" 30
        else
            finding pass "No obvious credentials in shell history"
        fi
    else
        finding pass "No shell history files found"
    fi

    section "9.4 Credentials in Configuration Files"
    if [ "$QUICK" = true ]; then
        finding info "Skipped (--quick)"
    else
        local cfg_hits
        cfg_hits=$(run_timeout 300 find /etc /opt /srv /var/www /usr/local/etc -xdev -type f -size -1M \
            \( -name '*.conf' -o -name '*.config' -o -name '*.cfg' -o -name '*.cnf' -o -name '*.ini' -o -name '*.env' -o -name '.env' \
               -o -name '*.yml' -o -name '*.yaml' -o -name '*.properties' -o -name '*.xml' -o -name '*.json' -o -name 'wp-config.php' -o -name '*.php' \) \
            -exec grep -lIiE '(password|passwd|pwd|secret|api_key|apikey|access_key|token)[[:space:]]*[=:][[:space:]]*["'"'"']?[^[:space:]"'"'"'$<{]{4,}' {} + 2>/dev/null | head -40)
        if [ -n "$cfg_hits" ]; then
            finding check "Configuration files that may contain credentials: $(count_lines "$cfg_hits")" "Manual review required"
            cmd_output "$cfg_hits"
        else
            finding pass "No credential keywords found in common configuration paths"
        fi
        local envs
        envs=$( { find_in_homes -maxdepth 4 -type f -name '.env'; find /var/www /opt /srv -maxdepth 5 -type f -name '.env' 2>/dev/null; } | sort -u | head -20)
        if [ -n "$envs" ]; then
            finding check ".env files found (often hold application secrets)"
            cmd_output "$envs"
        fi
    fi
}

#===============================================================================
# PHASE 10: CRON AND SCHEDULED TASKS
#===============================================================================

phase10_cron() {
    banner "PHASE 10: CRON AND SCHEDULED TASKS"

    section "10.1 System Crontabs"
    if [ -f /etc/crontab ]; then
        finding info "/etc/crontab:"
        cmd_output "$(grep -vE '^[[:space:]]*(#|$)' /etc/crontab 2>/dev/null)"
    fi
    local d
    for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] || continue
        finding info "${d}: $(find "$d" -mindepth 1 -maxdepth 1 ! -name .placeholder 2>/dev/null | grep -c .) item(s)"
        cmd_output "$(find "$d" -mindepth 1 -maxdepth 1 ! -name .placeholder -printf '%M %u:%g %p\n' 2>/dev/null | sort -k3)" 25
    done

    section "10.2 User Crontabs and at Jobs"
    local spool found=false
    for spool in /var/spool/cron/crontabs /var/spool/cron; do
        [ -d "$spool" ] || continue
        if is_root; then
            local u
            for u in "$spool"/*; do
                [ -f "$u" ] || continue
                found=true
                finding info "Crontab for $(basename "$u"):"
                cmd_output "$(grep -vE '^[[:space:]]*(#|$)' "$u" 2>/dev/null)"
            done
        fi
    done
    [ "$found" = false ] && finding info "No user crontabs found$(is_root || echo ' (root required to read)')"
    if have atq; then
        local at
        at=$(atq 2>/dev/null)
        [ -n "$at" ] && { finding info "Pending at jobs:"; cmd_output "$at"; }
    fi

    section "10.3 Systemd Timers"
    if have systemctl; then
        finding info "Systemd timers:"
        cmd_output "$(systemctl list-timers --all --no-pager --no-legend 2>/dev/null)" 30
    fi

    section "10.4 Cron Permissions"
    local bad="" f
    while IFS= read -r f; do
        [ -n "$f" ] && unsafe_writable "$f" && bad+="$(stat -c '%a %U:%G %n' "$f")"$'\n'
    done < <(find /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron -maxdepth 1 2>/dev/null)

    # Scripts referenced by system cron jobs.
    local target
    while IFS= read -r target; do
        [ -f "$target" ] && unsafe_writable "$target" && bad+="$(stat -c '%a %U:%G %n' "$target") (referenced by cron)"$'\n'
    done < <(cat /etc/crontab /etc/cron.d/* 2>/dev/null | grep -vE '^[[:space:]]*(#|$|[A-Z_]+=)' | grep -oE '(^|[[:space:]])/[^[:space:];|&>]+' | tr -d ' \t' | sort -u)

    if [ -n "$bad" ]; then
        finding critical "Cron files or cron-run scripts writable by non-root users" "Privilege escalation to the job owner (usually root)"
        cmd_output "$bad"
    else
        finding pass "Cron configuration and referenced scripts are only writable by root"
    fi
    if [ ! -f /etc/cron.allow ]; then
        finding low "/etc/cron.allow does not exist" "All users may schedule cron jobs"
    fi
}

#===============================================================================
# PHASE 11: PRIVILEGE ESCALATION VECTORS
#===============================================================================

phase11_privesc() {
    banner "PHASE 11: PRIVILEGE ESCALATION VECTORS"

    section "11.1 Dangerous SUID Binaries (GTFOBins)"
    if [ "$QUICK" = true ]; then
        finding info "Skipped (--quick)"
    else
        local gtfo
        gtfo=$(fs_scan_paths SUID | awk -F/ '
            BEGIN {
                n = split("bash sh dash zsh ksh csh tcsh fish ash busybox find vim vim.basic vim.tiny vi nano ed python python2 python3 perl ruby php lua node env awk gawk mawk nawk nmap less more man cp mv tar zip unzip rsync socat nc ncat netcat wget curl dd docker systemctl journalctl strace gdb tclsh expect git make cpulimit taskset nice ionice timeout xargs time watch openssl base64 xxd tee", k, " ")
                for (i = 1; i <= n; i++) bad[k[i]] = 1
            }
            { name = $NF; sub(/[0-9.]+$/, "", name) }
            ($NF in bad) || (name in bad)')
        if [ -n "$gtfo" ]; then
            finding critical "SUID set on binaries that can spawn a root shell" "See https://gtfobins.github.io"
            cmd_output "$gtfo"
        else
            finding pass "No SUID GTFOBins shell-escape binaries"
        fi
    fi

    section "11.2 Known Vulnerable Privileged Components"
    local sv
    sv=$(sudo -V 2>/dev/null | awk 'NR == 1 { print $NF }')
    if [ -n "$sv" ]; then
        local hit=""
        ver_in_range "$sv" 1.8.2 1.9.5p2 && hit+="CVE-2021-3156 (Baron Samedit heap overflow, local root); "
        ver_in_range "$sv" 1.8.0 1.9.12p2 && hit+="CVE-2023-22809 (sudoedit arbitrary file write); "
        ver_in_range "$sv" 1.9.14 1.9.17p1 && hit+="CVE-2025-32463 (--chroot local root); "
        ver_in_range "$sv" 1.8.8 1.9.17p1 && hit+="CVE-2025-32462 (--host policy bypass); "
        if [ -n "$hit" ]; then
            finding check "sudo ${sv} is in a vulnerable upstream range" "${hit}verify whether the distribution has backported fixes"
        else
            finding pass "sudo ${sv} is not in a known vulnerable upstream range"
        fi
    fi
    if have pkexec && [ -u "$(command -v pkexec)" ]; then
        local pv
        pv=$(pkexec --version 2>/dev/null | awk '{ print $NF }')
        if [ -n "$pv" ] && ver_lt "$pv" 0.120; then
            finding check "pkexec ${pv} is SUID and older than 0.120" "CVE-2021-4034 (PwnKit); verify the distribution backported the fix"
        fi
    fi

    section "11.3 Writable Service and Library Paths"
    local units="" u
    while IFS= read -r u; do
        [ -n "$u" ] && unsafe_writable "$u" && units+="$(stat -c '%a %U:%G %n' "$u")"$'\n'
    done < <(find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /run/systemd/system /etc/init.d \
                 -maxdepth 2 \( -type f -o -type d \) 2>/dev/null)
    if [ -n "$units" ]; then
        finding critical "Systemd units or init scripts writable by non-root users" "Services run as root; modify ExecStart to escalate"
        cmd_output "$units" 20
    else
        finding pass "Systemd unit and init script locations are only writable by root"
    fi

    local path_dirs dir badpath=""
    path_dirs=$(printf '%s\n' "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}" | tr ':' '\n' | awk 'NF && !s[$0]++')
    while IFS= read -r dir; do
        case "$dir" in
            .|'') badpath+="'.' or empty entry in PATH"$'\n'; continue ;;
            /*) ;;
            *) badpath+="relative PATH entry: ${dir}"$'\n'; continue ;;
        esac
        [ -d "$dir" ] && unsafe_writable "$dir" && badpath+="$(stat -c '%a %U:%G %n' "$dir")"$'\n'
    done <<< "$path_dirs"
    if [ -n "$badpath" ]; then
        finding high "Writable or unsafe directories in PATH" "Binary planting can hijack commands run by root"
        cmd_output "$badpath"
    else
        finding pass "PATH directories are root-owned and not writable by others"
    fi

    if [ -s /etc/ld.so.preload ]; then
        finding high "/etc/ld.so.preload is in use" "Libraries are injected into every process; confirm legitimacy (common rootkit technique)"
        cmd_output "$(cat /etc/ld.so.preload)"
    fi
    local ld=""
    for f in /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.conf.d/*; do
        [ -e "$f" ] && unsafe_writable "$f" && ld+="$(stat -c '%a %U:%G %n' "$f")"$'\n'
    done
    if [ -n "$ld" ]; then
        finding critical "Dynamic linker configuration writable by non-root users"
        cmd_output "$ld"
    fi

    section "11.4 Container Runtime Sockets"
    local sock found=false
    for sock in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock /var/run/crio/crio.sock; do
        [ -S "$sock" ] || continue
        found=true
        local m
        m=$(stat -c '%a %U:%G' "$sock")
        if [ $(( 8#${m%% *} & 8#0002 )) -ne 0 ]; then
            finding critical "Container runtime socket is world-writable: ${sock}" "Any local user can become root ($m)"
        else
            finding info "Container runtime socket: ${sock} (${m})"
        fi
    done
    [ "$found" = false ] && finding info "No container runtime sockets found"
}

#===============================================================================
# PHASE 12: THIRD-PARTY SERVICES
#===============================================================================

phase12_services() {
    banner "PHASE 12: THIRD-PARTY SERVICES"

    section "12.1 Web Servers"
    local any=false
    if have apache2 || have httpd; then
        any=true
        finding info "Apache: $( (apache2 -v 2>/dev/null || httpd -v 2>/dev/null) | head -1)"
        local tokens sig
        tokens=$(grep -rhiE '^[[:space:]]*ServerTokens' /etc/apache2 /etc/httpd 2>/dev/null | tail -1 | awk '{ print $2 }')
        sig=$(grep -rhiE '^[[:space:]]*ServerSignature' /etc/apache2 /etc/httpd 2>/dev/null | tail -1 | awk '{ print $2 }')
        case "${tokens,,}" in
            prod|productonly) finding pass "Apache ServerTokens ${tokens}" ;;
            *) finding low "Apache discloses version information" "ServerTokens ${tokens:-Full (default)}; set to Prod" ;;
        esac
        [ "${sig,,}" = "on" ] && finding low "Apache ServerSignature On"
        grep -rqhiE '^[^#]*Options.*[^-]Indexes' /etc/apache2 /etc/httpd 2>/dev/null && \
            finding low "Apache directory listing (Options Indexes) enabled somewhere"
    fi
    if have nginx; then
        any=true
        finding info "Nginx: $(nginx -v 2>&1)"
        if grep -rqhiE '^[[:space:]]*server_tokens[[:space:]]+off' /etc/nginx 2>/dev/null; then
            finding pass "Nginx server_tokens off"
        else
            finding low "Nginx discloses version information" "Set server_tokens off"
        fi
        grep -rqhiE '^[[:space:]]*autoindex[[:space:]]+on' /etc/nginx 2>/dev/null && finding low "Nginx autoindex (directory listing) enabled"
    fi
    [ "$any" = false ] && finding info "No Apache or Nginx installation found"

    section "12.2 Databases and Caches"
    any=false
    if have mysql || have mariadb; then
        any=true
        local client
        client=$(command -v mariadb || command -v mysql)
        finding info "MySQL/MariaDB client: $("$client" --version 2>/dev/null)"
        # TCP on loopback bypasses unix_socket auth, so this only succeeds
        # when root genuinely has no password.
        if run_timeout 10 "$client" --no-defaults --protocol=TCP -h 127.0.0.1 -u root -e 'SELECT 1' >/dev/null 2>&1; then
            finding critical "MySQL/MariaDB root login over TCP without a password"
        fi
    fi
    if have psql || [ -d /etc/postgresql ] || [ -d /var/lib/pgsql ]; then
        any=true
        have psql && finding info "PostgreSQL: $(psql --version 2>/dev/null)"
        local hba trust
        hba=$(find /etc/postgresql /var/lib/pgsql -name pg_hba.conf 2>/dev/null)
        if [ -n "$hba" ]; then
            # shellcheck disable=SC2086
            trust=$(grep -hE '^[^#]*[[:space:]]trust([[:space:]]|$)' $hba 2>/dev/null)
            if printf '%s\n' "$trust" | grep -qE '^[[:space:]]*host'; then
                finding high "PostgreSQL pg_hba.conf trusts network connections without a password"
                cmd_output "$trust"
            elif [ -n "$trust" ]; then
                finding low "PostgreSQL trusts local socket connections" "Any local user can connect as any database role"
                cmd_output "$trust"
            else
                finding pass "PostgreSQL pg_hba.conf has no 'trust' entries"
            fi
        fi
    fi
    local rconf
    rconf=$(ls /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf 2>/dev/null | head -1)
    if [ -n "$rconf" ]; then
        any=true
        local bind pm pass
        bind=$(grep -E '^[[:space:]]*bind' "$rconf" | tail -1)
        pm=$(grep -E '^[[:space:]]*protected-mode' "$rconf" | tail -1 | awk '{ print $2 }')
        pass=$(grep -cE '^[[:space:]]*requirepass|^[[:space:]]*aclfile|^[[:space:]]*user ' "$rconf")
        if [ "$pass" -eq 0 ]; then
            if [ "$pm" = "no" ] || printf '%s' "$bind" | grep -qE '0\.0\.0\.0|\*'; then
                finding critical "Redis has no authentication and accepts remote connections" "${bind:-bind unset}, protected-mode ${pm:-yes}"
            else
                finding medium "Redis has no authentication (requirepass/ACL)" "Any local user can read/write data and potentially execute code"
            fi
        else
            finding pass "Redis authentication configured"
        fi
    fi
    [ "$any" = false ] && finding info "No MySQL, PostgreSQL or Redis installation found"

    section "12.3 Containers"
    if have docker; then
        finding info "Docker: $(docker --version 2>/dev/null)"
        if pgrep -a dockerd 2>/dev/null | grep -qE -- '-H[= ]*tcp://|--host[= ]*tcp://' || \
           grep -qsE '"tcp://' /etc/docker/daemon.json 2>/dev/null; then
            if pgrep -a dockerd 2>/dev/null | grep -q -- '--tlsverify' || grep -qs '"tlsverify": *true' /etc/docker/daemon.json; then
                finding medium "Docker API exposed over TCP (TLS client verification enabled)"
            else
                finding critical "Docker API exposed over TCP without TLS client verification" "Unauthenticated remote root"
            fi
        fi
        if is_root; then
            local ids priv
            ids=$(docker ps -q 2>/dev/null)
            if [ -n "$ids" ]; then
                finding info "Running containers:"
                cmd_output "$(docker ps --format '{{.Names}}  {{.Image}}  {{.Status}}' 2>/dev/null)" 30
                # shellcheck disable=SC2086
                priv=$(docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} pid={{.HostConfig.PidMode}} net={{.HostConfig.NetworkMode}} user={{.Config.User}}' $ids 2>/dev/null)
                if printf '%s\n' "$priv" | grep -qE 'privileged=true|pid=host'; then
                    finding high "Privileged or host-PID containers running" "Container escape to the host is trivial"
                    cmd_output "$(printf '%s\n' "$priv" | grep -E 'privileged=true|pid=host')"
                fi
                local socket_mounts
                # shellcheck disable=SC2086
                socket_mounts=$(docker inspect --format '{{.Name}} {{range .Mounts}}{{.Source}} {{end}}' $ids 2>/dev/null | grep 'docker.sock')
                if [ -n "$socket_mounts" ]; then
                    finding high "Containers with the Docker socket mounted" "Compromise of the container gives root on the host"
                    cmd_output "$socket_mounts"
                fi
            else
                finding info "No running Docker containers"
            fi
        fi
    elif have podman; then
        finding info "Podman: $(podman --version 2>/dev/null)"
    else
        finding info "No container runtime CLI found"
    fi
    if have kubelet || [ -d /etc/kubernetes ]; then
        finding info "Kubernetes node components present - run a dedicated Kubernetes benchmark (e.g. kube-bench)"
    fi
}

#===============================================================================
# Summary and exports
#===============================================================================

overall_risk() {
    if [ "$CRITICAL_COUNT" -gt 0 ]; then echo CRITICAL
    elif [ "$HIGH_COUNT" -gt 0 ]; then echo HIGH
    elif [ "$MEDIUM_COUNT" -gt 0 ]; then echo MEDIUM
    elif [ "$LOW_COUNT" -gt 0 ]; then echo LOW
    else echo MINIMAL; fi
}

print_summary() {
    banner "ASSESSMENT SUMMARY"
    CURRENT_SECTION="Summary"
    echo ""
    printf '  %-22s %s\n' "Host:" "$(hostname -f 2>/dev/null || hostname)"
    printf '  %-22s %s\n' "OS:" "$OS_PRETTY"
    printf '  %-22s %s\n' "Kernel:" "$(uname -r)"
    printf '  %-22s %s\n' "Run as root:" "$(is_root && echo yes || echo 'no (results incomplete)')"
    printf '  %-22s %s\n' "Completed:" "$(date)"
    echo ""
    echo "  -----------------------------------"
    printf '  %-28s %s\n' "${RED}${BOLD}Critical:${NC}" "$CRITICAL_COUNT"
    printf '  %-28s %s\n' "${ORANGE}High:${NC}" "$HIGH_COUNT"
    printf '  %-28s %s\n' "${YELLOW}Medium:${NC}" "$MEDIUM_COUNT"
    printf '  %-28s %s\n' "${CYAN}Low:${NC}" "$LOW_COUNT"
    printf '  %-28s %s\n' "${MAGENTA}Check:${NC}" "$CHECK_COUNT"
    printf '  %-28s %s\n' "${GREEN}Pass:${NC}" "$PASS_COUNT"
    printf '  %-28s %s\n' "${BLUE}Info:${NC}" "$INFO_COUNT"
    echo "  -----------------------------------"
    printf '  %s\n' "${BOLD}Overall Risk: $(overall_risk)${NC}"

    local top
    top=$(awk -F'\t' '$2 == "CRITICAL" || $2 == "HIGH" { printf "  [%s] %s %s\n", $2, $1, $4 }' "$FINDINGS_DB")
    if [ -n "$top" ]; then
        echo ""
        printf '%s\n' "  ${BOLD}Critical and High findings:${NC}"
        printf '%s\n' "$top"
    fi
    echo ""
    echo "  All findings should be verified manually against the environment's"
    echo "  security policy before reporting."
    echo ""
}

json_escape_file() { sed 's/\\/\\\\/g; s/"/\\"/g' "$1"; }
html_escape() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'; }
json_str() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

write_json() {
    local out="$1" host os kernel elevated
    host=$(json_str "$(hostname -f 2>/dev/null || hostname)")
    os=$(json_str "$OS_PRETTY")
    kernel=$(json_str "$(uname -r)")
    elevated=$(is_root && echo true || echo false)
    json_escape_file "$EVIDENCE_DB" > "$WORKDIR/ev.esc"
    json_escape_file "$FINDINGS_DB" | awk -F'\t' \
        -v tool="$TOOL_ID" -v ver="$VERSION" -v host="$host" -v os="$os" -v kernel="$kernel" \
        -v gen="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -v elevated="$elevated" -v evfile="$WORKDIR/ev.esc" '
        BEGIN {
            while ((getline line < evfile) > 0) {
                i = index(line, "\t"); id = substr(line, 1, i - 1)
                if (evn[id]++ < 200) ev[id] = ev[id] (ev[id] == "" ? "" : ", ") "\"" substr(line, i + 1) "\""
            }
        }
        { n++; fid[n] = $1; sev[n] = $2; sec[n] = $3; tit[n] = $4; det[n] = $5; cnt[$2]++ }
        END {
            risk = cnt["CRITICAL"] ? "CRITICAL" : cnt["HIGH"] ? "HIGH" : cnt["MEDIUM"] ? "MEDIUM" : cnt["LOW"] ? "LOW" : "MINIMAL"
            printf "{\n  \"tool\": \"%s\",\n  \"version\": \"%s\",\n  \"host\": \"%s\",\n  \"os\": \"%s\",\n  \"kernel\": \"%s\",\n", tool, ver, host, os, kernel
            printf "  \"generated\": \"%s\",\n  \"elevated\": %s,\n", gen, elevated
            printf "  \"summary\": {\"critical\": %d, \"high\": %d, \"medium\": %d, \"low\": %d, \"check\": %d, \"pass\": %d, \"info\": %d, \"overall_risk\": \"%s\"},\n", \
                cnt["CRITICAL"], cnt["HIGH"], cnt["MEDIUM"], cnt["LOW"], cnt["CHECK"], cnt["PASS"], cnt["INFO"], risk
            printf "  \"findings\": ["
            for (i = 1; i <= n; i++) {
                printf "%s\n    {\"id\": \"%s\", \"severity\": \"%s\", \"section\": \"%s\", \"title\": \"%s\", \"detail\": \"%s\", \"evidence\": [%s]}", \
                    (i > 1 ? "," : ""), fid[i], sev[i], sec[i], tit[i], det[i], ev[fid[i]]
            }
            printf "\n  ]\n}\n"
        }' > "$out"
}

write_csv() {
    local out="$1"
    sed 's/"/""/g' "$EVIDENCE_DB" > "$WORKDIR/ev.csv"
    sed 's/"/""/g' "$FINDINGS_DB" | awk -F'\t' -v evfile="$WORKDIR/ev.csv" '
        function cell(s) { if (s ~ /^[=+@-]/) s = "'"'"'" s; return "\"" s "\"" }
        BEGIN {
            while ((getline line < evfile) > 0) {
                i = index(line, "\t"); id = substr(line, 1, i - 1)
                if (evn[id]++ < 50) ev[id] = ev[id] (ev[id] == "" ? "" : " | ") substr(line, i + 1)
            }
            print "ID,Severity,Section,Title,Detail,Evidence"
        }
        { print cell($1) "," cell($2) "," cell($3) "," cell($4) "," cell($5) "," cell(ev[$1]) }' > "$out"
}

write_html() {
    local out="$1" report="$2" host
    host=$(hostname -f 2>/dev/null || hostname)
    {
        cat <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${SCRIPT_TITLE} - $(printf '%s' "$host" | html_escape)</title>
<style>
:root { --bg:#0f172a; --panel:#111c33; --line:#22314f; --text:#e2e8f0; --muted:#94a3b8;
        --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#22d3ee; --check:#c084fc; --pass:#22c55e; --info:#60a5fa; }
* { box-sizing:border-box; }
body { margin:0; font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }
header { padding:28px 32px 8px; } h1 { margin:0 0 4px; font-size:22px; } .meta { color:var(--muted); }
main { padding:0 32px 40px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(110px,1fr)); gap:12px; margin:20px 0; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; text-align:center; cursor:pointer; user-select:none; }
.card.off { opacity:.35; } .card .n { font-size:28px; font-weight:700; } .card .l { color:var(--muted); text-transform:uppercase; font-size:11px; letter-spacing:.06em; }
.risk { display:inline-block; padding:4px 12px; border-radius:999px; font-weight:700; border:1px solid currentColor; }
input[type=search] { width:100%; max-width:420px; padding:9px 12px; border-radius:8px; border:1px solid var(--line); background:var(--panel); color:var(--text); }
table { width:100%; border-collapse:collapse; margin-top:14px; background:var(--panel); border-radius:10px; overflow:hidden; }
th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
td.id { white-space:nowrap; color:var(--muted); font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; }
.sev { font-weight:700; font-size:12px; } .detail { color:var(--muted); }
details summary { cursor:pointer; color:var(--muted); } pre { white-space:pre-wrap; word-break:break-word; font:12px/1.45 ui-monospace,Menlo,Consolas,monospace; margin:6px 0 0; }
.report pre { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }
.CRITICAL { color:var(--critical); } .HIGH { color:var(--high); } .MEDIUM { color:var(--medium); } .LOW { color:var(--low); }
.CHECK { color:var(--check); } .PASS { color:var(--pass); } .INFO { color:var(--info); } .MINIMAL { color:var(--pass); }
@media (max-width:700px) { header, main { padding-left:14px; padding-right:14px; } td.sec, th.sec { display:none; } }
</style>
</head>
<body>
<header>
<h1>${SCRIPT_TITLE} Report</h1>
<div class="meta">$(printf '%s' "$host" | html_escape) &middot; $(printf '%s' "$OS_PRETTY" | html_escape) &middot; $(date) &middot; v${VERSION}$(is_root || echo ' &middot; not run as root')</div>
</header>
<main>
<p>Overall risk: <span class="risk $(overall_risk)">$(overall_risk)</span></p>
<div class="cards">
EOF
        local s
        for s in CRITICAL HIGH MEDIUM LOW CHECK PASS INFO; do
            printf '<div class="card %s" data-sev="%s"><div class="n">%s</div><div class="l">%s</div></div>\n' \
                "$s" "$s" "$(awk -F'\t' -v s="$s" '$2 == s' "$FINDINGS_DB" | grep -c .)" "$s"
        done
        echo '</div>'
        echo '<input type="search" id="q" placeholder="Filter findings..." aria-label="Filter findings">'
        echo '<table><thead><tr><th>ID</th><th>Severity</th><th class="sec">Section</th><th>Finding</th></tr></thead><tbody>'
        html_escape < "$EVIDENCE_DB" > "$WORKDIR/ev.html"
        html_escape < "$FINDINGS_DB" | awk -F'\t' -v evfile="$WORKDIR/ev.html" '
            BEGIN {
                while ((getline line < evfile) > 0) {
                    i = index(line, "\t"); id = substr(line, 1, i - 1)
                    if (evn[id]++ < 200) ev[id] = ev[id] substr(line, i + 1) "\n"
                }
            }
            {
                printf "<tr data-sev=\"%s\"><td class=\"id\">%s</td><td class=\"sev %s\">%s</td><td class=\"sec\">%s</td><td>%s", $2, $1, $2, $2, $3, $4
                if ($5 != "") printf "<div class=\"detail\">%s</div>", $5
                if (ev[$1] != "") printf "<details><summary>Evidence</summary><pre>%s</pre></details>", ev[$1]
                print "</td></tr>"
            }'
        echo '</tbody></table>'
        echo '<details class="report"><summary><h2 style="display:inline;font-size:16px">Full text report</h2></summary><pre>'
        html_escape < "$report"
        cat <<'EOF'
</pre></details>
</main>
<script>
const hidden = new Set(["INFO"]);
const q = document.getElementById("q");
function apply() {
  const term = q.value.toLowerCase();
  document.querySelectorAll("tbody tr").forEach(r => {
    r.style.display = (!hidden.has(r.dataset.sev) && r.textContent.toLowerCase().includes(term)) ? "" : "none";
  });
  document.querySelectorAll(".card").forEach(c => c.classList.toggle("off", hidden.has(c.dataset.sev)));
}
document.querySelectorAll(".card").forEach(c => c.addEventListener("click", () => {
  hidden.has(c.dataset.sev) ? hidden.delete(c.dataset.sev) : hidden.add(c.dataset.sev); apply();
}));
q.addEventListener("input", apply);
apply();
</script>
</body>
</html>
EOF
    } > "$out"
}

#===============================================================================
# Main
#===============================================================================

print_banner() {
    printf '%s\n' "${BOLD}${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════════════════════╗"
    echo "║                         LINUX BUILD REVIEW SCRIPT                            ║"
    printf '║                               Version %-39s║\n' "$VERSION"
    echo "╚══════════════════════════════════════════════════════════════════════════════╝"
    printf '%s\n' "${NC}"
}

run_audit() {
    print_banner
    printf '%s\n' "${YELLOW}[*] Target host:     $(hostname -f 2>/dev/null || hostname)${NC}"
    printf '%s\n' "${YELLOW}[*] Assessment date: $(date)${NC}"
    printf '%s\n' "${YELLOW}[*] Report file:     ${OUTPUT_FILE}${NC}"
    if ! is_root; then
        printf '%s\n' "${ORANGE}[!] Not running as root - many checks will be incomplete. Run: sudo $0${NC}"
    fi
    [ "$QUICK" = true ] && printf '%s\n' "${ORANGE}[!] Quick mode: filesystem-wide scans are skipped${NC}"

    run_fs_scan

    phase1_system_info
    phase2_patching
    phase3_users
    phase4_pam
    phase5_filesystem
    phase6_network
    phase7_logging
    phase8_kernel
    phase9_credentials
    phase10_cron
    phase11_privesc
    phase12_services
    print_summary

    if [ "$CRITICAL_COUNT" -gt 0 ]; then return 2; fi
    if [ "$HIGH_COUNT" -gt 0 ]; then return 1; fi
    return 0
}

main() {
    parse_args "$@"

    if [ "$(uname -s)" != "Linux" ]; then
        echo "Error: this script only runs on Linux (use macos_security_audit.sh on macOS)." >&2
        exit 1
    fi

    [ -t 1 ] || USE_COLOR=false
    [ "$USE_COLOR" = true ] && enable_colors

    local default_name="linux-review-${HOSTNAME_SHORT}-${TIMESTAMP}.txt"
    if [ -z "$OUTPUT_FILE" ]; then
        OUTPUT_FILE="$default_name"
    elif [ -d "$OUTPUT_FILE" ]; then
        OUTPUT_FILE="${OUTPUT_FILE%/}/${default_name}"
    fi

    WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/linux_review.XXXXXX") || { echo "Error: cannot create temp directory" >&2; exit 1; }
    trap 'rm -rf "$WORKDIR"' EXIT
    trap 'exit 130' INT TERM
    FINDINGS_DB="$WORKDIR/findings.tsv"
    EVIDENCE_DB="$WORKDIR/evidence.tsv"
    : > "$FINDINGS_DB"; : > "$EVIDENCE_DB"

    init_context

    local raw="$WORKDIR/report.raw" rc
    if [ "$QUIET" = true ]; then
        run_audit > "$raw" 2>&1
        rc=$?
    else
        run_audit 2>&1 | tee "$raw"
        rc=${PIPESTATUS[0]}
    fi

    if ! sed $'s/\033\\[[0-9;]*m//g' "$raw" > "$OUTPUT_FILE" 2>/dev/null; then
        echo "Error: could not write report to ${OUTPUT_FILE}" >&2
        exit 1
    fi
    local written="$OUTPUT_FILE" base="${OUTPUT_FILE%.txt}"
    [ "$WANT_JSON" = true ] && write_json "${base}.json" && written+=" ${base}.json"
    [ "$WANT_CSV" = true ] && write_csv "${base}.csv" && written+=" ${base}.csv"
    if [ "$WANT_HTML" = true ]; then
        # Counters live in the audit subshell; recompute them for the HTML header.
        CRITICAL_COUNT=$(grep -c $'\tCRITICAL\t' "$FINDINGS_DB")
        HIGH_COUNT=$(grep -c $'\tHIGH\t' "$FINDINGS_DB")
        MEDIUM_COUNT=$(grep -c $'\tMEDIUM\t' "$FINDINGS_DB")
        LOW_COUNT=$(grep -c $'\tLOW\t' "$FINDINGS_DB")
        write_html "${base}.html" "$OUTPUT_FILE" && written+=" ${base}.html"
    fi

    local f
    for f in $written; do
        [ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER" "$f" 2>/dev/null
        [ "$QUIET" = true ] || echo "[+] Saved: $f"
    done
    exit "$rc"
}

main "$@"
