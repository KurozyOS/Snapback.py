#!/usr/bin/env bash
# webscan.sh — Safer, faster web recon with Nikto + OWASP ZAP (Skipfish replacement)
#
# WHAT THIS DOES
#   • Reads hosts from http.txt (port 80) and ssl.txt (port 443) — or accepts a unified targets file.
#   • Fetches robots.txt
#   • Runs Nikto (XML + HTML reports)
#   • Replaces Skipfish with OWASP ZAP Baseline Scan (HTML + JSON + XML reports)
#   • Performs lightweight security header checks (CSP/HSTS/etc.)
#   • Handles host:port, IPv6 ([::1]:443), concurrency, timeouts, logging, resumable folders
#
# QUICK START
#   1) Put HTTP-only hosts in http.txt and HTTPS hosts in ssl.txt (one per line).
#      Examples:
#        http.txt:  example.com
#                   example.com:8080
#        ssl.txt:   secure.example.com
#                   [2001:db8::1]:8443
#   2) Ensure tools installed: curl, wget, nikto, docker (for ZAP)  OR a local zap-baseline.py in $PATH
#   3) Run:  ./webscan.sh
#
# NOTES
#   • OWASP ZAP Baseline is passive by default (safer, fewer side-effects than active scanners).
#   • For HTTPS, certificate verification is ON by default. Use --insecure to disable (not recommended).
#   • Use responsibly. Only scan targets you own or have explicit permission to test.
#
# LICENSE
#   MIT

set -Eeuo pipefail

# ----------------------------
# Defaults (overridable by CLI)
# ----------------------------
HTTP_FILE="http.txt"
SSL_FILE="ssl.txt"
TARGETS_FILE=""            # optional: file with fully qualified targets (e.g., http://example.com:8080)
OUT_DIR=""
MAX_JOBS=4                 # concurrency
CONNECT_TIMEOUT=10
TOTAL_TIMEOUT=45
USER_AGENT="webscan.sh (+https://owasp.org/ | Nikto + OWASP ZAP Baseline)"
ZAP_ENABLED=1              # set 0 to disable ZAP
ZAP_SPIDER_MIN=3           # minutes for ZAP spider
ZAP_CONTAINER="owasp/zap2docker-stable"
ZAP_LOCAL_BIN="zap-baseline.py"  # if docker unavailable and this exists, will be used
ZAP_EXTRA_ARGS="-I"        # ignore passive scan WARN as FAIL for CI; tweak to taste
INSECURE_TLS=0

# ----------------------------
# Utilities
# ----------------------------
log() { printf "[%(%F %T)T] %s\n" -1 "$*" >&2; }
fail() { log "ERROR: $*"; exit 1; }

require_cmd() {
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || fail "Missing dependency: $c"
  done
}

print_help() {
  cat <<EOF
Usage: $0 [options]

Options:
  -H, --http FILE         File with HTTP hosts (default: ${HTTP_FILE})
  -S, --ssl  FILE         File with HTTPS hosts (default: ${SSL_FILE})
  -T, --targets FILE      File with explicit targets (e.g., http://host[:port]) — overrides -H/-S
  -o, --out DIR           Output directory (default: results-YYYYmmdd-HHMMSS)
  -j, --jobs N            Max concurrent scans (default: ${MAX_JOBS})
  --no-zap                Disable OWASP ZAP (Skipfish replacement)
  --zap-spider-min M      ZAP spider minutes (default: ${ZAP_SPIDER_MIN})
  --user-agent UA         Set User-Agent for robots/header checks
  --connect-timeout SEC   TCP connect timeout (default: ${CONNECT_TIMEOUT})
  --total-timeout SEC     Total request timeout (default: ${TOTAL_TIMEOUT})
  -k, --insecure          Disable TLS cert verification for HTTPS fetches
  -h, --help              Show this help

Input file formats:
  http.txt / ssl.txt  — one host per line; use host or host:port; IPv6 as [addr]:port
  targets file        — one fully-qualified URL per line, e.g.:
                          http://example.com
                          https://example.com:8443
                          http://[2001:db8::1]:8080

EOF
}

# ----------------------------
# Parse CLI
# ----------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -H|--http) HTTP_FILE="$2"; shift 2;;
    -S|--ssl) SSL_FILE="$2"; shift 2;;
    -T|--targets) TARGETS_FILE="$2"; shift 2;;
    -o|--out) OUT_DIR="$2"; shift 2;;
    -j|--jobs) MAX_JOBS="${2}"; shift 2;;
    --no-zap) ZAP_ENABLED=0; shift;;
    --zap-spider-min) ZAP_SPIDER_MIN="${2}"; shift 2;;
    --user-agent) USER_AGENT="$2"; shift 2;;
    --connect-timeout) CONNECT_TIMEOUT="${2}"; shift 2;;
    --total-timeout) TOTAL_TIMEOUT="${2}"; shift 2;;
    -k|--insecure) INSECURE_TLS=1; shift;;
    -h|--help) print_help; exit 0;;
    *) fail "Unknown option: $1";;
  esac
done

# ----------------------------
# Pre-flight checks
# ----------------------------
require_cmd bash awk sed tr grep cut sort uniq date mkdir mktemp
require_cmd curl wget nikto

DOCKER_OK=0
if command -v docker >/dev/null 2>&1; then
  # Optional: quick pull check is expensive; assume available image or it'll pull lazily
  DOCKER_OK=1
fi

ZAP_MODE="none"
if [[ "$ZAP_ENABLED" -eq 1 ]]; then
  if [[ "$DOCKER_OK" -eq 1 ]]; then
    ZAP_MODE="docker"
  elif command -v "$ZAP_LOCAL_BIN" >/dev/null 2>&1; then
    ZAP_MODE="local"
  else
    log "WARN: ZAP requested but neither Docker nor $ZAP_LOCAL_BIN found; continuing without ZAP."
    ZAP_ENABLED=0
    ZAP_MODE="none"
  fi
fi

timestamp="$(date +%Y%m%d-%H%M%S)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="results-${timestamp}"
fi
mkdir -p "$OUT_DIR"

# ----------------------------
# Helpers
# ----------------------------
sanitize_name() {
  # Keep a safe subset for directory names
  # shellcheck disable=SC2001
  echo "$1" | sed -e 's#[/\\]#_#g' -e 's#[^A-Za-z0-9._:\[\]-]#_#g'
}

url_encode() {
  # percent-encode minimal set for filenames
  local s="$1"
  local out=""
  local i c
  for ((i=0; i<${#s}; i++)); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9._~:/\[\]()-]) out+="$c" ;;
      *) printf -v out "%s%%%02X" "$out" "'$c" ;;
    esac
  done
  echo "$out"
}

# Read lines skipping comments and blanks
read_lines() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  sed 's/\r$//' "$f" | awk '
    /^[[:space:]]*$/ { next }
    /^[[:space:]]*#/ { next }
    { print $0 }'
}

# Parse host[:port] respecting IPv6 in [addr]:port
parse_hostport() {
  local s="$1" default_port="$2"
  local host port
  if [[ "$s" =~ ^\[(.*)\]:(.*)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  elif [[ "$s" =~ ^\[(.*)\]$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="$default_port"
  elif [[ "$s" =~ ^([^:]+):([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  else
    host="$s"
    port="$default_port"
  fi
  echo "$host" "$port"
}

# Build target list (scheme host port url dir)
declare -a TARGETS

add_target() {
  local scheme="$1" host="$2" port="$3"
  local display_host="$host"
  # For IPv6, display with brackets in URL
  if [[ "$host" == *:* ]]; then
    display_host="[$host]"
  fi
  local url="${scheme}://${display_host}"
  if [[ ("$scheme" == "http" && "$port" != "80") || ("$scheme" == "https" && "$port" != "443") ]]; then
    url="${url}:${port}"
  fi
  local safe_name
  safe_name="$(sanitize_name "${display_host}_${port}")"
  local dir="${OUT_DIR}/${safe_name}"
  TARGETS+=("${scheme}|${host}|${port}|${url}|${dir}")
}

# Build target set from inputs
build_targets() {
  if [[ -n "$TARGETS_FILE" ]]; then
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      # Normalize: scheme://host[:port]
      if [[ ! "$line" =~ ^https?:// ]]; then
        log "WARN: Skipping non-URL line in targets file: $line"
        continue
      fi
      local scheme hostport host port
      scheme="$(echo "$line" | sed -E 's#^(https?)://.*#\1#')"
      hostport="$(echo "$line" | sed -E 's#^https?://([^/]+).*#\1#')"
      if [[ "$hostport" =~ ^\[(.*)\]:(.*)$ ]]; then
        host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
      elif [[ "$hostport" =~ ^\[(.*)\]$ ]]; then
        host="${BASH_REMATCH[1]}"; port=$([[ "$scheme" == "https" ]] && echo 443 || echo 80)
      elif [[ "$hostport" =~ ^([^:]+):([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[2]}"
      else
        host="$hostport"; port=$([[ "$scheme" == "https" ]] && echo 443 || echo 80)
      fi
      add_target "$scheme" "$host" "$port"
    done < <(read_lines "$TARGETS_FILE")
  else
    while IFS= read -r hostline; do
      read -r host port < <(parse_hostport "$hostline" 80)
      add_target "http" "$host" "$port"
    done < <(read_lines "$HTTP_FILE")

    while IFS= read -r hostline; do
      read -r host port < <(parse_hostport "$hostline" 443)
      add_target "https" "$host" "$port"
    done < <(read_lines "$SSL_FILE")
  fi

  # De-dup
  if [[ ${#TARGETS[@]} -eq 0 ]]; then
    fail "No targets found. Provide -T targets file or http.txt/ssl.txt."
  fi
  mapfile -t TARGETS < <(printf "%s\n" "${TARGETS[@]}" | sort -u)
}

# ----------------------------
# Scanners
# ----------------------------
fetch_robots() {
  local url="$1" outfile="$2"
  local curl_insecure=()
  if [[ "$INSECURE_TLS" -eq 1 ]]; then curl_insecure=(-k); fi
  curl -fsSIL --max-time "$TOTAL_TIMEOUT" --connect-timeout "$CONNECT_TIMEOUT" \
    -A "$USER_AGENT" "${curl_insecure[@]}" "$url" >/dev/null 2>&1 || true
  curl -fsS --max-time "$TOTAL_TIMEOUT" --connect-timeout "$CONNECT_TIMEOUT" \
    -A "$USER_AGENT" "${curl_insecure[@]}" "${url%/}/robots.txt" -o "$outfile" 2>/dev/null || true
}

nikto_scan() {
  local host="$1" port="$2" scheme="$3" outdir="$4"
  mkdir -p "$outdir/nikto"
  local ssl_flag=()
  [[ "$scheme" == "https" ]] && ssl_flag=(-ssl)
  # Nikto likes host without scheme
  local html_out="$outdir/nikto/${host}_${port}.nikto.html"
  local xml_out="$outdir/nikto/${host}_${port}.nikto.xml"
  nikto -host "$host" -port "$port" "${ssl_flag[@]}" -output "$xml_out" --Format XML || true
  # Make an HTML report too (Nikto can output HTML; generate from XML fallback if needed)
  if command -v nikto >/dev/null 2>&1; then
    nikto -host "$host" -port "$port" "${ssl_flag[@]}" -output "$html_out" --Format HTM || true
  fi
}

zap_baseline_scan() {
  local url="$1" outdir="$2"
  mkdir -p "$outdir/zap"
  local html="$outdir/zap/zap_report.html"
  local json="$outdir/zap/zap_report.json"
  local xml="$outdir/zap/zap_report.xml"

  if [[ "$ZAP_MODE" == "docker" ]]; then
    # Use container; bind write directory to /zap/wrk
    docker run --rm \
      -v "$outdir/zap:/zap/wrk" \
      "$ZAP_CONTAINER" \
      zap-baseline.py -t "$url" -r "$(basename "$html")" -J "$(basename "$json")" -x "$(basename "$xml")" \
      -m "$ZAP_SPIDER_MIN" -z "-config api.disablekey=true" $ZAP_EXTRA_ARGS || true
  elif [[ "$ZAP_MODE" == "local" ]]; then
    "$ZAP_LOCAL_BIN" -t "$url" -r "$html" -J "$json" -x "$xml" \
      -m "$ZAP_SPIDER_MIN" -z "-config api.disablekey=true" $ZAP_EXTRA_ARGS || true
  fi
}

security_headers_check() {
  local url="$1" outfile="$2"
  local curl_insecure=()
  if [[ "$INSECURE_TLS" -eq 1 ]]; then curl_insecure=(-k); fi
  local headers
  headers="$(curl -fsSIL --max-time "$TOTAL_TIMEOUT" --connect-timeout "$CONNECT_TIMEOUT" \
    -A "$USER_AGENT" "${curl_insecure[@]}" "$url" 2>/dev/null || true)"
  local csp hsts xcto xfo refpol permspol
  csp="$(echo "$headers" | grep -i '^Content-Security-Policy:' || true)"
  hsts="$(echo "$headers" | grep -i '^Strict-Transport-Security:' || true)"
  xcto="$(echo "$headers" | grep -i '^X-Content-Type-Options:' || true)"
  xfo="$(echo "$headers" | grep -i '^X-Frame-Options:' || true)"
  refpol="$(echo "$headers" | grep -i '^Referrer-Policy:' || true)"
  permspol="$(echo "$headers" | grep -i '^Permissions-Policy:' || true)"

  {
    echo "URL: $url"
    echo "Date: $(date -Is)"
    echo "---- Raw Response Headers (last hop) ----"
    echo "$headers"
    echo
    echo "---- Security Header Presence ----"
    printf "Content-Security-Policy: %s\n" "${csp:+present}" ; [[ -z "$csp" ]] && echo "  (missing)"
    printf "Strict-Transport-Security: %s\n" "${hsts:+present}" ; [[ -z "$hsts" ]] && echo "  (missing or not applicable for HTTP)"
    printf "X-Content-Type-Options: %s\n" "${xcto:+present}" ; [[ -z "$xcto" ]] && echo "  (missing)"
    printf "X-Frame-Options: %s\n" "${xfo:+present}" ; [[ -z "$xfo" ]] && echo "  (missing)"
    printf "Referrer-Policy: %s\n" "${refpol:+present}" ; [[ -z "$refpol" ]] && echo "  (missing)"
    printf "Permissions-Policy: %s\n" "${permspol:+present}" ; [[ -z "$permspol" ]] && echo "  (missing)"
  } > "$outfile"
}

# ----------------------------
# Per-target workflow
# ----------------------------
scan_target() {
  local rec="$1"
  IFS='|' read -r scheme host port url outdir <<<"$rec"

  mkdir -p "$outdir"
  local logf="$outdir/scan.log"
  {
    echo "Target: $url"
    echo "Host: $host"
    echo "Port: $port"
    echo "Start: $(date -Is)"
  } > "$logf"

  log "[$url] Fetching robots.txt"
  local robots_path="$outdir/${scheme}.${port}.robots.txt"
  fetch_robots "$url" "$robots_path"

  log "[$url] Running Nikto"
  nikto_scan "$host" "$port" "$scheme" "$outdir" || true

  if [[ "$ZAP_ENABLED" -eq 1 ]]; then
    log "[$url] Running OWASP ZAP Baseline (Skipfish replacement)"
    zap_baseline_scan "$url" "$outdir" || true
  fi

  log "[$url] Checking security headers"
  security_headers_check "$url" "$outdir/security_headers.txt" || true

  {
    echo "End: $(date -Is)"
  } >> "$logf"
}

# ----------------------------
# Runner with concurrency
# ----------------------------
run_all() {
  local -i running=0
  for rec in "${TARGETS[@]}"; do
    # shellcheck disable=SC2069
    ( scan_target "$rec" ) &
    ((running++))
    # throttle
    while (( running >= MAX_JOBS )); do
      wait -n || true
      ((running--))
    done
  done
  wait || true
}

# ----------------------------
# Summary index
# ----------------------------
write_index() {
  local index="$OUT_DIR/index.tsv"
  echo -e "scheme\thost\tport\turl\treports_dir" > "$index"
  for rec in "${TARGETS[@]}"; do
    IFS='|' read -r scheme host port url outdir <<<"$rec"
    echo -e "${scheme}\t${host}\t${port}\t${url}\t${outdir}" >> "$index"
  done
  log "Wrote index: $index"
}

# ----------------------------
# Main
# ----------------------------
log "Building target list..."
build_targets
log "Targets: ${#TARGETS[@]}"

log "Output directory: $OUT_DIR"
log "Nikto: $(nikto -Version 2>/dev/null | head -n1 || echo 'unknown')"
if [[ "$ZAP_ENABLED" -eq 1 ]]; then
  log "ZAP mode: $ZAP_MODE (spider ${ZAP_SPIDER_MIN} min)"
else
  log "ZAP: disabled"
fi
log "Concurrency: $MAX_JOBS"

run_all
write_index

log "All done."
