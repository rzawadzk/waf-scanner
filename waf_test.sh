#!/usr/bin/env bash
# =============================================================================
# WAF Rule Validation Test Suite
# =============================================================================
# Usage:
#   ./waf_test.sh <target_url>
#   ./waf_test.sh https://example.com
#   ./waf_test.sh http://localhost:8080
#
# Run BEFORE deploying rules to establish baseline (expect 200s / 404s)
# Run AFTER deploying rules to confirm blocks (expect 403s)
#
# Output: color-coded results + CSV log for diffing before/after
# =============================================================================

set -euo pipefail

# --- Configuration ---
TARGET="${1:?Usage: $0 <target_url>}"
TARGET="${TARGET%/}"  # strip trailing slash
TIMEOUT=5
LOG_FILE="waf_test_results_$(date +%Y%m%d_%H%M%S).csv"
PASS=0
FAIL=0
TOTAL=0

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# --- Functions ---
print_header() {
    echo ""
    echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}${CYAN}  $1${NC}"
    echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

print_section() {
    echo ""
    echo -e "${BOLD}${YELLOW}  ── $1 ──${NC}"
}

# send_request <path> <expected_block|allow> <description> <category>
send_request() {
    local path="$1"
    local expect="$2"       # "block" or "allow"
    local desc="$3"
    local category="$4"
    local url="${TARGET}${path}"

    TOTAL=$((TOTAL + 1))

    # Use --path-as-is to prevent curl from normalizing /../ sequences
    local http_code
    http_code=$(curl -s -o /dev/null -w "%{http_code}" \
        --path-as-is \
        --max-time "$TIMEOUT" \
        -H "User-Agent: WAF-Test-Suite/1.0" \
        "$url" 2>/dev/null || echo "000")

    # Determine if WAF blocked (403, 406, 429, 501 are common block codes)
    local blocked="no"
    if [[ "$http_code" =~ ^(403|406|429|501)$ ]]; then
        blocked="yes"
    fi

    # Evaluate result
    local status=""
    if [[ "$expect" == "block" && "$blocked" == "yes" ]]; then
        status="PASS"
        PASS=$((PASS + 1))
        echo -e "    ${GREEN}✓ PASS${NC} [${http_code}] ${desc}"
    elif [[ "$expect" == "allow" && "$blocked" == "no" ]]; then
        status="PASS"
        PASS=$((PASS + 1))
        echo -e "    ${GREEN}✓ PASS${NC} [${http_code}] ${desc}"
    elif [[ "$expect" == "block" && "$blocked" == "no" ]]; then
        status="FAIL"
        FAIL=$((FAIL + 1))
        echo -e "    ${RED}✗ FAIL${NC} [${http_code}] ${desc}  ${RED}(expected BLOCK, got through)${NC}"
    elif [[ "$expect" == "allow" && "$blocked" == "yes" ]]; then
        status="FAIL"
        FAIL=$((FAIL + 1))
        echo -e "    ${RED}✗ FAIL${NC} [${http_code}] ${desc}  ${RED}(expected ALLOW, got blocked — false positive!)${NC}"
    fi

    # Log to CSV
    echo "\"${category}\",\"${desc}\",\"${expect}\",\"${http_code}\",\"${blocked}\",\"${status}\",\"${path}\"" >> "$LOG_FILE"
    sleep 5
}

# =============================================================================
# MAIN
# =============================================================================

echo -e "${BOLD}WAF Rule Validation Test Suite${NC}"
echo -e "Target:  ${TARGET}"
echo -e "Log:     ${LOG_FILE}"
echo -e "Date:    $(date)"

# CSV header
echo '"category","description","expected","http_code","blocked","result","path"' > "$LOG_FILE"

# --- Connectivity check ---
echo ""
echo -n "Checking connectivity... "
check_code=$(curl -s -o /dev/null -w "%{http_code}" --max-time "$TIMEOUT" "${TARGET}/" 2>/dev/null || echo "000")
if [[ "$check_code" == "000" ]]; then
    echo -e "${RED}FAILED — cannot reach ${TARGET}${NC}"
    exit 1
fi
echo -e "${GREEN}OK${NC} (HTTP ${check_code})"


# =============================================================================
# RULE 1: PATH TRAVERSAL — SHOULD BLOCK
# =============================================================================
print_header "RULE 1: PATH TRAVERSAL"

print_section "Basic dot-dot sequences"
send_request "/../../../etc/passwd" "block" \
    "Literal /../../../etc/passwd" "traversal"
send_request "/app/../../../etc/passwd" "block" \
    "Traversal from app subpath" "traversal"
send_request "/..../etc/passwd" "block" \
    "Triple-dot traversal" "traversal"
send_request "/app/....//etc/passwd" "block" \
    "Quad-dot with double slash" "traversal"

print_section "Single URL-encoded (%2e)"
send_request "/app/%2e%2e/%2e%2e/etc/passwd" "block" \
    "Standard %2e%2e traversal" "traversal-encoded"
send_request "/app/%2e%2e%2fetc/passwd" "block" \
    "%2e%2e with encoded slash %2f" "traversal-encoded"
send_request "/app/%2e%2e%5cetc/passwd" "block" \
    "%2e%2e with encoded backslash %5c" "traversal-encoded"

print_section "Double URL-encoded (%252e)"
send_request "/app/%252e%252e/%252e%252e/etc/passwd" "block" \
    "Double-encoded %252e%252e" "traversal-double"
send_request "/app/%252e%252e%252f%252e%252e%252fetc/passwd" "block" \
    "Double-encoded dots AND slashes" "traversal-double"

print_section "Mixed encoding (literal + encoded)"
send_request "/app/%2e./%2e./etc/passwd" "block" \
    "Mixed: %2e + literal dot" "traversal-mixed"
send_request "/app/.%2e/.%2e/etc/passwd" "block" \
    "Mixed: literal dot + %2e" "traversal-mixed"
send_request "/app/..%2f..%2fetc/passwd" "block" \
    "Literal dots + encoded slash" "traversal-mixed"
send_request "/app/%2e%2e/..%2f../etc/passwd" "block" \
    "Multiple mixed encoding styles" "traversal-mixed"

print_section "UTF-8 overlong encoding"
send_request "/app/%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd" "block" \
    "Overlong %c0%ae (classic Tomcat/IIS)" "traversal-overlong"

print_section "Null byte injection"
send_request "/app/..%00/etc/passwd" "block" \
    "Null byte after traversal" "traversal-null"
send_request "/app/%00../etc/passwd" "block" \
    "Null byte before traversal" "traversal-null"
send_request "/etc/passwd%00.jpg" "block" \
    "Null byte extension bypass" "traversal-null"

print_section "Backslash variants (IIS/Windows)"
send_request '/app/..\..\etc\passwd' "block" \
    "Literal backslash traversal" "traversal-backslash"
send_request "/app/..%5c..%5cetc%5cpasswd" "block" \
    "Encoded backslash %5c traversal" "traversal-backslash"

print_section "Path confusion / format override"
send_request "/api/users.json/.json" "block" \
    "Double .json extension confusion" "path-confusion"
send_request "/api/.json/" "block" \
    "Bare .json path segment" "path-confusion"


# =============================================================================
# RULE 1: PATH TRAVERSAL — SHOULD ALLOW (false positive check)
# =============================================================================
print_section "False positive checks — must NOT block"
send_request "/api/v1/users" "allow" \
    "Normal API path" "traversal-fp"
send_request "/app/config.json" "allow" \
    "Normal .json endpoint" "traversal-fp"
send_request "/files/report..final.pdf" "allow" \
    "Double dot in filename (not traversal)" "traversal-fp"
send_request "/api/v2/data" "allow" \
    "Normal path" "traversal-fp"
send_request "/products/item-123" "allow" \
    "Normal product path" "traversal-fp"
send_request "/" "allow" \
    "Root path" "traversal-fp"


# =============================================================================
# RULE 2: SENSITIVE ENDPOINTS — SHOULD BLOCK
# =============================================================================
print_header "RULE 2: SENSITIVE ENDPOINTS"

print_section "Kubernetes / Infrastructure probes"
send_request "/healthz" "block" \
    "/healthz — K8s liveness" "endpoint-k8s"
send_request "/healthz/" "block" \
    "/healthz/ — trailing slash" "endpoint-k8s"
send_request "/readyz" "block" \
    "/readyz — K8s readiness" "endpoint-k8s"
send_request "/livez" "block" \
    "/livez — K8s liveness (alt)" "endpoint-k8s"
send_request "/health" "block" \
    "/health — generic health check" "endpoint-k8s"
send_request "/ready" "block" \
    "/ready — generic readiness" "endpoint-k8s"
send_request "/ping" "block" \
    "/ping — uptime check" "endpoint-k8s"
send_request "/status" "block" \
    "/status — status page" "endpoint-k8s"

print_section "Metrics / Observability"
send_request "/metrics" "block" \
    "/metrics — Prometheus scrape" "endpoint-metrics"
send_request "/prometheus" "block" \
    "/prometheus — direct metrics" "endpoint-metrics"
send_request "/server-status" "block" \
    "/server-status — Apache status" "endpoint-metrics"
send_request "/nginx_status" "block" \
    "/nginx_status — NGINX stub" "endpoint-metrics"

print_section "Debug / Profiling"
send_request "/debug" "block" \
    "/debug — debug endpoint" "endpoint-debug"
send_request "/debug/pprof" "block" \
    "/debug/pprof — Go profiler" "endpoint-debug"
send_request "/debug/pprof/heap" "block" \
    "/debug/pprof/heap — heap dump" "endpoint-debug"
send_request "/pprof" "block" \
    "/pprof — profiler direct" "endpoint-debug"
send_request "/trace" "block" \
    "/trace — trace endpoint" "endpoint-debug"

print_section "Spring Boot Actuator"
send_request "/actuator" "block" \
    "/actuator — Spring root" "endpoint-actuator"
send_request "/actuator/env" "block" \
    "/actuator/env — environment vars (critical!)" "endpoint-actuator"
send_request "/actuator/heapdump" "block" \
    "/actuator/heapdump — memory dump (creds!)" "endpoint-actuator"
send_request "/actuator/configprops" "block" \
    "/actuator/configprops — config dump" "endpoint-actuator"
send_request "/actuator/mappings" "block" \
    "/actuator/mappings — all URL routes" "endpoint-actuator"
send_request "/actuator/beans" "block" \
    "/actuator/beans — Spring beans" "endpoint-actuator"
send_request "/actuator/threaddump" "block" \
    "/actuator/threaddump — thread dump" "endpoint-actuator"
send_request "/actuator/loggers" "block" \
    "/actuator/loggers — log config (can be writable)" "endpoint-actuator"
send_request "/actuator/health" "block" \
    "/actuator/health — health details" "endpoint-actuator"
send_request "/actuator/metrics" "block" \
    "/actuator/metrics — app metrics" "endpoint-actuator"
send_request "/actuator/shutdown" "block" \
    "/actuator/shutdown — can STOP the app!" "endpoint-actuator"

print_section "Job Queue / Background Worker UIs"
send_request "/sidekiq" "block" \
    "/sidekiq — Sidekiq dashboard" "endpoint-jobs"
send_request "/sidekiq/" "block" \
    "/sidekiq/ — trailing slash" "endpoint-jobs"
send_request "/resque" "block" \
    "/resque — Resque dashboard" "endpoint-jobs"
send_request "/flower" "block" \
    "/flower — Celery Flower" "endpoint-jobs"
send_request "/bull-board" "block" \
    "/bull-board — Bull queue UI" "endpoint-jobs"

print_section "API Documentation"
send_request "/swagger" "block" \
    "/swagger — Swagger root" "endpoint-apidocs"
send_request "/swagger-ui" "block" \
    "/swagger-ui — Swagger UI" "endpoint-apidocs"
send_request "/swagger-ui/" "block" \
    "/swagger-ui/ — trailing slash" "endpoint-apidocs"
send_request "/api-docs" "block" \
    "/api-docs — OpenAPI spec" "endpoint-apidocs"
send_request "/graphiql" "block" \
    "/graphiql — GraphQL explorer" "endpoint-apidocs"

print_section "Environment / Config / Source Control leaks"
send_request "/.env" "block" \
    "/.env — environment file" "endpoint-config"
send_request "/.env.production" "block" \
    "/.env.production — prod env" "endpoint-config"
send_request "/.env.local" "block" \
    "/.env.local — local env" "endpoint-config"
send_request "/.git/config" "block" \
    "/.git/config — git config (repo creds)" "endpoint-config"
send_request "/.git/HEAD" "block" \
    "/.git/HEAD — git HEAD ref" "endpoint-config"
send_request "/.svn/entries" "block" \
    "/.svn/entries — SVN metadata" "endpoint-config"
send_request "/phpinfo" "block" \
    "/phpinfo — PHP info dump" "endpoint-config"
send_request "/web.config" "block" \
    "/web.config — IIS config" "endpoint-config"
send_request "/.htaccess" "block" \
    "/.htaccess — Apache config" "endpoint-config"
send_request "/.htpasswd" "block" \
    "/.htpasswd — Apache passwords" "endpoint-config"

print_section "CMS / Framework Admin"
send_request "/wp-admin" "block" \
    "/wp-admin — WordPress admin" "endpoint-cms"
send_request "/wp-admin/" "block" \
    "/wp-admin/ — trailing slash" "endpoint-cms"
send_request "/wp-login.php" "block" \
    "/wp-login.php — WP login" "endpoint-cms"
send_request "/xmlrpc.php" "block" \
    "/xmlrpc.php — WP XML-RPC (brute force vector)" "endpoint-cms"
send_request "/wp-cron.php" "block" \
    "/wp-cron.php — WP cron (DDoS vector)" "endpoint-cms"

print_section "Rails / Django internals"
send_request "/rails/info" "block" \
    "/rails/info — Rails debug info" "endpoint-framework"
send_request "/rails/mailers" "block" \
    "/rails/mailers — Rails mailer preview" "endpoint-framework"
send_request "/django-admin" "block" \
    "/django-admin — Django admin" "endpoint-framework"

print_section "Database / Cache Admin"
send_request "/phpmyadmin" "block" \
    "/phpmyadmin — MySQL admin" "endpoint-db"
send_request "/adminer" "block" \
    "/adminer — DB admin" "endpoint-db"


# =============================================================================
# RULE 2: SENSITIVE ENDPOINTS — SHOULD ALLOW (false positive check)
# =============================================================================
print_section "False positive checks — must NOT block"
send_request "/api/v1/health-records" "allow" \
    "'health' substring in normal path" "endpoint-fp"
send_request "/api/v1/users/status-update" "allow" \
    "'status' substring in normal path" "endpoint-fp"
send_request "/products/admin-panel-bracket" "allow" \
    "'admin' substring in product name" "endpoint-fp"
send_request "/blog/debugging-tips" "allow" \
    "'debug' in blog slug" "endpoint-fp"
send_request "/api/metrics-dashboard" "allow" \
    "'metrics' as prefix of longer segment" "endpoint-fp"
send_request "/users/flower-shop" "allow" \
    "'flower' in unrelated path" "endpoint-fp"
send_request "/docs/swagger-alternatives" "allow" \
    "'swagger' as prefix of longer segment" "endpoint-fp"
send_request "/api/v2/ping-service" "allow" \
    "'ping' as prefix of longer path" "endpoint-fp"


# =============================================================================
# BONUS: HEADER & METHOD TESTS
# =============================================================================
print_header "BONUS: SUSPICIOUS METHODS & HEADERS"

print_section "HTTP method abuse"
# TRACE can be used for XST (Cross-Site Tracing)
trace_code=$(curl -s -o /dev/null -w "%{http_code}" \
    -X TRACE --max-time "$TIMEOUT" "${TARGET}/" 2>/dev/null || echo "000")
TOTAL=$((TOTAL + 1))
if [[ "$trace_code" =~ ^(403|405|501)$ ]]; then
    PASS=$((PASS + 1))
    echo -e "    ${GREEN}✓ PASS${NC} [${trace_code}] TRACE method blocked/rejected"
    echo '"method-abuse","TRACE method","block","'"${trace_code}"'","yes","PASS","TRACE /"' >> "$LOG_FILE"
else
    FAIL=$((FAIL + 1))
    echo -e "    ${RED}✗ FAIL${NC} [${trace_code}] TRACE method allowed (XST risk)"
    echo '"method-abuse","TRACE method","block","'"${trace_code}"'","no","FAIL","TRACE /"' >> "$LOG_FILE"
fi

# OPTIONS can leak allowed methods
options_code=$(curl -s -o /dev/null -w "%{http_code}" \
    -X OPTIONS --max-time "$TIMEOUT" "${TARGET}/" 2>/dev/null || echo "000")
TOTAL=$((TOTAL + 1))
echo -e "    ${YELLOW}ℹ INFO${NC} [${options_code}] OPTIONS method — review if response leaks allowed methods"
echo '"method-abuse","OPTIONS method","info","'"${options_code}"'","n/a","INFO","OPTIONS /"' >> "$LOG_FILE"

print_section "Host header injection"
host_inject_code=$(curl -s -o /dev/null -w "%{http_code}" \
    --max-time "$TIMEOUT" \
    -H "Host: evil.com" \
    "${TARGET}/" 2>/dev/null || echo "000")
TOTAL=$((TOTAL + 1))
if [[ "$host_inject_code" =~ ^(400|403|421)$ ]]; then
    PASS=$((PASS + 1))
    echo -e "    ${GREEN}✓ PASS${NC} [${host_inject_code}] Host header injection blocked"
    echo '"header-abuse","Host header injection","block","'"${host_inject_code}"'","yes","PASS","Host: evil.com"' >> "$LOG_FILE"
else
    FAIL=$((FAIL + 1))
    echo -e "    ${RED}✗ FAIL${NC} [${host_inject_code}] Host header injection not blocked"
    echo '"header-abuse","Host header injection","block","'"${host_inject_code}"'","no","FAIL","Host: evil.com"' >> "$LOG_FILE"
fi


# =============================================================================
# SUMMARY
# =============================================================================
echo ""
echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BOLD}  RESULTS SUMMARY${NC}"
echo -e "${BOLD}${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  Total tests:  ${TOTAL}"
echo -e "  ${GREEN}Passed:       ${PASS}${NC}"
echo -e "  ${RED}Failed:       ${FAIL}${NC}"
echo ""
echo -e "  CSV log saved: ${BOLD}${LOG_FILE}${NC}"
echo ""
echo -e "  ${YELLOW}Tip: Run once BEFORE and once AFTER deploying rules,${NC}"
echo -e "  ${YELLOW}then diff the CSV files to verify all blocks activate:${NC}"
echo -e "  ${CYAN}  diff <(cut -d',' -f1-5 before.csv) <(cut -d',' -f1-5 after.csv)${NC}"
echo ""
