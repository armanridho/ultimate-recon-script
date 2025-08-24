#!/bin/bash
#
# ==============================================================================
#                             Ultimate Recon Script
# ==============================================================================
#
# Author: Jules
# Version: 5.1
#
# This script combines a robust, configurable framework with a comprehensive
# reconnaissance workflow, leveraging the best of both worlds.
#
# It automates the entire recon process, from discovery to vulnerability
# scanning, and generates a detailed report.
#
# Usage: sudo ./ultimate-recon.sh <domain.com>
#
# ------------------------------------------------------------------------------

# --- ENVIRONMENT SETUP ---
# Set a sane default PATH to ensure core utilities are found, especially under sudo.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Intelligently find the user's home directory, even when run with sudo.
if [ -n "$SUDO_USER" ]; then
    export USER_HOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
else
    export USER_HOME=$HOME
fi

# --- PRE-FLIGHT CHECKS ---
# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "This script requires sudo privileges. Please run with:"
    echo "sudo ./ultimate-recon.sh <domain.com>"
    exit 1
fi

# --- CONFIGURATION ---
# Load the configuration file.
if [ -f "config.sh" ]; then
    source "config.sh"
else
    echo "Error: config.sh not found. Please create it from the template."
    exit 1
fi

# Check for target domain as a command-line argument.
if [ -z "$1" ]; then
    echo "Usage: sudo ./ultimate-recon.sh <domain.com>"
    exit 1
fi

# --- GLOBAL VARIABLES ---
TARGET_DOMAIN="$1"
RECON_START_TIME=$(date +%Y%m%d_%H%M%S)
# Use eval to resolve potential tilde (~) in the path from config.sh
OUTPUT_BASE_DIR_EVAL=$(eval echo "$OUTPUT_BASE_DIR")
OUTPUT_DIR="$OUTPUT_BASE_DIR_EVAL/$TARGET_DOMAIN/recon_$RECON_START_TIME"

# Ensure the logs directory exists before defining log file paths
# This command will now be found because we set the PATH.
mkdir -p "$OUTPUT_DIR/logs"
LOG_SUCCESS="$OUTPUT_DIR/logs/success.log"
LOG_ERROR="$OUTPUT_DIR/logs/error.log"

INTERRUPTED=false
declare -A TOOL_PATHS

# --- COLORS ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# --- HELPER FUNCTIONS ---
log() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[-]${NC} $1"; }
info() { echo -e "${BLUE}[*]${NC} $1"; }

# Signal handler for clean exit
handle_interrupt() {
    echo
    warn "Ctrl+C detected. Cleaning up..."
    INTERRUPTED=true
    cleanup
    exit 1
}
trap handle_interrupt INT TERM

cleanup() {
    info "Cleaning up running processes..."
    pkill -P $$ 2>/dev/null
}

# Check if a tool is installed and in the PATH.
check_tool() {
    local tool=$1
    if command -v "$tool" &> /dev/null; then
        TOOL_PATHS[$tool]=$(command -v "$tool")
        return 0
    fi
    warn "$tool not found. Please ensure it is installed and in your PATH."
    return 1
}

# A robust command runner with logging.
run_command() {
    local cmd="$1"
    local description="$2"
    local output_file="$3"

    if [ "$INTERRUPTED" = true ]; then
        return 1
    fi

    info "$description"
    
    # Create a temporary file to store stderr
    local stderr_file=$(mktemp)

    # Execute command and handle logs
    # Using eval to correctly handle commands with quotes and variables
    if [ -n "$output_file" ]; then
        eval "$cmd" > "$output_file" 2> "$stderr_file"
    else
        eval "$cmd" >> "$LOG_SUCCESS" 2> "$stderr_file"
    fi

    local exit_code=$?
    if [ $exit_code -ne 0 ]; then
        warn "Command failed with exit code $exit_code for: $description"
        echo -e "----------------------------------------" >> "$LOG_ERROR"
        echo "Timestamp: $(date)" >> "$LOG_ERROR"
        echo "Phase: $description" >> "$LOG_ERROR"
        echo "Command: $cmd" >> "$LOG_ERROR"
        echo "Exit Code: $exit_code" >> "$LOG_ERROR"
        echo "Stderr:" >> "$LOG_ERROR"
        cat "$stderr_file" >> "$LOG_ERROR"
        echo -e "----------------------------------------\n" >> "$LOG_ERROR"
    else
        echo "[$(date)] ${description}: SUCCESS" >> "$LOG_SUCCESS"
    fi

    rm "$stderr_file"
    return $exit_code
}

# Check for all required tools before starting.
check_required_tools() {
    info "Checking for required tools..."
    # Merged list of tools from both scripts
    local tools=("subfinder" "assetfinder" "chaos-client" "dnsx" "shuffledns" "httpx" "tlsx" "katana" "gau" "nuclei" "naabu" "asnmap" "mapcidr" "cdncheck" "uncover" "jq")
    local missing_tools=()
    
    if ! command -v go &> /dev/null; then
        error "Go is not installed. Please install Go (version 1.18+) to continue."
        return 1
    fi

    for tool in "${tools[@]}"; do
        if ! check_tool "$tool"; then
            missing_tools+=("$tool")
        fi
    done

    if [ ${#missing_tools[@]} -gt 0 ]; then
        error "Missing tools: ${missing_tools[*]}"
        info "Please run the './install-dependencies.sh' script to install them."
        return 1
    fi

    log "All required tools are available."
}

# Set up the directory structure for the scan.
setup_directories() {
    info "Setting up output directories..."
    mkdir -p "$OUTPUT_DIR"/{subdomains,dns,http,content,vulns,network,report,logs}
    log "Output directory created at: $OUTPUT_DIR"
}

# --- RECONNAISSANCE PHASES ---

phase_subdomain_discovery() {
    info "=== PHASE 1: SUBDOMAIN DISCOVERY ==="
    local out_dir="$OUTPUT_DIR/subdomains"
    
    run_command "subfinder -d $TARGET_DOMAIN $SUBFINDER_FLAGS -o $out_dir/subfinder.txt" "Subfinder (Passive)"
    run_command "assetfinder --subs-only $TARGET_DOMAIN > $out_dir/assetfinder.txt" "Assetfinder (Passive)"
    run_command "chaos-client -d $TARGET_DOMAIN -silent -o $out_dir/chaos.txt" "Chaos (Passive)"
    
    # Combine passive results
    cat "$out_dir"/*.txt | sort -u > "$out_dir/passive_subdomains.txt"
    
    # Active Brute-force
    run_command "dnsx -d $TARGET_DOMAIN -w $SUBDOMAIN_WORDLIST -r $DNS_RESOLVERS -silent -o $out_dir/dnsx_brute.txt" "DNSX (Brute-force)"
    
    # Combine all results for the final list
    cat "$out_dir"/*.txt | sort -u > "$out_dir/all_subdomains.txt"
    
    local count=$(wc -l < "$out_dir/all_subdomains.txt" | awk '{print $1}')
    log "Found $count unique subdomains."
}

phase_dns_analysis() {
    info "=== PHASE 2: DNS ANALYSIS ==="
    local sub_dir="$OUTPUT_DIR/subdomains"
    local out_dir="$OUTPUT_DIR/dns"

    if [ ! -s "$sub_dir/all_subdomains.txt" ]; then
        warn "No subdomains found for DNS analysis. Skipping."
        return
    fi
    
    run_command "cat $sub_dir/all_subdomains.txt | dnsx -silent -a -aaaa -cname -ns -mx -txt -json -o $out_dir/dns_records.json" "Comprehensive DNS resolution"
    run_command "cat $out_dir/dns_records.json | jq -r '.a[]?' | sort -u > $out_dir/resolved_ips.txt" "IP address extraction"
    run_command "cat $sub_dir/all_subdomains.txt | dnsx -silent -asn -o $out_dir/asn_info.txt" "ASN information gathering"
    run_command "cat $sub_dir/all_subdomains.txt | dnsx -silent -cdn -o $out_dir/cdn_info.txt" "CDN detection"

    log "DNS analysis complete. Results in $out_dir"
}

phase_http_analysis() {
    info "=== PHASE 3: HTTP ANALYSIS ==="
    local sub_dir="$OUTPUT_DIR/subdomains"
    local out_dir="$OUTPUT_DIR/http"
    
    if [ ! -s "$sub_dir/all_subdomains.txt" ]; then
        warn "No subdomains found for HTTP analysis. Skipping."
        return
    fi

    run_command "cat $sub_dir/all_subdomains.txt | httpx $HTTPX_FLAGS -json -o $out_dir/httpx_all.json" "Comprehensive HTTP analysis"
    run_command "cat $out_dir/httpx_all.json | jq -r .url | sort -u > $out_dir/live_urls.txt" "Extracting live URLs"
    run_command "cat $out_dir/live_urls.txt | grep '^https' | tlsx -silent -json -o $out_dir/tls_analysis.json" "TLS analysis for HTTPS hosts"

    log "HTTP analysis complete. Results in $out_dir"
}

phase_content_discovery() {
    info "=== PHASE 4: CONTENT DISCOVERY ==="
    local http_dir="$OUTPUT_DIR/http"
    local out_dir="$OUTPUT_DIR/content"

    if [ ! -s "$http_dir/live_urls.txt" ]; then
        warn "No live URLs found for content discovery. Skipping."
        return
    fi
    
    run_command "cat $http_dir/live_urls.txt | katana $KATANA_FLAGS -json -o $out_dir/katana.json" "Katana content discovery"
    run_command "gau -subs $TARGET_DOMAIN > $out_dir/gau.txt" "Gau content discovery"
    
    cat $out_dir/gau.txt | sort -u > $out_dir/all_urls.txt
    cat $out_dir/katana.json | jq -r '.url' | sort -u >> $out_dir/all_urls.txt
    
    log "Content discovery complete. Results in $out_dir"
}

phase_vulnerability_scanning() {
    info "=== PHASE 5: VULNERABILITY SCANNING ==="
    local http_dir="$OUTPUT_DIR/http"
    local out_dir="$OUTPUT_DIR/vulns"
    local nuclei_templates="$HOME/nuclei-templates"

    if [ ! -s "$http_dir/live_urls.txt" ]; then
        warn "No live URLs found for vulnerability scanning. Skipping."
        return
    fi
    
    # Subdomain takeover scan
    if [ -d "$nuclei_templates/takeovers" ]; then
        run_command "nuclei -l $http_dir/live_urls.txt -t $nuclei_templates/takeovers/ $NUCLEI_FLAGS -o $out_dir/takeovers.txt" "Subdomain Takeover Scan"
    else
        warn "Nuclei takeovers templates not found. Skipping."
    fi
    
    # High & Critical severity scan
    run_command "nuclei -l $http_dir/live_urls.txt $NUCLEI_FLAGS -severity high,critical -o $out_dir/nuclei_high_critical.txt" "High/Critical vulnerability scan"
    
    # Full scan (optional, can be noisy)
    # run_command "nuclei -l $http_dir/live_urls.txt $NUCLEI_FLAGS -o $out_dir/nuclei_full.txt" "Full vulnerability scan"
    
    log "Vulnerability scanning complete. Results in $out_dir"
}

phase_network_scanning() {
    info "=== PHASE 6: NETWORK SCANNING ==="
    local dns_dir="$OUTPUT_DIR/dns"
    local out_dir="$OUTPUT_DIR/network"

    if [ ! -s "$dns_dir/resolved_ips.txt" ]; then
        warn "No IP addresses found for network scanning. Skipping."
        return
    fi
    
    run_command "cat $dns_dir/resolved_ips.txt | naabu $NAABU_FLAGS -o $out_dir/naabu_top_ports.txt" "Top ports scan"

    # Full port scan on a small subset of IPs
    # run_command "cat $dns_dir/resolved_ips.txt | head -10 | naabu -p- -silent -o $out_dir/naabu_full_scan.txt" "Full port scan (Top 10 IPs)"

    log "Network scanning complete. Results in $out_dir"
}

phase_generate_report() {
    info "=== PHASE 7: GENERATING REPORT ==="
    local report_file="$OUTPUT_DIR/report/recon_report.md"
    
    # --- GATHERING DATA ---
    local sub_count=$(wc -l < "$OUTPUT_DIR/subdomains/all_subdomains.txt" 2>/dev/null | awk '{print $1}')
    local live_count=$(wc -l < "$OUTPUT_DIR/http/live_urls.txt" 2>/dev/null | awk '{print $1}')
    local port_count=$(wc -l < "$OUTPUT_DIR/network/naabu_top_ports.txt" 2>/dev/null | awk '{print $1}')
    local vuln_count=$(wc -l < "$OUTPUT_DIR/vulns/nuclei_high_critical.txt" 2>/dev/null | awk '{print $1}')

    # --- REPORT HEADER ---
    {
        echo "# Reconnaissance Report for $TARGET_DOMAIN"
        echo "Generated on: $(date)"
        echo "---"
        echo "## Executive Summary"
        echo "- **Target Domain:** \`$TARGET_DOMAIN\`"
        echo "- **Subdomains Discovered:** $sub_count"
        echo "- **Live Web Hosts Found:** $live_count"
        echo "- **Open Ports Found (Top 1000):** $port_count"
        echo "- **High/Critical Vulnerabilities:** $vuln_count"
        echo ""
    } > "$report_file"

    # --- APPENDING FINDINGS ---
    for f in "$OUTPUT_DIR/vulns/nuclei_high_critical.txt" "$OUTPUT_DIR/subdomains/all_subdomains.txt" "$OUTPUT_DIR/http/live_urls.txt" "$OUTPUT_DIR/network/naabu_top_ports.txt"; do
        local filename=$(basename "$f")
        local count=$(wc -l < "$f" 2>/dev/null | awk '{print $1}')
        if [ -s "$f" ]; then
            {
                echo "## $(echo $filename | sed 's/_/ /g' | awk '{for(i=1;i<=NF;i++)sub(/./,toupper(substr($i,1,1)),$i)}1') ($count)"
                echo '```'
                cat "$f"
                echo '```'
                echo ""
            } >> "$report_file"
        fi
    done

    log "Report generated: $report_file"
}


# --- MAIN EXECUTION FLOW ---
main() {
    START_TIME=$(date +%s)
    log "Ultimate Reconnaissance Script v5.1"
    info "Starting scan for target: $TARGET_DOMAIN"
    
    if ! check_required_tools; then
        error "Required tools missing. Exiting."
        exit 1
    fi

    setup_directories

    # Execute reconnaissance phases
    phase_subdomain_discovery
    phase_dns_analysis
    phase_http_analysis
    phase_content_discovery
    phase_vulnerability_scanning
    phase_network_scanning
    phase_generate_report

    local duration=$(( $(date +%s) - START_TIME ))
    log "Reconnaissance complete in $duration seconds."
    info "All results saved in: $OUTPUT_DIR"
}

main "$@"
