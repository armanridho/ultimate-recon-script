#!/bin/bash
# Ultimate Reconnaissance Workflow v3.0
# Enhanced with ProjectDiscovery Tools Integration
# Designed to run with sudo privileges

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "This script requires sudo privileges. Please run with:"
    echo "sudo ./ultimate-recon.sh"
    exit 1
fi

# Configuration
TARGET_DOMAIN="example.com"
OUTPUT_DIR="recon_$(date +%Y%m%d_%H%M%S)"
TOR_PROXY="socks5://127.0.0.1:9050"
THREADS=50
TIMEOUT=120
MAX_RETRIES=1
export PDCP_API_KEY=""

# Add Go binary paths to PATH
export PATH="$PATH:/usr/local/go/bin:/root/go/bin:/root/.pdtm/go/bin"
export GOPATH="/root/go"
export HOME="/root"

# Wordlists
SUBDOMAIN_WORDLIST="/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
DIRECTORY_WORDLIST="/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt"
PARAM_WORDLIST="/usr/share/wordlists/seclists/Discovery/Web-Content/burp-parameter-names.txt"

# DNSX specific configurations
DNSX_RESOLVERS="/root/lists/resolvers.txt"
DNSX_WORDLIST="/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-20000.txt"

# Nuclei specific configurations
NUCLEI_SEVERITY="high,critical"
NUCLEI_RATE_LIMIT=30
NUCLEI_TIMEOUT=15
NUCLEI_RETRIES=1

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Global variables
INTERRUPTED=false
declare -A TOOL_PATHS

# Functions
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
    info "Cleaning up processes..."
    pkill -P $$ 2>/dev/null
}

check_tool() {
    local tool=$1
    if command -v "$tool" &> /dev/null; then
        TOOL_PATHS[$tool]=$(command -v "$tool")
        return 0
    fi
    
    # Check common locations
    local locations=(
        "/usr/local/bin/$tool"
        "/usr/bin/$tool"
        "/bin/$tool"
        "/snap/bin/$tool"
        "/root/go/bin/$tool"
        "/root/.pdtm/go/bin/$tool"
    )
    
    for location in "${locations[@]}"; do
        if [ -f "$location" ] && [ -x "$location" ]; then
            TOOL_PATHS[$tool]="$location"
            export PATH="$PATH:$(dirname "$location")"
            return 0
        fi
    done
    
    warn "$tool not found."
    return 1
}

run_command() {
    local cmd="$1"
    local description="$2"
    local output_file="$3"
    
    if [ "$INTERRUPTED" = true ]; then
        return 1
    fi
    
    info "$description"
    
    if [ -n "$output_file" ]; then
        timeout $TIMEOUT bash -c "$cmd" > "logs/$output_file" 2>&1
    else
        timeout $TIMEOUT bash -c "$cmd"
    fi
    
    local exit_code=$?
    if [ $exit_code -eq 124 ]; then
        warn "Command timed out: $cmd"
    elif [ $exit_code -ne 0 ]; then
        warn "Command failed with exit code $exit_code: $cmd"
    fi
    
    return $exit_code
}

check_required_tools() {
    info "Checking for required tools..."
    
    local tools=("subfinder" "dnsx" "httpx" "nuclei" "katana" "naabu" "chaos" "interactsh-client" "cdncheck" "asnmap" "tlsx" "mapcidr" "uncover")
    local missing_tools=()
    
    for tool in "${tools[@]}"; do
        if ! check_tool "$tool"; then
            missing_tools+=("$tool")
        fi
    done
    
    if [ ${#missing_tools[@]} -gt 0 ]; then
        error "Missing tools: ${missing_tools[*]}"
        return 1
    fi
    
    log "All required tools are available"
    return 0
}

setup_directories() {
    mkdir -p $OUTPUT_DIR
    cd $OUTPUT_DIR
    mkdir -p logs wordlists config
}

setup_dnsx_resolvers() {
    info "Setting up DNS resolvers..."
    
    if [ ! -f "$DNSX_RESOLVERS" ]; then
        cat > "$DNSX_RESOLVERS" << EOF
1.1.1.1
8.8.8.8
9.9.9.9
1.0.0.1
8.8.4.4
208.67.222.222
208.67.220.220
EOF
    fi
}

# Enhanced Subdomain Discovery with Multiple Tools
enhanced_subdomain_discovery() {
    local domain="$1"
    info "=== ENHANCED SUBDOMAIN DISCOVERY ==="
    
    # 1. Passive enumeration with multiple tools
    run_command "subfinder -d \"$domain\" -silent -o subfinder.txt" "SubFinder passive enumeration" "subfinder.log"
    run_command "chaos -d \"$domain\" -silent -o chaos.txt" "Chaos passive enumeration" "chaos.log"
    
    # 2. DNS brute force with different approaches
    run_command "dnsx -d \"$domain\" -w \"$DNSX_WORDLIST\" -silent -o dnsx_brute.txt" "DNS brute force" "dnsx_brute.log"
    run_command "shuffledns -d \"$domain\" -w \"$DNSX_WORDLIST\" -r \"$DNSX_RESOLVERS\" -silent -o shuffledns.txt" "ShuffleDNS brute force" "shuffledns.log"
    
    # 3. Combine and deduplicate results
    cat *.txt 2>/dev/null | sort -u | grep -E ".*$domain$" > all_subdomains.txt
    local count=$(wc -l < all_subdomains.txt 2>/dev/null || echo 0)
    log "Found $count unique subdomains"
}

# Enhanced DNS Analysis with DNSX
enhanced_dns_analysis() {
    local domain="$1"
    info "=== ENHANCED DNS ANALYSIS ==="
    
    if [ ! -f "all_subdomains.txt" ] || [ ! -s "all_subdomains.txt" ]; then
        warn "No subdomains found for DNS analysis"
        return 1
    fi
    
    # 1. Resolve all subdomains with multiple record types
    run_command "cat all_subdomains.txt | dnsx -silent -a -aaaa -cname -ns -mx -txt -json -o dns_records.json" "Comprehensive DNS resolution" "dnsx_resolve.log"
    
    # 2. Extract IP addresses for further analysis
    run_command "cat all_subdomains.txt | dnsx -silent -a -resp-only -o subdomain_ips.txt" "IP address extraction" "dnsx_ips.log"
    
    # 3. ASN information gathering
    run_command "cat all_subdomains.txt | dnsx -silent -asn -o asn_info.txt" "ASN information gathering" "dnsx_asn.log"
    
    # 4. CDN detection
    run_command "cat all_subdomains.txt | dnsx -silent -cdn -o cdn_detection.txt" "CDN detection" "dnsx_cdn.log"
}

# Enhanced HTTP Analysis with HTTProbe and HTTpx
enhanced_http_analysis() {
    info "=== ENHANCED HTTP ANALYSIS ==="
    
    if [ ! -f "all_subdomains.txt" ] || [ ! -s "all_subdomains.txt" ]; then
        warn "No subdomains found for HTTP analysis"
        return 1
    fi
    
    # 1. HTTP probing with comprehensive analysis
    run_command "cat all_subdomains.txt | httpx -silent -status-code -content-length -title -tech-detect -web-server -cdn -json -o httpx_full.json" "Comprehensive HTTP analysis" "httpx.log"
    
    # 2. Extract live URLs for further processing
    run_command "cat httpx_full.json | jq -r '.url' | grep -v null > live_urls.txt" "Extracting live URLs" "httpx_extract.log"
    
    # 3. TLS analysis for all HTTPS hosts
    run_command "cat live_urls.txt | grep '^https' | tlsx -silent -json -san -cn -tls-version -cipher -jarm -ja3 -o tls_analysis.json" "TLS analysis" "tlsx.log"
}

# Enhanced Content Discovery with Katana
enhanced_content_discovery() {
    info "=== ENHANCED CONTENT DISCOVERY ==="
    
    if [ ! -f "live_urls.txt" ] || [ ! -s "live_urls.txt" ]; then
        warn "No live URLs found for content discovery"
        return 1
    fi
    
    # 1. Crawling with Katana (depth 2, JavaScript parsing)
    run_command "cat live_urls.txt | katana -d 2 -jc -silent -json -o katana_crawl.json" "Katana content discovery" "katana.log"
    
    # 2. Extract unique URLs and endpoints
    run_command "cat katana_crawl.json | jq -r '.url' | sort -u > discovered_urls.txt" "Extracting discovered URLs" "katana_extract.log"
}

# Enhanced Vulnerability Scanning with Nuclei
enhanced_vulnerability_scanning() {
    info "=== ENHANCED VULNERABILITY SCANNING ==="
    
    if [ ! -f "live_urls.txt" ] || [ ! -s "live_urls.txt" ]; then
        warn "No live URLs found for vulnerability scanning"
        return 1
    fi
    
    # 1. Quick scan for critical vulnerabilities
    run_command "cat live_urls.txt | nuclei -silent -severity \"$NUCLEI_SEVERITY\" -rate-limit $NUCLEI_RATE_LIMIT -o nuclei_critical.txt" "Critical vulnerability scan" "nuclei_critical.log"
    
    # 2. Comprehensive scan with all templates
    run_command "cat live_urls.txt | nuclei -silent -severity low,medium,high,critical -rate-limit $NUCLEI_RATE_LIMIT -json -o nuclei_full.json" "Comprehensive vulnerability scan" "nuclei_full.log"
    
    # 3. Technology-specific scanning
    run_command "cat live_urls.txt | nuclei -silent -tags tech -rate-limit $NUCLEI_RATE_LIMIT -o nuclei_tech.txt" "Technology detection" "nuclei_tech.log"
}

# Enhanced Network Scanning with Naabu
enhanced_network_scanning() {
    info "=== ENHANCED NETWORK SCANNING ==="
    
    if [ ! -f "subdomain_ips.txt" ] || [ ! -s "subdomain_ips.txt" ]; then
        warn "No IP addresses found for network scanning"
        return 1
    fi
    
    # 1. Top ports scan
    run_command "cat subdomain_ips.txt | naabu -silent -top-ports 1000 -o naabu_top_ports.txt" "Top ports scan" "naabu_top.log"
    
    # 2. Full port scan for critical hosts
    run_command "cat subdomain_ips.txt | head -10 | naabu -silent -p- -o naabu_full_ports.txt" "Full port scan for critical hosts" "naabu_full.log"
}

# Enhanced ASN and Network Mapping
enhanced_asn_mapping() {
    local domain="$1"
    info "=== ENHANCED ASN MAPPING ==="
    
    # 1. ASN discovery
    run_command "asnmap -d \"$domain\" -silent -json -o asn_mapping.json" "ASN mapping" "asnmap.log"
    
    # 2. Extract CIDR ranges
    run_command "cat asn_mapping.json | jq -r '.as_range[]' | sort -u > cidr_ranges.txt" "Extracting CIDR ranges" "asnmap_extract.log"
    
    # 3. Expand CIDR ranges for scanning
    if [ -s "cidr_ranges.txt" ]; then
        run_command "cat cidr_ranges.txt | mapcidr -o expanded_ips.txt" "Expanding CIDR ranges" "mapcidr.log"
    fi
}

# Enhanced ClOUD and CDN Detection
enhanced_cloud_detection() {
    info "=== ENHANCED CLOUD DETECTION ==="
    
    if [ ! -f "subdomain_ips.txt" ] || [ ! -s "subdomain_ips.txt" ]; then
        warn "No IP addresses found for cloud detection"
        return 1
    fi
    
    # 1. CDN detection
    run_command "cat subdomain_ips.txt | cdncheck -silent -json -o cdn_detection.json" "CDN detection" "cdncheck.log"
    
    # 2. Cloud provider detection
    run_command "cat subdomain_ips.txt | cdncheck -silent -cloud -o cloud_providers.txt" "Cloud provider detection" "cdncheck_cloud.log"
}

# Generate Comprehensive Report
generate_comprehensive_report() {
    local domain="$1"
    info "Generating comprehensive report..."
    
    local report_file="comprehensive_report_$(date +%Y%m%d_%H%M%S).md"
    
    local subdomain_count=$(wc -l < all_subdomains.txt 2>/dev/null || echo 0)
    local live_count=$(wc -l < live_urls.txt 2>/dev/null || echo 0)
    local vuln_count=$(wc -l < nuclei_critical.txt 2>/dev/null || echo 0)
    local ip_count=$(wc -l < subdomain_ips.txt 2>/dev/null || echo 0)
    
    cat > "$report_file" << EOF
# Comprehensive Reconnaissance Report
## Target: $domain
## Generated: $(date)

## Executive Summary
- **Subdomains Discovered**: $subdomain_count
- **Live Hosts**: $live_count  
- **IP Addresses**: $ip_count
- **Critical Vulnerabilities**: $vuln_count

## Discovery Overview

### Subdomain Sources
- SubFinder: $(wc -l < subfinder.txt 2>/dev/null || echo 0)
- Chaos: $(wc -l < chaos.txt 2>/dev/null || echo 0)
- DNS Brute Force: $(wc -l < dnsx_brute.txt 2>/dev/null || echo 0)

### Top Live Services
\`\`\`
$(head -5 live_urls.txt 2>/dev/null || echo "No live services found")
\`\`\`

### Critical Vulnerabilities
\`\`\`
$(head -3 nuclei_critical.txt 2>/dev/null || echo "No critical vulnerabilities found")
\`\`\`

## Security Recommendations

1. **Immediate Action Required**
   - Address critical vulnerabilities identified by Nuclei
   - Review exposed services and unnecessary open ports

2. **Infrastructure Hardening**
   - Implement proper CDN/WAF configuration
   - Review DNS records and remove unnecessary entries
   - Ensure proper TLS configuration across all services

3. **Monitoring & Maintenance**
   - Implement continuous monitoring for new subdomains
   - Regular vulnerability scanning schedule
   - DNS security monitoring

## Detailed Findings

### DNS Analysis
- Total DNS records: $(wc -l < all_subdomains.txt 2>/dev/null || echo 0)
- Unique IP addresses: $ip_count

### HTTP Analysis
- Live web services: $live_count
- Technologies detected: $(cat httpx_full.json 2>/dev/null | jq -r '.tech_detect' | grep -v null | sort -u | wc -l)

### Network Exposure
- Open ports found: $(wc -l < naabu_top_ports.txt 2>/dev/null || echo 0)
- Services exposed: $(cat naabu_top_ports.txt 2>/dev/null | cut -d':' -f2 | sort -u | wc -l)

## Appendices

### Tools Used
- Subdomain Discovery: SubFinder, Chaos, DNSx, ShuffleDNS
- HTTP Analysis: HTTPx, TLSx
- Content Discovery: Katana  
- Vulnerability Scanning: Nuclei
- Network Scanning: Naabu
- Infrastructure Mapping: ASNmap, CDNcheck

### Scan Configuration
- Threads: $THREADS
- Timeout: $TIMEOUT seconds
- Rate Limit: $NUCLEI_RATE_LIMIT requests/minute

EOF

    log "Report generated: $report_file"
}

# Main execution flow
main() {
    local domain="$1"
    START_TIME=$(date +%s)
    
    setup_directories
    setup_dnsx_resolvers
    
    if ! check_required_tools; then
        error "Required tools missing. Exiting."
        exit 1
    fi
    
    info "Starting comprehensive reconnaissance on: $domain"
    
    # Phase 1: Discovery
    enhanced_subdomain_discovery "$domain"
    [ "$INTERRUPTED" = true ] && return 1
    
    # Phase 2: Analysis
    enhanced_dns_analysis "$domain"
    enhanced_asn_mapping "$domain"
    [ "$INTERRUPTED" = true ] && return 1
    
    # Phase 3: HTTP Analysis
    enhanced_http_analysis
    enhanced_cloud_detection
    [ "$INTERRUPTED" = true ] && return 1
    
    # Phase 4: Deep Inspection
    enhanced_content_discovery
    enhanced_vulnerability_scanning
    enhanced_network_scanning
    [ "$INTERRUPTED" = true ] && return 1
    
    # Phase 5: Reporting
    generate_comprehensive_report "$domain"
    
    local duration=$(( $(date +%s) - START_TIME ))
    info "Reconnaissance completed in $duration seconds"
    info "Results saved in: $OUTPUT_DIR"
}

# Execute main function
main "$TARGET_DOMAIN"
