#!/bin/bash

# -----------------------------------------------------------------------------
#                            ULTIMATE-RECON FIG
# -----------------------------------------------------------------------------
# This file contains the configuration for the ultimate-recon.sh script.
#
# Make sure to set the correct paths for your system and provide your API keys
# where necessary.
# -----------------------------------------------------------------------------

# --- API KEYS ---
# Add your API keys here.
export GITHUB_TOKEN=""
export PDCP_API_KEY="" # ProjectDiscovery Cloud Platform API Key

# --- SYSTEM & PATHS ---
# Use USER_HOME if set by the main script, otherwise fall back to HOME.
# This makes the script sudo-proof.
_HOME=\${USER_HOME:-\$HOME}

# Path to the Go binary directory.
export GOBIN="\$_HOME/go/bin"
# Add Go binary to the PATH (the main script already set a base PATH)
export PATH="\$PATH:/usr/local/go/bin:\$GOBIN"

# --- WORDLISTS ---
# Make sure these paths are correct for your system.
# These are standard paths for Kali Linux with the seclists package installed.
SUBDOMAIN_WORDLIST="/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
DNS_RESOLVERS="/usr/share/seclists/Discovery/DNS/dns-resolvers.txt"
DIRECTORY_WORDLIST="/usr/share/seclists/Discovery/Web-Content/common.txt"
PARAM_WORDLIST="/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"

# --- TOOL PARAMETERS ---
# General
THREADS=50
TIMEOUT=120
MAX_RETRIES=2

# Subfinder
SUBFINDER_FLAGS="-silent"

# HTTPX
HTTPX_FLAGS="-silent -threads \$THREADS -timeout 10 -status-code -content-length -title -tech-detect -web-server -cdn"

# Nuclei
NUCLEI_FLAGS="-silent -rate-limit 150 -concurrency \$THREADS -retries \$MAX_RETRIES"
NUCLEI_SEVERITY="critical,high,medium"

# Naabu
NAABU_FLAGS="-silent -top-ports 1000"

# Katana
KATANA_FLAGS="-silent -depth 2 -jc"

# --- OUTPUT ---
# The base directory for all output files.
# The script will create subdirectories within this base directory.
# Example: /home/user/recon/domain.com/recon_2023-10-27_10-30-00/
OUTPUT_BASE_DIR="\$_HOME/recon"
