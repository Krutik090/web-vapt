# 🛡️ Enhanced VAPT Tool - Comprehensive Security Scanner

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg)](https://golang.org)
[![Platform](https://img.shields.io/badge/platform-Kali%20Linux-557C94.svg)](https://www.kali.org)
[![Version](https://img.shields.io/badge/version-v2.0.0-green.svg)](https://github.com/your-repo/vapt-tool)

A **professional-grade Vulnerability Assessment and Penetration Testing (VAPT)** tool with **comprehensive fixes for empty results issues**. This enhanced version integrates seamlessly with 20+ native Kali Linux tools and provides robust error handling, fallback mechanisms, and detailed debugging capabilities.

## 🚨 **Major Fixes in v2.0.0**

### ❌ **Previous Issues Fixed:**
- **Empty subdomain results** - Fixed API failures and improved data collection
- **Tool execution failures** - Enhanced error handling and fallback mechanisms  
- **Poor debugging** - Added comprehensive logging and validation
- **Statistics calculation errors** - Fixed counting and data aggregation
- **Deduplication bugs** - Improved subdomain filtering and validation
- **Missing validation** - Added result verification and enrichment

### ✅ **Key Improvements:**
- **Robust API calls** with retry logic and multiple data sources
- **Enhanced tool integration** with proper timeout and error handling
- **Comprehensive debugging** with detailed logging at every step
- **Data validation** and enrichment for all collected results
- **Fallback mechanisms** when primary tools are unavailable
- **Professional reporting** with detailed statistics and findings

## 🔥 **Core Features**

### 🎯 **Advanced Reconnaissance**
- **Multi-source WHOIS & DNS enumeration** with fallback DNS servers
- **Email harvesting** using theHarvester with validation
- **Technology detection** with WhatWeb and custom fingerprinting
- **Social media profile discovery** with HTTPX verification
- **Certificate transparency** log analysis with multiple CT sources

### 🔍 **Enhanced Subdomain Enumeration**
- **Certificate Transparency** (crt.sh with JSON parsing)
- **Amass** integration with timeout and error handling
- **Subfinder** passive discovery with result validation
- **Assetfinder** fast discovery with deduplication
- **Advanced DNS brute force** with comprehensive wordlists
- **Google dorking** with rate limiting and parsing

### 🔌 **High-Performance Port Scanning**
- **Nmap integration** with XML parsing and vulnerability detection
- **Masscan support** for ultra-fast discovery with IP resolution
- **Service fingerprinting** with banner grabbing and version detection
- **Custom port ranges** with inclusion/exclusion lists
- **Fallback TCP connect** scanning when tools unavailable

### 🌐 **Comprehensive Web Application Testing**
- **Nikto** web server vulnerability scanning with result parsing
- **Nuclei** template-based detection with JSON output parsing
- **Gobuster/Dirb** directory discovery with wordlist management
- **Security headers analysis** with 6 different header checks
- **WAF detection** using wafw00f integration
- **SSL/TLS analysis** with sslyze vulnerability detection

### 🎯 **Advanced Vulnerability Detection**
- **12+ custom vulnerability checks** with confidence scoring
- **Security headers analysis** with severity classification
- **SSL/TLS configuration testing** with weakness identification
- **Information disclosure detection** with evidence collection
- **Directory traversal testing** with payload validation
- **HTTP method testing** with response analysis

### 📊 **Professional Reporting & Analytics**
- **Interactive HTML reports** with modern CSS styling and charts
- **Executive summary** with risk scoring and recommendations
- **JSON/XML export** for automation and integration
- **Vulnerability categorization** by severity and type
- **CVSS scoring** and risk assessment with detailed breakdown
- **Compliance checking** (OWASP Top 10, NIST CSF, ISO 27001)
- **Remediation guidance** with step-by-step instructions

## 🛠️ **Installation & Setup**

### **Quick Installation**

```bash
# Clone or download all files to a directory
cd vapt-tool

# Make build script executable and run
chmod +x build.sh
./build.sh

# The enhanced build script will:
# ✅ Check system compatibility and tools
# ✅ Install Go dependencies with error handling
# ✅ Build the binary with version information
# ✅ Create configuration files and wordlists
# ✅ Set up directory structure and scripts
# ✅ Test installation and provide usage examples
```

### **Manual Installation**

```bash
# Create directory structure
mkdir -p bin internal/core configs reports logs wordlists

# Move source files (assuming they're in current directory)
mv *.go main.go
mv *_*.go internal/core/

# Initialize Go module
go mod init github.com/vapt-tool
go mod tidy

# Build with enhanced features
go build -ldflags="-s -w" -o bin/vapt main.go
chmod +x bin/vapt
```

## 🚀 **Usage Examples**

### **Quick Testing & Validation**
```bash
# Test installation
./test-install.sh

# Quick scan with validation
./vapt-scan.sh example.com -v -debug

# Verify results are collected
cat reports/vapt_example.com_*.json | jq '.subdomains | length'
```

### **Basic Scanning with Enhanced Debugging**
```bash
# Verbose scan with detailed logs
./bin/vapt -d example.com -v -debug

# Specific modules with validation
./bin/vapt -d example.com -m subdomain,portscan -debug

# Aggressive mode with comprehensive coverage
./bin/vapt -d example.com -aggressive -t 100 -v
```

### **Advanced Scanning with Error Handling**
```bash
# Deep scan with custom wordlist
./bin/vapt -d target.com \
  -deep \
  -wordlist ./wordlists/subdomains.txt \
  -max-subdomains 500 \
  -v -debug

# Stealth mode with comprehensive testing
./bin/vapt -d webapp.com \
  -stealth \
  -timeout 60 \
  -t 20 \
  -debug

# Professional assessment with full validation
./bin/vapt -d enterprise.com \
  -aggressive \
  -deep \
  -t 200 \
  -timeout 45 \
  -max-subdomains 1000 \
  -o enterprise_assessment_2024 \
  -v -debug
```

### **Debugging Empty Results Issues**
```bash
# Enable comprehensive debugging
./bin/vapt -d example.com -debug -v

# Test individual components
./bin/vapt -d example.com -m recon -debug
./bin/vapt -d example.com -m subdomain -debug  
./bin/vapt -d example.com -m portscan -debug

# Validate tool availability
./bin/vapt -h  # Shows tool status
```

## 📖 **Command Reference**

### **Required Parameters**
```bash
-d, --domain string     Target domain to scan (required)
```

### **Enhanced Scanning Options**
```bash
-m, --modules string    Modules: recon,subdomain,portscan,service,webscan,vulnscan,report
-o, --output string     Output file prefix (default: vapt_report)
-t, --threads int       Concurrent threads (default: 50)
--timeout int           HTTP timeout in seconds (default: 30)
--max-subdomains int    Maximum subdomains to test (default: 100)
```

### **Debugging & Validation Options**
```bash
-v, --verbose           Verbose output with progress indicators
--debug                 Comprehensive debug mode with detailed logging
```

### **Scanning Modes with Fallbacks**
```bash
--aggressive           Fast, comprehensive scanning (more detectable)
--stealth              Slow, evasive scanning (less detectable) 
--deep                 Enable deep scanning with additional checks
```

### **Advanced Configuration**
```bash
--user-agent string    Custom User-Agent string
--proxy string         HTTP proxy (e.g., http://127.0.0.1:8080)
--wordlist string      Custom subdomain wordlist path
--exclude-ports str    Comma-separated ports to exclude
--include-ports str    Additional ports to include
--skip-cert           Skip SSL certificate verification
```

## 🔧 **Integrated Tools & Capabilities**

### **Network Discovery & Enumeration (Enhanced)**
- **nmap** - Network discovery and port scanning with XML parsing
- **masscan** - High-speed port scanner with IP resolution
- **rustscan** - Modern port scanner with JSON output

### **Subdomain Enumeration (Comprehensive)**  
- **amass** - In-depth subdomain enumeration with validation
- **subfinder** - Passive subdomain discovery with deduplication
- **assetfinder** - Fast subdomain discovery with filtering
- **Certificate Transparency** - Multiple CT log sources with parsing

### **Web Application Testing (Professional)**
- **nikto** - Web vulnerability scanner with result analysis
- **dirb/gobuster** - Directory/file discovery with wordlists
- **nuclei** - Template-based vulnerability detection with JSON
- **whatweb** - Web technology identification with fingerprinting
- **wafw00f** - Web Application Firewall detection

### **Vulnerability Assessment (Advanced)**
- **Custom security checks** - 12+ vulnerability patterns
- **SSL/TLS analysis** - sslyze integration with weakness detection
- **Information gathering** - theHarvester, recon-ng, dmitry

### **HTTP Analysis & Crawling**
- **httpx** - HTTP toolkit for validation and analysis
- **Security headers** - Comprehensive header analysis
- **Response analysis** - Status codes, titles, technologies

## 📊 **Enhanced Reporting Features**

### **HTML Report Includes:**
- **Executive Dashboard** with risk scoring and statistics
- **Interactive Vulnerability List** with severity classification
- **Detailed Findings** with evidence and remediation steps
- **Compliance Status** against security frameworks
- **Technical Details** with tool output and validation results
- **Charts and Metrics** for visual analysis

### **JSON/XML Reports:**
- **Complete scan data** with timestamps and metadata
- **Machine-readable format** for automation and integration
- **SIEM/GRC compatibility** with structured vulnerability data
- **CI/CD pipeline ready** with exit codes and status indicators

## 🐛 **Troubleshooting Empty Results**

### **Common Issues & Fixes:**

1. **No Subdomains Found:**
   ```bash
   # Enable debug mode to see API calls
   ./bin/vapt -d example.com -m subdomain -debug
   
   # Check CT logs manually
   curl "https://crt.sh/?q=%.example.com&output=json"
   
   # Test DNS resolution
   dig +short example.com
   ```

2. **Tool Execution Failures:**
   ```bash
   # Check tool availability
   which nmap nikto gobuster
   
   # Test tool manually
   nmap -p 80,443 example.com
   
   # Check permissions
   ls -la bin/vapt
   ```

3. **API/Network Issues:**
   ```bash
   # Test network connectivity
   curl -I https://crt.sh
   
   # Check DNS resolution
   nslookup example.com 8.8.8.8
   
   # Verify proxy settings
   echo $http_proxy
   ```

4. **Validation Failures:**
   ```bash
   # Enable validation debugging
   ./bin/vapt -d example.com -debug 2>&1 | grep -i "validation\|error"
   
   # Check result files
   ls -la reports/
   cat reports/vapt_*.json | jq '.stats'
   ```

## ⚙️ **Configuration**

The tool uses `configs/vapt.yaml` for advanced configuration:

```yaml
# Enhanced VAPT Tool Configuration
database:
  path: "./reports/vapt_results.db"

timeouts:
  http_request: 30
  port_scan: 300
  subdomain_enum: 600

performance:
  max_threads: 50
  max_subdomains: 500
  rate_limit: 10

tools:
  nmap:
    timing: "T4"
    scripts: "default,vuln"
  nuclei:
    severity: "low,medium,high,critical"
    
wordlists:
  subdomains:
    - "/usr/share/wordlists/dirb/common.txt"
    - "./wordlists/subdomains.txt"

output:
  formats: ["html", "json", "xml"]
  directory: "./reports"
  
compliance:
  frameworks: ["OWASP_TOP_10", "NIST_CSF"]
```

## 🔍 **Sample Output & Validation**

### **Successful Scan Output:**
```bash
🚀 Starting enhanced VAPT scan for example.com
🔧 Checking Kali Linux tools...
✅ All essential Kali tools are available

📡 Phase 1: Advanced Reconnaissance
   🔍 Gathering WHOIS information...
   🌐 Enumerating DNS records...
   [DEBUG] Found 8 total DNS records
   ✅ Reconnaissance completed: 8 DNS records, 3 emails, 5 technologies

🔍 Phase 2: Advanced Subdomain Enumeration  
   📜 Checking Certificate Transparency logs...
   [DEBUG] CT API response length: 15420 bytes
   🔬 Running Amass enumeration...
   [DEBUG] After deduplication: 47 subdomains
   Validation: 32/5 test subdomains are alive
   ✅ Found 32 alive subdomains (47 total collected)

🔌 Phase 3: Advanced Port Scanning
   🎯 Scanning 33 targets...
   ⚡ Running masscan for fast port discovery...
   🔬 Running nmap for detailed scanning...
   ✅ Found 156 open ports across 8 hosts

📊 Phase 4: Generating Enhanced Reports
   ✅ Enhanced reports generated successfully

✅ Scan completed successfully in 8m 32s!
📊 Final stats: 47 subdomains (32 alive), 156 ports (89 open), 23 vulnerabilities
```

## 🛡️ **Security & Legal**

### **⚠️ Important Legal Notice**
- **Only scan systems you own** or have explicit written authorization
- **Obtain proper permissions** before conducting security assessments
- **Follow responsible disclosure** for vulnerabilities found
- **Respect rate limits** and avoid system overload
- **Consider legal implications** in your jurisdiction

### **🔒 Ethical Usage**
- Use appropriate scanning intensity
- Document all testing activities
- Provide clear remediation guidance
- Maintain confidentiality of findings
- Follow coordinated disclosure timelines

## 🤝 **Contributing & Support**

### **Found Issues?**
1. Enable debug mode: `./bin/vapt -d example.com -debug`
2. Check logs: `cat logs/vapt.log`
3. Validate tools: `./test-install.sh`
4. Report with system info and error details

### **Enhancement Areas:**
- Additional Kali Linux tool integrations
- Enhanced vulnerability detection modules
- Cloud service scanning capabilities
- Machine learning for accuracy improvement
- Integration with security orchestration platforms

## 📜 **Version History**

### **v2.0.0 - Enhanced Release**
- ✅ **Fixed empty results issues** with comprehensive error handling
- ✅ **Enhanced tool integration** with fallback mechanisms
- ✅ **Improved debugging** with detailed logging and validation
- ✅ **Professional reporting** with risk scoring and recommendations
- ✅ **Better performance** with optimized concurrent processing

### **v1.0.0 - Initial Release**
- Basic VAPT scanning functionality
- Kali Linux tool integration
- HTML/JSON reporting

---

**⭐ If this tool helps with your security assessments, please star the repository!**

*Built with ❤️ for the cybersecurity community - Enhanced for reliability and professional use*