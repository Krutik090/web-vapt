package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"vapt-tool/internal/core"
)

const banner = `
██╗   ██╗ █████╗ ██████╗ ████████╗    ████████╗ ██████╗  ██████╗ ██╗     
██║   ██║██╔══██╗██╔══██╗╚══██╔══╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║     
██║   ██║███████║██████╔╝   ██║          ██║   ██║   ██║██║   ██║██║     
╚██╗ ██╔╝██╔══██║██╔═══╝    ██║          ██║   ██║   ██║██║   ██║██║     
 ╚████╔╝ ██║  ██║██║        ██║          ██║   ╚██████╔╝╚██████╔╝███████╗
  ╚═══╝  ╚═╝  ╚═╝╚═╝        ╚═╝          ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝

Advanced Web Application Vulnerability Assessment & Penetration Testing
Developed by Krutik Thakar

`

var (
	version   = "v2.0.0"
	buildTime = "unknown"
	gitCommit = "unknown"
)

func main() {
	fmt.Print(banner)

	// Enhanced command line flags
	var (
		domain        = flag.String("d", "", "Target domain (required)")
		output        = flag.String("o", "vapt_report", "Output file prefix")
		verbose       = flag.Bool("v", false, "Verbose output")
		debug         = flag.Bool("debug", false, "Debug mode with detailed logs")
		modules       = flag.String("m", "all", "Modules to run")
		threads       = flag.Int("t", 50, "Number of concurrent threads")
		timeout       = flag.Int("timeout", 30, "HTTP request timeout in seconds")
		aggressive    = flag.Bool("aggressive", false, "Enable aggressive scanning")
		stealthMode   = flag.Bool("stealth", false, "Enable stealth mode (slower but less detectable)")
		excludePorts  = flag.String("exclude-ports", "", "Ports to exclude (comma-separated)")
		includePorts  = flag.String("include-ports", "", "Additional ports to include (comma-separated)")
		userAgent     = flag.String("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", "Custom User-Agent")
		proxy         = flag.String("proxy", "", "HTTP proxy (e.g., http://127.0.0.1:8080)")
		wordlistPath  = flag.String("wordlist", "", "Custom wordlist for subdomain enumeration")
		maxSubdomains = flag.Int("max-subdomains", 100, "Maximum subdomains to test")
		deepScan      = flag.Bool("deep", false, "Enable deep scanning with more comprehensive tests")
		skipCertCheck = flag.Bool("skip-cert", true, "Skip SSL certificate verification")
		showVersion   = flag.Bool("version", false, "Show version information")
	)

	flag.Parse()

	// Show version information
	if *showVersion {
		fmt.Printf("VAPT Tool %s\n", version)
		fmt.Printf("Build Time: %s\n", buildTime)
		fmt.Printf("Git Commit: %s\n", gitCommit)
		os.Exit(0)
	}

	// Show enhanced help
	if *domain == "" {
		showHelp()
		os.Exit(1)
	}

	// Validate Kali Linux tools
	fmt.Println("🔧 Checking Kali Linux tools...")
	if err := core.ValidateKaliTools(*verbose); err != nil {
		fmt.Printf("⚠️ Warning: Some Kali tools may not be available: %v\n", err)
		fmt.Println("💡 The tool will continue with available tools and fallback methods")
	}

	// Print startup banner with enhanced info
	fmt.Printf("🎯 Target: %s\n", *domain)
	fmt.Printf("📊 Modules: %s\n", *modules)
	fmt.Printf("⚡ Threads: %d | Timeout: %ds\n", *threads, *timeout)
	if *aggressive {
		fmt.Printf("🔥 Mode: AGGRESSIVE\n")
	} else if *stealthMode {
		fmt.Printf("🥷 Mode: STEALTH\n")
	} else {
		fmt.Printf("⚖️ Mode: BALANCED\n")
	}
	fmt.Println()

	// Create enhanced engine configuration
	config := &core.EngineConfig{
		Threads:       *threads,
		Timeout:       *timeout,
		Verbose:       *verbose,
		Debug:         *debug,
		Aggressive:    *aggressive,
		StealthMode:   *stealthMode,
		UserAgent:     *userAgent,
		Proxy:         *proxy,
		WordlistPath:  *wordlistPath,
		MaxSubdomains: *maxSubdomains,
		DeepScan:      *deepScan,
		SkipCertCheck: *skipCertCheck,
		ExcludePorts:  parsePortList(*excludePorts),
		IncludePorts:  parsePortList(*includePorts),
	}

	// Initialize the enhanced core engine
	engine, err := core.NewEnhancedEngine(config)
	if err != nil {
		log.Fatalf("❌ Failed to initialize engine: %v", err)
	}

	// Parse and validate modules
	moduleList := parseModules(*modules)

	// Start enhanced scanning
	startTime := time.Now()
	fmt.Printf("⏱️ Scan started at: %s\n", startTime.Format("2006-01-02 15:04:05"))
	fmt.Println("═══════════════════════════════════════════════════════════════")

	if err := engine.Run(*domain, *output, moduleList); err != nil {
		log.Fatalf("❌ Scan failed: %v", err)
	}

	// Print enhanced completion message
	duration := time.Since(startTime)
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Printf("✅ Scan completed successfully in %v!\n", duration.Round(time.Second))
	fmt.Printf("📄 Reports generated:\n")
	fmt.Printf("   - HTML Report: %s.html\n", *output)
	fmt.Printf("   - JSON Report: %s.json\n", *output)
	fmt.Printf("   - XML Report: %s.xml\n", *output)
	fmt.Printf("📊 Open %s.html in your browser for detailed results\n", *output)
}

func showHelp() {
	fmt.Println("🛡️ Advanced VAPT Tool - Web Application Security Scanner")
	fmt.Println("   Integrates with Kali Linux tools for comprehensive testing")
	fmt.Println()
	fmt.Printf("Version: %s | Build: %s\n", version, buildTime)
	fmt.Println()
	fmt.Println("Usage: vapt -d example.com [options]")
	fmt.Println()
	fmt.Println("🎯 Required:")
	fmt.Println("   -d string    Target domain to scan")
	fmt.Println()
	fmt.Println("⚙️ Basic Options:")
	fmt.Println("   -o string    Output file prefix (default: vapt_report)")
	fmt.Println("   -v           Enable verbose output")
	fmt.Println("   -debug       Enable debug mode with detailed logs")
	fmt.Println("   -t int       Number of concurrent threads (default: 50)")
	fmt.Println("   -timeout int HTTP request timeout in seconds (default: 30)")
	fmt.Println("   -version     Show version information")
	fmt.Println()
	fmt.Println("🔍 Scanning Modules:")
	fmt.Println("   -m string    Modules to run (default: all)")
	fmt.Println("                Available: recon,subdomain,portscan,service,")
	fmt.Println("                          webscan,vulnscan,bruteforce,report")
	fmt.Println()
	fmt.Println("⚡ Scanning Modes:")
	fmt.Println("   -aggressive  Enable aggressive scanning (faster, more detectable)")
	fmt.Println("   -stealth     Enable stealth mode (slower, less detectable)")
	fmt.Println("   -deep        Enable deep scanning with comprehensive tests")
	fmt.Println()
	fmt.Println("🔧 Advanced Options:")
	fmt.Println("   -user-agent string Custom User-Agent string")
	fmt.Println("   -proxy string      HTTP proxy (e.g., http://127.0.0.1:8080)")
	fmt.Println("   -wordlist string   Custom wordlist for subdomain enumeration")
	fmt.Println("   -max-subdomains    Maximum subdomains to test (default: 100)")
	fmt.Println("   -exclude-ports str Ports to exclude (comma-separated)")
	fmt.Println("   -include-ports str Additional ports to include")
	fmt.Println("   -skip-cert         Skip SSL certificate verification")
	fmt.Println()
	fmt.Println("📝 Usage Examples:")
	fmt.Println("   vapt -d example.com -v")
	fmt.Println("   vapt -d example.com -aggressive -t 100")
	fmt.Println("   vapt -d example.com -stealth -m subdomain,portscan")
	fmt.Println("   vapt -d example.com -deep -wordlist /usr/share/wordlists/custom.txt")
	fmt.Println("   vapt -d example.com -proxy http://127.0.0.1:8080 -user-agent \"Custom UA\"")
	fmt.Println()
	fmt.Println("🛠️ Kali Linux Tools Integration:")
	fmt.Println("   nmap, masscan, nikto, dirb, gobuster, sqlmap, wapiti, sslyze")
	fmt.Println("   amass, subfinder, assetfinder, httpx, nuclei, gau, waybackurls")
	fmt.Println()
	fmt.Println("⚠️ Legal Notice:")
	fmt.Println("   Only scan systems you own or have explicit authorization to test.")
	fmt.Println("   Follow responsible disclosure practices for any vulnerabilities found.")
}

func parseModules(modules string) []string {
	if modules == "all" {
		return []string{"recon", "subdomain", "portscan", "service", "webscan", "vulnscan", "bruteforce", "report"}
	}

	moduleList := strings.Split(modules, ",")
	for i, m := range moduleList {
		moduleList[i] = strings.TrimSpace(m)
	}

	return moduleList
}

func parsePortList(ports string) []int {
	if ports == "" {
		return []int{}
	}

	var portList []int
	parts := strings.Split(ports, ",")
	for _, part := range parts {
		var port int
		if _, err := fmt.Sscanf(strings.TrimSpace(part), "%d", &port); err == nil {
			if port > 0 && port <= 65535 {
				portList = append(portList, port)
			}
		}
	}

	return portList
}