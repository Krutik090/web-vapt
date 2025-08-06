package core

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// EngineConfig holds all configuration options
type EngineConfig struct {
	Threads       int
	Timeout       int
	Verbose       bool
	Debug         bool
	Aggressive    bool
	StealthMode   bool
	UserAgent     string
	Proxy         string
	WordlistPath  string
	MaxSubdomains int
	DeepScan      bool
	SkipCertCheck bool
	ExcludePorts  []int
	IncludePorts  []int
}

// Enhanced ScanResults with more detailed information
type ScanResults struct {
	Domain       string                           `json:"domain"`
	Timestamp    time.Time                        `json:"timestamp"`
	ScanDuration time.Duration                    `json:"scan_duration"`
	Config       *EngineConfig                    `json:"config"`
	
	// Reconnaissance Results
	ReconData *ReconResults `json:"recon_data"`
	
	// Subdomain Results
	Subdomains []SubdomainResult `json:"subdomains"`
	
	// Port Scan Results
	PortScans map[string]*PortScanResult `json:"port_scans"`
	
	// Service Detection Results
	Services map[string][]ServiceInfo `json:"services"`
	
	// Vulnerability Results
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	
	// Web Technology Results
	Technologies map[string][]Technology `json:"technologies"`
	
	// Certificate Information
	Certificates map[string]*CertificateInfo `json:"certificates"`
	
	// Summary Statistics
	Stats *ScanStats `json:"statistics"`
}

type ReconResults struct {
	Whois          string              `json:"whois"`
	DNSRecords     map[string][]string `json:"dns_records"`
	EmailAddresses []string            `json:"email_addresses"`
	SocialMedia    []string            `json:"social_media"`
	Technologies   []string            `json:"technologies"`
}

type SubdomainResult struct {
	Subdomain    string    `json:"subdomain"`
	IPAddresses  []string  `json:"ip_addresses"`
	Source       string    `json:"source"`
	Timestamp    time.Time `json:"timestamp"`
	IsAlive      bool      `json:"is_alive"`
	StatusCode   int       `json:"status_code"`
	Title        string    `json:"title"`
	Technologies []string  `json:"technologies"`
}

type PortScanResult struct {
	Host         string        `json:"host"`
	Timestamp    time.Time     `json:"timestamp"`
	OpenPorts    []PortInfo    `json:"open_ports"`
	ScanMethod   string        `json:"scan_method"`
	ScanDuration time.Duration `json:"scan_duration"`
}

type PortInfo struct {
	Port            int      `json:"port"`
	Protocol        string   `json:"protocol"`
	State           string   `json:"state"`
	Service         string   `json:"service"`
	Version         string   `json:"version"`
	Banner          string   `json:"banner"`
	CPE             string   `json:"cpe"`
	Vulnerabilities []string `json:"vulnerabilities"`
}

type ServiceInfo struct {
	Port            int      `json:"port"`
	Service         string   `json:"service"`
	Version         string   `json:"version"`
	Fingerprint     string   `json:"fingerprint"`
	Banner          string   `json:"banner"`
	SSL             bool     `json:"ssl"`
	Vulnerabilities []string `json:"vulnerabilities"`
}

type Technology struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Confidence int      `json:"confidence"`
	Categories []string `json:"categories"`
	CVEs       []string `json:"cves"`
}

type CertificateInfo struct {
	Subject        string    `json:"subject"`
	Issuer         string    `json:"issuer"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	SerialNumber   string    `json:"serial_number"`
	SignatureAlg   string    `json:"signature_algorithm"`
	KeyUsage       []string  `json:"key_usage"`
	SANs           []string  `json:"sans"`
	IsExpired      bool      `json:"is_expired"`
	IsSelfSigned   bool      `json:"is_self_signed"`
	Issues         []string  `json:"issues"`
}

type Vulnerability struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	CVSS        float64   `json:"cvss"`
	CVE         string    `json:"cve"`
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Type        string    `json:"type"`
	Category    string    `json:"category"`
	Evidence    string    `json:"evidence"`
	Solution    string    `json:"solution"`
	References  []string  `json:"references"`
	Timestamp   time.Time `json:"timestamp"`
	ToolUsed    string    `json:"tool_used"`
	Confidence  int       `json:"confidence"`
}

type ScanStats struct {
	TotalSubdomains      int           `json:"total_subdomains"`
	AliveSubdomains      int           `json:"alive_subdomains"`
	TotalPorts           int           `json:"total_ports"`
	OpenPorts            int           `json:"open_ports"`
	TotalVulnerabilities int           `json:"total_vulnerabilities"`
	CriticalVulns        int           `json:"critical_vulnerabilities"`
	HighVulns            int           `json:"high_vulnerabilities"`
	MediumVulns          int           `json:"medium_vulnerabilities"`
	LowVulns             int           `json:"low_vulnerabilities"`
	InfoVulns            int           `json:"info_vulnerabilities"`
	TechnologiesFound    int           `json:"technologies_found"`
	ScanTime             time.Duration `json:"scan_time"`
}

// Enhanced Engine with Kali tools integration
type EnhancedEngine struct {
	config    *EngineConfig
	results   *ScanResults
	tools     *KaliToolsManager
	startTime time.Time
}

// NewEnhancedEngine creates a new enhanced VAPT engine
func NewEnhancedEngine(config *EngineConfig) (*EnhancedEngine, error) {
	tools, err := NewKaliToolsManager(config.Verbose, config.Debug)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize Kali tools: %w", err)
	}

	return &EnhancedEngine{
		config: config,
		results: &ScanResults{
			Timestamp:       time.Now(),
			Config:          config,
			Subdomains:      []SubdomainResult{},
			PortScans:       make(map[string]*PortScanResult),
			Services:        make(map[string][]ServiceInfo),
			Vulnerabilities: []Vulnerability{},
			Technologies:    make(map[string][]Technology),
			Certificates:    make(map[string]*CertificateInfo),
			Stats:           &ScanStats{},
		},
		tools: tools,
	}, nil
}

// Run executes the enhanced VAPT scan
func (e *EnhancedEngine) Run(domain, output string, modules []string) error {
	e.startTime = time.Now()
	e.results.Domain = domain
	ctx := context.Background()

	fmt.Printf("🚀 Starting enhanced VAPT scan for %s\n", domain)

	// Phase 1: Reconnaissance
	if e.shouldRunModule("recon", modules) {
		fmt.Println("\n📡 Phase 1: Advanced Reconnaissance")
		if err := e.runReconnaissance(ctx, domain); err != nil {
			e.logError("reconnaissance", err)
		}
	}

	// Phase 2: Advanced Subdomain Enumeration
	if e.shouldRunModule("subdomain", modules) {
		fmt.Println("\n🔍 Phase 2: Advanced Subdomain Enumeration")
		if err := e.runAdvancedSubdomainEnum(ctx, domain); err != nil {
			e.logError("subdomain enumeration", err)
		}
	}

	// Phase 3: Advanced Port Scanning
	if e.shouldRunModule("portscan", modules) {
		fmt.Println("\n🔌 Phase 3: Advanced Port Scanning")
		if err := e.runAdvancedPortScan(ctx, domain); err != nil {
			e.logError("port scanning", err)
		}
	}

	// Phase 4: Service Detection & Fingerprinting
	if e.shouldRunModule("service", modules) {
		fmt.Println("\n🔬 Phase 4: Service Detection & Fingerprinting")
		if err := e.runServiceDetection(ctx); err != nil {
			e.logError("service detection", err)
		}
	}

	// Phase 5: Advanced Web Application Scanning
	if e.shouldRunModule("webscan", modules) {
		fmt.Println("\n🌐 Phase 5: Advanced Web Application Scanning")
		if err := e.runAdvancedWebScan(ctx); err != nil {
			e.logError("web scanning", err)
		}
	}

	// Phase 6: Vulnerability Scanning
	if e.shouldRunModule("vulnscan", modules) {
		fmt.Println("\n🎯 Phase 6: Comprehensive Vulnerability Scanning")
		if err := e.runVulnerabilityScanning(ctx); err != nil {
			e.logError("vulnerability scanning", err)
		}
	}

	// Phase 7: Brute Force Attacks
	if e.shouldRunModule("bruteforce", modules) && e.config.Aggressive {
		fmt.Println("\n🔓 Phase 7: Brute Force Attacks")
		if err := e.runBruteForceAttacks(ctx); err != nil {
			e.logError("brute force attacks", err)
		}
	}

	// Phase 8: Enhanced Report Generation
	if e.shouldRunModule("report", modules) {
		fmt.Println("\n📊 Phase 8: Generating Enhanced Reports")
		if err := e.generateEnhancedReports(output); err != nil {
			return fmt.Errorf("report generation failed: %w", err)
		}
	}

	// Update final statistics
	e.updateFinalStats()
	return nil
}

func (e *EnhancedEngine) shouldRunModule(module string, modules []string) bool {
	for _, m := range modules {
		if m == "all" || m == module {
			return true
		}
	}
	return false
}

func (e *EnhancedEngine) logError(phase string, err error) {
	if e.config.Verbose {
		fmt.Printf(" ⚠️ %s warning: %v\n", phase, err)
	}

	if e.config.Debug {
		fmt.Printf(" [DEBUG] %s error details: %v\n", phase, err)
	}
}

func (e *EnhancedEngine) updateFinalStats() {
	e.results.ScanDuration = time.Since(e.startTime)
	e.results.Stats.ScanTime = e.results.ScanDuration
	e.results.Stats.TotalSubdomains = len(e.results.Subdomains)
	e.results.Stats.TotalVulnerabilities = len(e.results.Vulnerabilities)

	// Count alive subdomains
	for _, sub := range e.results.Subdomains {
		if sub.IsAlive {
			e.results.Stats.AliveSubdomains++
		}
	}

	// Count open ports
	for _, portScan := range e.results.PortScans {
		e.results.Stats.TotalPorts += len(portScan.OpenPorts)
		for _, port := range portScan.OpenPorts {
			if port.State == "open" {
				e.results.Stats.OpenPorts++
			}
		}
	}

	// Count vulnerabilities by severity
	for _, vuln := range e.results.Vulnerabilities {
		switch strings.ToLower(vuln.Severity) {
		case "critical":
			e.results.Stats.CriticalVulns++
		case "high":
			e.results.Stats.HighVulns++
		case "medium":
			e.results.Stats.MediumVulns++
		case "low":
			e.results.Stats.LowVulns++
		case "info", "informational":
			e.results.Stats.InfoVulns++
		}
	}

	// Count technologies
	for _, techList := range e.results.Technologies {
		e.results.Stats.TechnologiesFound += len(techList)
	}
}

// Helper function to resolve DNS
func (e *EnhancedEngine) resolveDNS(domain string) bool {
	timeout := time.Duration(e.config.Timeout) * time.Second
	args := []string{"+short", "A", domain}
	
	output, err := e.tools.ExecuteCommand("dig", args, timeout)
	if err != nil {
		return false
	}
	
	return strings.TrimSpace(output) != ""
}

func (e *EnhancedEngine) getSourcePriority(source string) int {
	priorities := map[string]int{
		"amass":          5,
		"subfinder":      4,
		"assetfinder":    3,
		"crt.sh":         2,
		"dns_bruteforce": 1,
		"google_dork":    1,
	}
	if priority, exists := priorities[source]; exists {
		return priority
	}
	return 0
}