package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// runServiceDetection performs detailed service detection and fingerprinting
func (e *EnhancedEngine) runServiceDetection(ctx context.Context) error {
	if e.config.Verbose {
		fmt.Printf(" 🔬 Starting service detection and fingerprinting...\n")
	}

	// Collect all hosts with open ports
	var targets []string
	for host := range e.results.PortScans {
		targets = append(targets, host)
	}

	if len(targets) == 0 {
		if e.config.Debug {
			fmt.Println(" [DEBUG] No hosts with open ports found for service detection")
		}
		return fmt.Errorf("no hosts with open ports found")
	}

	// Initialize services map
	if e.results.Services == nil {
		e.results.Services = make(map[string][]ServiceInfo)
	}

	servicesFound := 0
	for _, host := range targets {
		portScan := e.results.PortScans[host]
		var services []ServiceInfo

		for _, port := range portScan.OpenPorts {
			if e.config.Verbose {
				fmt.Printf(" 🔍 Analyzing %s:%d (%s)...\n", host, port.Port, port.Service)
			}

			service := ServiceInfo{
				Port:        port.Port,
				Service:     port.Service,
				Version:     port.Version,
				Fingerprint: port.Banner,
			}

			// Enhanced service detection
			if port.Port == 80 || port.Port == 8080 || port.Port == 8000 {
				service.SSL = false
				if info := e.analyzeHTTPService(host, port.Port, false); info != nil {
					service.Version = info.Version
					service.Fingerprint = info.Fingerprint
				}
			} else if port.Port == 443 || port.Port == 8443 {
				service.SSL = true
				if info := e.analyzeHTTPService(host, port.Port, true); info != nil {
					service.Version = info.Version
					service.Fingerprint = info.Fingerprint
				}

				// SSL/TLS analysis
				if e.tools.IsToolAvailable("sslyze") {
					e.analyzeSSLService(host, port.Port)
				}
			}

			// Database service analysis
			if e.isDBService(port.Service) {
				e.analyzeDBService(host, port.Port, port.Service)
			}

			services = append(services, service)
			servicesFound++
		}

		if len(services) > 0 {
			e.results.Services[host] = services
		}
	}

	if e.config.Verbose {
		fmt.Printf(" ✅ Service detection completed: %d services analyzed\n", servicesFound)
	}

	return nil
}

// runAdvancedWebScan performs comprehensive web application scanning
func (e *EnhancedEngine) runAdvancedWebScan(ctx context.Context) error {
	if e.config.Verbose {
		fmt.Printf(" 🌐 Starting advanced web application scanning...\n")
	}

	// Collect web targets
	var webTargets []string
	for host, portScan := range e.results.PortScans {
		for _, port := range portScan.OpenPorts {
			if e.isWebPort(port.Port) {
				scheme := "http"
				if port.Port == 443 || port.Port == 8443 {
					scheme = "https"
				}
				webTargets = append(webTargets, fmt.Sprintf("%s://%s:%d", scheme, host, port.Port))
			}
		}
	}

	if len(webTargets) == 0 {
		if e.config.Verbose {
			fmt.Println(" ⚠️ No web services found to scan")
		}
		return nil
	}

	if e.config.Verbose {
		fmt.Printf(" 🎯 Found %d web targets to scan\n", len(webTargets))
	}

	vulnsFound := 0

	// Nikto web scanning
	if e.tools.IsToolAvailable("nikto") {
		for _, target := range webTargets {
			if e.config.Verbose {
				fmt.Printf(" 🔍 Running Nikto scan on %s...\n", target)
			}
			found := e.runNiktoScan(target)
			vulnsFound += found
		}
	}

	// Directory bruteforcing
	if e.tools.IsToolAvailable("gobuster") {
		for _, target := range webTargets {
			if e.config.Verbose {
				fmt.Printf(" 📁 Running directory bruteforce on %s...\n", target)
			}
			found := e.runGobusterScan(target)
			vulnsFound += found
		}
	}

	// WAF Detection
	if e.tools.IsToolAvailable("wafw00f") {
		for _, target := range webTargets {
			e.detectWAF(target)
		}
	}

	// Technology stack detection
	for _, target := range webTargets {
		e.detectWebTechnologies(target)
	}

	if e.config.Verbose {
		fmt.Printf(" ✅ Advanced web scanning completed, found %d issues\n", vulnsFound)
	}

	return nil
}

// runVulnerabilityScanning performs comprehensive vulnerability scanning
func (e *EnhancedEngine) runVulnerabilityScanning(ctx context.Context) error {
	if e.config.Verbose {
		fmt.Printf(" 🎯 Starting comprehensive vulnerability scanning...\n")
	}

	initialVulnCount := len(e.results.Vulnerabilities)

	// Nuclei template scanning
	if e.tools.IsToolAvailable("nuclei") {
		if err := e.runNucleiScan(); err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] Nuclei scan failed: %v\n", err)
		}
	}

	// Wapiti web vulnerability scanning
	if e.tools.IsToolAvailable("wapiti") {
		if err := e.runWapitiScan(); err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] Wapiti scan failed: %v\n", err)
		}
	}

	// Custom vulnerability checks
	e.runCustomVulnChecks()

	newVulnCount := len(e.results.Vulnerabilities) - initialVulnCount

	if e.config.Verbose {
		fmt.Printf(" ✅ Vulnerability scanning completed: %d new vulnerabilities found (total: %d)\n",
			newVulnCount, len(e.results.Vulnerabilities))
	}

	return nil
}

// runBruteForceAttacks performs various brute force attacks
func (e *EnhancedEngine) runBruteForceAttacks(ctx context.Context) error {
	if e.config.Verbose {
		fmt.Printf(" 🔓 Starting brute force attacks (aggressive mode)...\n")
	}

	// SSH brute force
	e.bruteForceBSSH()

	// HTTP brute force
	e.bruteForceHTTP()

	// Database brute force
	e.bruteForceDB()

	if e.config.Verbose {
		fmt.Printf(" ✅ Brute force attacks completed\n")
	}

	return nil
}

// Helper functions for service analysis

func (e *EnhancedEngine) analyzeHTTPService(host string, port int, ssl bool) *ServiceInfo {
	scheme := "http"
	if ssl {
		scheme = "https"
	}

	url := fmt.Sprintf("%s://%s:%d", scheme, host, port)
	client := &http.Client{
		Timeout: time.Duration(e.config.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: e.config.SkipCertCheck,
			},
		},
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil
	}

	req.Header.Set("User-Agent", e.config.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	server := resp.Header.Get("Server")
	xPoweredBy := resp.Header.Get("X-Powered-By")

	var version, fingerprint string
	if server != "" {
		version = server
		fingerprint += "Server: " + server + "; "
	}
	if xPoweredBy != "" {
		fingerprint += "X-Powered-By: " + xPoweredBy + "; "
	}

	return &ServiceInfo{
		Version:     version,
		Fingerprint: fingerprint,
	}
}

func (e *EnhancedEngine) analyzeSSLService(host string, port int) {
	if !e.tools.IsToolAvailable("sslyze") {
		return
	}

	args := []string{
		"--regular",
		fmt.Sprintf("%s:%d", host, port),
	}

	timeout := time.Duration(e.config.Timeout*2) * time.Second
	output, err := e.tools.ExecuteCommand("sslyze", args, timeout)
	if err != nil {
		return
	}

	// Parse SSL vulnerabilities
	e.parseSSLVulnerabilities(host, port, output)
}

func (e *EnhancedEngine) parseSSLVulnerabilities(host string, port int, output string) {
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.Contains(strings.ToLower(line), "vulnerable") ||
			strings.Contains(strings.ToLower(line), "weak") ||
			strings.Contains(strings.ToLower(line), "insecure") {

			vuln := Vulnerability{
				ID:          fmt.Sprintf("SSL_%s_%d_%d", host, port, time.Now().Unix()),
				Name:        "SSL/TLS Configuration Issue",
				Description: line,
				Severity:    "Medium",
				CVSS:        5.0,
				URL:         fmt.Sprintf("https://%s:%d", host, port),
				Host:        host,
				Port:        port,
				Type:        "Configuration",
				Category:    "SSL/TLS",
				Timestamp:   time.Now(),
				ToolUsed:    "sslyze",
				Confidence:  80,
			}

			e.results.Vulnerabilities = append(e.results.Vulnerabilities, vuln)
		}
	}
}

func (e *EnhancedEngine) runNiktoScan(target string) int {
	outputFile := fmt.Sprintf("/tmp/nikto_%d.txt", time.Now().Unix())
	defer os.Remove(outputFile)

	args := []string{
		"-h", target,
		"-o", outputFile,
		"-Format", "txt",
		"-Timeout", fmt.Sprintf("%d", e.config.Timeout),
	}

	if e.config.StealthMode {
		args = append(args, "-T", "1") // Slow timing
	}

	timeout := time.Duration(e.config.Timeout*10) * time.Second
	_, err := e.tools.ExecuteCommand("nikto", args, timeout)
	if err != nil {
		return 0
	}

	return e.parseNiktoOutput(target, outputFile)
}

func (e *EnhancedEngine) parseNiktoOutput(target, outputFile string) int {
	file, err := os.Open(outputFile)
	if err != nil {
		return 0
	}
	defer file.Close()

	vulnCount := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "+") && !strings.HasPrefix(line, "+") {
			// Parse Nikto finding
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				vuln := Vulnerability{
					ID:          fmt.Sprintf("NIKTO_%d", time.Now().Unix()),
					Name:        "Web Server Issue",
					Description: strings.TrimSpace(parts[1]),
					Severity:    e.categorizeSeverity(parts[1]),
					URL:         target,
					Type:        "Web Application",
					Category:    "Information Disclosure",
					Timestamp:   time.Now(),
					ToolUsed:    "nikto",
					Confidence:  75,
				}

				e.results.Vulnerabilities = append(e.results.Vulnerabilities, vuln)
				vulnCount++
			}
		}
	}
	return vulnCount
}

func (e *EnhancedEngine) runGobusterScan(target string) int {
	outputFile := fmt.Sprintf("/tmp/gobuster_%d.txt", time.Now().Unix())
	defer os.Remove(outputFile)

	wordlist := "/usr/share/wordlists/dirb/common.txt"
	if _, err := os.Stat(wordlist); os.IsNotExist(err) {
		wordlist = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
	}

	args := []string{
		"dir",
		"-u", target,
		"-w", wordlist,
		"-o", outputFile,
		"-t", "10",
		"--timeout", "10s",
	}

	timeout := time.Duration(e.config.Timeout*5) * time.Second
	_, err := e.tools.ExecuteCommand("gobuster", args, timeout)
	if err != nil {
		return 0
	}

	return e.parseGobusterOutput(target, outputFile)
}

func (e *EnhancedEngine) parseGobusterOutput(target, outputFile string) int {
	file, err := os.Open(outputFile)
	if err != nil {
		return 0
	}
	defer file.Close()

	vulnCount := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "Status: 200") || strings.Contains(line, "Status: 403") {
			parts := strings.Fields(line)
			if len(parts) > 0 {
				path := parts[0]
				vuln := Vulnerability{
					ID:          fmt.Sprintf("DIR_%d", time.Now().Unix()),
					Name:        "Directory/File Disclosure",
					Description: fmt.Sprintf("Discovered directory/file: %s", path),
					Severity:    "Low",
					CVSS:        2.0,
					URL:         target + path,
					Type:        "Information Disclosure",
					Category:    "Directory Listing",
					Timestamp:   time.Now(),
					ToolUsed:    "gobuster",
					Confidence:  90,
				}

				e.results.Vulnerabilities = append(e.results.Vulnerabilities, vuln)
				vulnCount++
			}
		}
	}
	return vulnCount
}

func (e *EnhancedEngine) runNucleiScan() error {
	// Collect all web targets
	var targets []string
	for host, portScan := range e.results.PortScans {
		for _, port := range portScan.OpenPorts {
			if e.isWebPort(port.Port) {
				scheme := "http"
				if port.Port == 443 || port.Port == 8443 {
					scheme = "https"
				}
				targets = append(targets, fmt.Sprintf("%s://%s:%d", scheme, host, port.Port))
			}
		}
	}

	if len(targets) == 0 {
		return fmt.Errorf("no web targets found")
	}

	outputFile := fmt.Sprintf("/tmp/nuclei_%d.json", time.Now().Unix())
	defer os.Remove(outputFile)

	args := []string{
		"-l", "/tmp/nuclei_targets.txt",
		"-json",
		"-o", outputFile,
		"-severity", "low,medium,high,critical",
	}

	// Create targets file
	targetsFile := "/tmp/nuclei_targets.txt"
	file, err := os.Create(targetsFile)
	if err != nil {
		return err
	}

	for _, target := range targets {
		file.WriteString(target + "\n")
	}
	file.Close()
	defer os.Remove(targetsFile)

	timeout := time.Duration(e.config.Timeout*20) * time.Second
	_, err = e.tools.ExecuteCommand("nuclei", args, timeout)
	if err != nil {
		return err
	}

	return e.parseNucleiOutput(outputFile)
}

func (e *EnhancedEngine) parseNucleiOutput(outputFile string) error {
	file, err := os.Open(outputFile)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		// Parse Nuclei JSON output
		if strings.Contains(line, `"severity":`) {
			// Simple parsing - in production, use proper JSON parsing
			vuln := Vulnerability{
				ID:          fmt.Sprintf("NUCLEI_%d", time.Now().Unix()),
				Name:        "Nuclei Template Match",
				Description: line,
				Severity:    e.extractSeverityFromNuclei(line),
				Type:        "Various",
				Category:    "Template Match",
				Timestamp:   time.Now(),
				ToolUsed:    "nuclei",
				Confidence:  95,
			}

			e.results.Vulnerabilities = append(e.results.Vulnerabilities, vuln)
		}
	}

	return nil
}

func (e *EnhancedEngine) runCustomVulnChecks() {
	// Custom vulnerability checks for common issues
	e.checkMissingSecurityHeaders()
	e.checkCommonVulnerabilities()
}

func (e *EnhancedEngine) checkMissingSecurityHeaders() {
	for host, portScan := range e.results.PortScans {
		for _, port := range portScan.OpenPorts {
			if e.isWebPort(port.Port) {
				e.analyzeSecurityHeaders(host, port.Port)
			}
		}
	}
}

func (e *EnhancedEngine) analyzeSecurityHeaders(host string, port int) {
	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}

	url := fmt.Sprintf("%s://%s:%d", scheme, host, port)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
	}

	resp, err := client.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	securityHeaders := []string{
		"X-Frame-Options",
		"X-Content-Type-Options",
		"X-XSS-Protection",
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"Referrer-Policy",
	}

	var missingHeaders []string
	for _, header := range securityHeaders {
		if resp.Header.Get(header) == "" {
			missingHeaders = append(missingHeaders, header)
		}
	}

	if len(missingHeaders) > 0 {
		severity := "Low"
		cvss := 3.0
		if len(missingHeaders) >= 4 {
			severity = "Medium"
			cvss = 5.0
		}

		vuln := Vulnerability{
			ID:          fmt.Sprintf("SEC_HEADERS_%s_%d", host, port),
			Name:        "Missing Security Headers",
			Description: fmt.Sprintf("Missing security headers: %s", strings.Join(missingHeaders, ", ")),
			Severity:    severity,
			CVSS:        cvss,
			URL:         url,
			Host:        host,
			Port:        port,
			Type:        "Configuration",
			Category:    "Security Headers",
			Timestamp:   time.Now(),
			ToolUsed:    "custom",
			Confidence:  95,
		}

		e.results.Vulnerabilities = append(e.results.Vulnerabilities, vuln)
	}
}

// Helper functions

func (e *EnhancedEngine) isWebPort(port int) bool {
	webPorts := []int{80, 443, 8000, 8080, 8443, 8888, 9000}
	for _, p := range webPorts {
		if port == p {
			return true
		}
	}
	return false
}

func (e *EnhancedEngine) isDBService(service string) bool {
	dbServices := []string{"mysql", "postgres", "mssql", "oracle", "mongodb", "redis"}
	service = strings.ToLower(service)
	for _, db := range dbServices {
		if strings.Contains(service, db) {
			return true
		}
	}
	return false
}

func (e *EnhancedEngine) categorizeSeverity(description string) string {
	desc := strings.ToLower(description)
	if strings.Contains(desc, "critical") || strings.Contains(desc, "exploit") {
		return "Critical"
	}
	if strings.Contains(desc, "high") || strings.Contains(desc, "vulnerable") {
		return "High"
	}
	if strings.Contains(desc, "medium") || strings.Contains(desc, "warning") {
		return "Medium"
	}
	return "Low"
}

func (e *EnhancedEngine) extractSeverityFromNuclei(line string) string {
	re := regexp.MustCompile(`"severity":"([^"]+)"`)
	matches := re.FindStringSubmatch(line)
	if len(matches) > 1 {
		return strings.Title(matches[1])
	}
	return "Medium"
}

// Placeholder functions for brute force attacks
func (e *EnhancedEngine) bruteForceBSSH() {
	// SSH brute force implementation
}

func (e *EnhancedEngine) bruteForceHTTP() {
	// HTTP brute force implementation
}

func (e *EnhancedEngine) bruteForceDB() {
	// Database brute force implementation
}

func (e *EnhancedEngine) analyzeDBService(host string, port int, service string) {
	// Database service analysis implementation
}

func (e *EnhancedEngine) detectWAF(target string) {
	// WAF detection implementation using wafw00f
}

func (e *EnhancedEngine) detectWebTechnologies(target string) {
	// Web technology detection implementation
}

func (e *EnhancedEngine) runWapitiScan() error {
	// Wapiti web vulnerability scanner implementation
	return nil
}

func (e *EnhancedEngine) checkCommonVulnerabilities() {
	// Additional custom vulnerability checks
}