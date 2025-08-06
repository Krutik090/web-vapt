package core

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NmapRun represents the root of nmap XML output
type NmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []NmapHost `xml:"host"`
}

type NmapHost struct {
	Addresses []NmapAddress    `xml:"address"`
	Hostnames []NmapHostname  `xml:"hostnames>hostname"`
	Ports     NmapPorts       `xml:"ports"`
	State     NmapState       `xml:"status"`
}

type NmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type NmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type NmapPorts struct {
	Ports []NmapPort `xml:"port"`
}

type NmapPort struct {
	Protocol string        `xml:"protocol,attr"`
	PortID   string        `xml:"portid,attr"`
	State    NmapPortState `xml:"state"`
	Service  NmapService   `xml:"service"`
	Script   []NmapScript  `xml:"script"`
}

type NmapPortState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type NmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	Method    string `xml:"method,attr"`
	Conf      string `xml:"conf,attr"`
	CPE       string `xml:"cpe,attr"`
}

type NmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

type NmapState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

// runAdvancedPortScan performs comprehensive port scanning
func (e *EnhancedEngine) runAdvancedPortScan(ctx context.Context, domain string) error {
	if e.config.Verbose {
		fmt.Printf(" 🔍 Starting advanced port scanning...\n")
	}

	// Collect all targets (domain + alive subdomains)
	targets := []string{domain}
	for _, sub := range e.results.Subdomains {
		if sub.IsAlive {
			targets = append(targets, sub.Subdomain)
		}
	}

	if len(targets) == 0 {
		if e.config.Debug {
			fmt.Println(" [DEBUG] No targets available for port scanning, adding primary domain")
		}
		targets = []string{domain}
	}

	if e.config.Verbose {
		fmt.Printf(" 🎯 Scanning %d targets...\n", len(targets))
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	results := make(map[string]*PortScanResult)

	// Use different scanning strategies based on mode
	if e.config.Aggressive && e.tools.IsToolAvailable("masscan") {
		// Fast scan with masscan first
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" ⚡ Running masscan for fast port discovery...")
			}

			masscanResults, err := e.runMasscanScan(targets)
			if err != nil && e.config.Debug {
				fmt.Printf(" [DEBUG] Masscan failed: %v\n", err)
			} else if e.config.Debug {
				fmt.Printf(" [DEBUG] Masscan found %d hosts with open ports\n", len(masscanResults))
			}

			mu.Lock()
			for host, result := range masscanResults {
				results[host] = result
			}
			mu.Unlock()
		}()
	}

	if e.tools.IsToolAvailable("nmap") {
		// Detailed scan with nmap
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" 🔬 Running nmap for detailed scanning...")
			}

			nmapResults, err := e.runNmapScan(targets)
			if err != nil && e.config.Debug {
				fmt.Printf(" [DEBUG] Nmap failed: %v\n", err)
			} else if e.config.Debug {
				fmt.Printf(" [DEBUG] Nmap found %d hosts with open ports\n", len(nmapResults))
			}

			mu.Lock()
			for host, result := range nmapResults {
				// Merge with existing results or create new
				if existing, exists := results[host]; exists {
					e.mergePortResults(existing, result)
				} else {
					results[host] = result
				}
			}
			mu.Unlock()
		}()
	} else {
		// Fallback to basic Go port scanning
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" 🔧 Running basic port scan...")
			}

			basicResults := e.runBasicPortScan(targets)
			if e.config.Debug {
				fmt.Printf(" [DEBUG] Basic scan found %d hosts with open ports\n", len(basicResults))
			}
			
			mu.Lock()
			for host, result := range basicResults {
				results[host] = result
			}
			mu.Unlock()
		}()
	}

	wg.Wait()

	// Store results
	e.results.PortScans = results

	// Calculate statistics
	totalPorts := 0
	openPorts := 0
	for _, result := range results {
		totalPorts += len(result.OpenPorts)
		for _, port := range result.OpenPorts {
			if port.State == "open" {
				openPorts++
			}
		}
	}

	if e.config.Verbose {
		fmt.Printf(" ✅ Port scan completed: %d open ports found across %d hosts\n",
			openPorts, len(results))
		
		if e.config.Debug {
			fmt.Println(" 📋 Top services found:")
			serviceCount := make(map[string]int)
			for _, result := range results {
				for _, port := range result.OpenPorts {
					if port.Service != "" {
						serviceCount[port.Service]++
					}
				}
			}

			count := 0
			for service, freq := range serviceCount {
				if count < 10 {
					fmt.Printf(" • %s (%d instances)\n", service, freq)
					count++
				}
			}
		}
	}

	return nil
}

func (e *EnhancedEngine) runMasscanScan(targets []string) (map[string]*PortScanResult, error) {
	results := make(map[string]*PortScanResult)
	
	// Masscan requires IP addresses, so resolve domains first
	var ips []string
	domainToIP := make(map[string]string)
	
	for _, target := range targets {
		if resolvedIPs, err := e.resolveDomainToIPs(target); err == nil {
			for _, ip := range resolvedIPs {
				ips = append(ips, ip)
				domainToIP[ip] = target
			}
		}
	}

	if len(ips) == 0 {
		return results, fmt.Errorf("no IPs to scan")
	}

	outputFile := fmt.Sprintf("/tmp/masscan_%d.xml", time.Now().Unix())
	defer os.Remove(outputFile)

	// Masscan arguments
	args := []string{
		"-p", e.getPortRange(),
		"--rate", "1000",
		"-oX", outputFile,
	}

	if !e.config.Verbose {
		args = append(args, "--quiet")
	}

	args = append(args, ips...)

	timeout := time.Duration(e.config.Timeout*10) * time.Second
	_, err := e.tools.ExecuteCommand("masscan", args, timeout)
	if err != nil {
		return results, err
	}

	// Parse masscan XML output
	return e.parseMasscanOutput(outputFile, domainToIP)
}

func (e *EnhancedEngine) runNmapScan(targets []string) (map[string]*PortScanResult, error) {
	results := make(map[string]*PortScanResult)
	outputFile := fmt.Sprintf("/tmp/nmap_%d.xml", time.Now().Unix())
	defer os.Remove(outputFile)

	// Nmap arguments
	args := []string{
		"-sS",              // SYN scan
		"-sV",              // Version detection
		"-O",               // OS detection
		"--script", "default,vuln", // Default and vulnerability scripts
		"-T4",              // Timing template
		"-oX", outputFile,
	}

	// Port specification
	if e.config.Aggressive {
		args = append(args, "-p-") // Scan all ports
	} else {
		args = append(args, "-p", e.getPortRange())
	}

	// Stealth options
	if e.config.StealthMode {
		args = append(args, "-T1", "-f") // Slow timing, fragment packets
	}

	// Add targets
	args = append(args, targets...)

	timeout := time.Duration(e.config.Timeout*20) * time.Second
	_, err := e.tools.ExecuteCommand("nmap", args, timeout)
	if err != nil {
		return results, err
	}

	// Parse nmap XML output
	return e.parseNmapOutput(outputFile)
}

func (e *EnhancedEngine) runBasicPortScan(targets []string) map[string]*PortScanResult {
	results := make(map[string]*PortScanResult)
	
	for _, target := range targets {
		result := &PortScanResult{
			Host:         target,
			Timestamp:    time.Now(),
			ScanMethod:   "tcp_connect",
			ScanDuration: 0,
		}

		startTime := time.Now()
		openPorts := e.basicPortScan(target)
		result.ScanDuration = time.Since(startTime)
		result.OpenPorts = openPorts

		if len(openPorts) > 0 {
			results[target] = result
		}
	}

	return results
}

func (e *EnhancedEngine) getPortRange() string {
	if e.config.Aggressive {
		return "1-65535"
	}

	// Common ports
	commonPorts := []int{
		21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
		1433, 1521, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9000,
	}

	// Add custom included ports
	allPorts := append(commonPorts, e.config.IncludePorts...)
	
	// Remove excluded ports
	var finalPorts []int
	for _, port := range allPorts {
		excluded := false
		for _, excludedPort := range e.config.ExcludePorts {
			if port == excludedPort {
				excluded = true
				break
			}
		}
		if !excluded {
			finalPorts = append(finalPorts, port)
		}
	}

	// Convert to string range
	var portStrings []string
	for _, port := range finalPorts {
		portStrings = append(portStrings, strconv.Itoa(port))
	}

	return strings.Join(portStrings, ",")
}

func (e *EnhancedEngine) parseNmapOutput(outputFile string) (map[string]*PortScanResult, error) {
	results := make(map[string]*PortScanResult)
	
	xmlFile, err := os.Open(outputFile)
	if err != nil {
		return results, err
	}
	defer xmlFile.Close()

	var nmapRun NmapRun
	decoder := xml.NewDecoder(xmlFile)
	if err := decoder.Decode(&nmapRun); err != nil {
		return results, err
	}

	for _, host := range nmapRun.Hosts {
		if host.State.State != "up" {
			continue
		}

		// Get host identifier
		hostID := ""
		if len(host.Addresses) > 0 {
			hostID = host.Addresses[0].Addr
		}
		if len(host.Hostnames) > 0 {
			hostID = host.Hostnames[0].Name
		}
		if hostID == "" {
			continue
		}

		result := &PortScanResult{
			Host:       hostID,
			Timestamp:  time.Now(),
			ScanMethod: "nmap",
			OpenPorts:  []PortInfo{},
		}

		for _, port := range host.Ports.Ports {
			if port.State.State == "open" {
				portInfo := PortInfo{
					Protocol: port.Protocol,
					State:    port.State.State,
				}

				if portNum, err := strconv.Atoi(port.PortID); err == nil {
					portInfo.Port = portNum
				}

				if port.Service.Name != "" {
					portInfo.Service = port.Service.Name
					if port.Service.Product != "" {
						version := port.Service.Product
						if port.Service.Version != "" {
							version += " " + port.Service.Version
						}
						portInfo.Version = version
					}
					portInfo.CPE = port.Service.CPE
				}

				// Extract vulnerability information from scripts
				var vulns []string
				for _, script := range port.Script {
					if strings.Contains(script.ID, "vuln") && script.Output != "" {
						vulns = append(vulns, fmt.Sprintf("%s: %s", script.ID, script.Output))
					}
				}
				portInfo.Vulnerabilities = vulns

				result.OpenPorts = append(result.OpenPorts, portInfo)
			}
		}

		if len(result.OpenPorts) > 0 {
			results[hostID] = result
		}
	}

	return results, nil
}

func (e *EnhancedEngine) parseMasscanOutput(outputFile string, domainToIP map[string]string) (map[string]*PortScanResult, error) {
	results := make(map[string]*PortScanResult)
	
	// For now, basic implementation - in production would parse masscan XML
	xmlFile, err := os.Open(outputFile)
	if err != nil {
		return results, err
	}
	defer xmlFile.Close()

	// Simple masscan XML parsing (basic implementation)
	// This should be enhanced with proper XML parsing similar to nmap

	return results, nil
}

func (e *EnhancedEngine) basicPortScan(host string) []PortInfo {
	var openPorts []PortInfo
	var mu sync.Mutex
	var wg sync.WaitGroup

	ports := []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432, 8080, 8443}
	semaphore := make(chan struct{}, e.config.Threads)

	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			if e.isPortOpen(host, p) {
				portInfo := PortInfo{
					Port:     p,
					Protocol: "tcp",
					State:    "open",
					Service:  e.getServiceName(p),
				}

				mu.Lock()
				openPorts = append(openPorts, portInfo)
				mu.Unlock()
			}
		}(port)
	}

	wg.Wait()
	return openPorts
}

func (e *EnhancedEngine) mergePortResults(existing, new *PortScanResult) {
	// Merge port information, preferring more detailed results
	portMap := make(map[int]*PortInfo)
	
	// Add existing ports
	for i, port := range existing.OpenPorts {
		portMap[port.Port] = &existing.OpenPorts[i]
	}

	// Add or update with new ports
	for _, newPort := range new.OpenPorts {
		if existingPort, exists := portMap[newPort.Port]; exists {
			// Update with more detailed information
			if newPort.Service != "" && existingPort.Service == "" {
				existingPort.Service = newPort.Service
			}
			if newPort.Version != "" && existingPort.Version == "" {
				existingPort.Version = newPort.Version
			}
			if len(newPort.Vulnerabilities) > 0 {
				existingPort.Vulnerabilities = append(existingPort.Vulnerabilities, newPort.Vulnerabilities...)
			}
		} else {
			portMap[newPort.Port] = &newPort
		}
	}

	// Rebuild the ports slice
	existing.OpenPorts = []PortInfo{}
	for _, port := range portMap {
		existing.OpenPorts = append(existing.OpenPorts, *port)
	}
}

func (e *EnhancedEngine) resolveDomainToIPs(domain string) ([]string, error) {
	ips, err := net.LookupHost(domain)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

func (e *EnhancedEngine) isPortOpen(host string, port int) bool {
	timeout := 3 * time.Second
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (e *EnhancedEngine) getServiceName(port int) string {
	services := map[int]string{
		21:   "ftp",
		22:   "ssh",
		23:   "telnet",
		25:   "smtp",
		53:   "dns",
		80:   "http",
		110:  "pop3",
		135:  "rpc",
		139:  "netbios",
		143:  "imap",
		443:  "https",
		445:  "smb",
		993:  "imaps",
		995:  "pop3s",
		1433: "mssql",
		1521: "oracle",
		3306: "mysql",
		3389: "rdp",
		5432: "postgresql",
		5900: "vnc",
		6379: "redis",
		8000: "http-alt",
		8080: "http-proxy",
		8443: "https-alt",
		9000: "http-alt2",
	}

	if service, exists := services[port]; exists {
		return service
	}
	return "unknown"
}