package core

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// KaliTool represents a Kali Linux tool
type KaliTool struct {
	Name        string
	Command     string
	Available   bool
	Version     string
	Description string
}

// KaliToolsManager manages integration with Kali Linux tools
type KaliToolsManager struct {
	tools   map[string]*KaliTool
	verbose bool
	debug   bool
}

// NewKaliToolsManager creates a new Kali tools manager
func NewKaliToolsManager(verbose, debug bool) (*KaliToolsManager, error) {
	ktm := &KaliToolsManager{
		tools:   make(map[string]*KaliTool),
		verbose: verbose,
		debug:   debug,
	}

	// Initialize available tools
	ktm.initializeTools()
	// Check tool availability
	if err := ktm.checkToolAvailability(); err != nil {
		return nil, err
	}

	return ktm, nil
}

func (ktm *KaliToolsManager) initializeTools() {
	tools := []*KaliTool{
		// Network scanning
		{Name: "nmap", Command: "nmap", Description: "Network discovery and port scanning"},
		{Name: "masscan", Command: "masscan", Description: "Fast port scanner"},
		{Name: "rustscan", Command: "rustscan", Description: "Ultra-fast port scanner"},

		// Subdomain enumeration
		{Name: "amass", Command: "amass", Description: "In-depth subdomain enumeration"},
		{Name: "subfinder", Command: "subfinder", Description: "Passive subdomain discovery"},
		{Name: "assetfinder", Command: "assetfinder", Description: "Domain and subdomain discovery"},
		{Name: "findomain", Command: "findomain", Description: "Fast subdomain enumeration"},

		// Web scanning
		{Name: "nikto", Command: "nikto", Description: "Web server scanner"},
		{Name: "dirb", Command: "dirb", Description: "Web content discovery"},
		{Name: "gobuster", Command: "gobuster", Description: "URI/DNS/VHost brute forcer"},
		{Name: "dirsearch", Command: "dirsearch", Description: "Advanced web path scanner"},
		{Name: "ffuf", Command: "ffuf", Description: "Fast web fuzzer"},

		// Vulnerability scanning
		{Name: "nuclei", Command: "nuclei", Description: "Template-based vulnerability scanner"},
		{Name: "wapiti", Command: "wapiti", Description: "Web application vulnerability scanner"},
		{Name: "whatweb", Command: "whatweb", Description: "Web technology identification"},
		{Name: "wafw00f", Command: "wafw00f", Description: "Web Application Firewall detection"},

		// SSL/TLS analysis
		{Name: "sslyze", Command: "sslyze", Description: "SSL/TLS configuration analyzer"},
		{Name: "sslscan", Command: "sslscan", Description: "SSL/TLS vulnerability scanner"},
		{Name: "testssl", Command: "testssl.sh", Description: "SSL/TLS tester"},

		// Database scanning
		{Name: "sqlmap", Command: "sqlmap", Description: "SQL injection exploitation"},
		{Name: "ncrack", Command: "ncrack", Description: "Network authentication cracking"},
		{Name: "hydra", Command: "hydra", Description: "Password cracking tool"},

		// Information gathering
		{Name: "theHarvester", Command: "theHarvester", Description: "Email and subdomain harvester"},
		{Name: "recon-ng", Command: "recon-ng", Description: "Reconnaissance framework"},
		{Name: "dmitry", Command: "dmitry", Description: "Deepmagic Information Gathering"},

		// Web crawling
		{Name: "httpx", Command: "httpx", Description: "HTTP toolkit"},
		{Name: "gau", Command: "gau", Description: "Get All URLs"},
		{Name: "waybackurls", Command: "waybackurls", Description: "Wayback Machine URL fetcher"},

		// System tools
		{Name: "whois", Command: "whois", Description: "WHOIS lookup tool"},
		{Name: "dig", Command: "dig", Description: "DNS lookup tool"},
	}

	for _, tool := range tools {
		ktm.tools[tool.Name] = tool
	}
}

func (ktm *KaliToolsManager) checkToolAvailability() error {
	if ktm.verbose {
		fmt.Println(" 🔍 Checking Kali Linux tools availability...")
	}

	available := 0
	total := len(ktm.tools)

	for name, tool := range ktm.tools {
		if ktm.isCommandAvailable(tool.Command) {
			tool.Available = true
			tool.Version = ktm.getToolVersion(tool.Command)
			available++
			if ktm.debug {
				fmt.Printf(" ✅ %s v%s\n", name, tool.Version)
			}
		} else {
			tool.Available = false
			if ktm.debug {
				fmt.Printf(" ❌ %s (not found)\n", name)
			}
		}
	}

	if ktm.verbose {
		fmt.Printf(" 📊 Tools available: %d/%d (%.1f%%)\n", available, total, float64(available)/float64(total)*100)
	}

	return nil
}

func (ktm *KaliToolsManager) isCommandAvailable(command string) bool {
	_, err := exec.LookPath(command)
	return err == nil
}

func (ktm *KaliToolsManager) getToolVersion(command string) string {
	versionCommands := map[string][]string{
		"nmap":         {"--version"},
		"nikto":        {"-Version"},
		"sqlmap":       {"--version"},
		"nuclei":       {"-version"},
		"amass":        {"version"},
		"subfinder":    {"-version"},
		"gobuster":     {"version"},
		"httpx":        {"-version"},
		"ffuf":         {"-V"},
		"whatweb":      {"--version"},
		"sslyze":       {"--version"},
		"theHarvester": {"--version"},
		"whois":        {"--version"},
		"dig":          {"-v"},
	}

	args, exists := versionCommands[command]
	if !exists {
		return "unknown"
	}

	cmd := exec.Command(command, args...)
	output, err := cmd.Output()
	if err != nil {
		return "unknown"
	}

	// Extract version from output (simple parsing)
	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(strings.ToLower(line), "version") {
			parts := strings.Fields(line)
			for i, part := range parts {
				if strings.Contains(strings.ToLower(part), "version") && i+1 < len(parts) {
					return strings.TrimSpace(parts[i+1])
				}
			}
		}
	}
	return "detected"
}

// ExecuteCommand runs a command and returns the output
func (ktm *KaliToolsManager) ExecuteCommand(toolName string, args []string, timeout time.Duration) (string, error) {
	tool, exists := ktm.tools[toolName]
	if !exists {
		return "", fmt.Errorf("tool %s not found", toolName)
	}

	if !tool.Available {
		return "", fmt.Errorf("tool %s is not available", toolName)
	}

	if ktm.debug {
		fmt.Printf(" [DEBUG] Executing: %s %s\n", tool.Command, strings.Join(args, " "))
	}

	cmd := exec.Command(tool.Command, args...)
	
	if timeout > 0 {
		// Set up timeout
		go func() {
			time.Sleep(timeout)
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
		}()
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		if ktm.debug {
			fmt.Printf(" [DEBUG] Command failed: %v\n", err)
		}
		return string(output), err
	}

	return string(output), nil
}

// ExecuteCommandToFile runs a command and saves output to file
func (ktm *KaliToolsManager) ExecuteCommandToFile(toolName string, args []string, outputFile string, timeout time.Duration) error {
	tool, exists := ktm.tools[toolName]
	if !exists {
		return fmt.Errorf("tool %s not found", toolName)
	}

	if !tool.Available {
		return fmt.Errorf("tool %s is not available", toolName)
	}

	if ktm.debug {
		fmt.Printf(" [DEBUG] Executing to file: %s %s > %s\n", tool.Command, strings.Join(args, " "), outputFile)
	}

	cmd := exec.Command(tool.Command, args...)
	outFile, err := os.Create(outputFile)
	if err != nil {
		return err
	}
	defer outFile.Close()

	cmd.Stdout = outFile
	cmd.Stderr = outFile

	if timeout > 0 {
		go func() {
			time.Sleep(timeout)
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
		}()
	}

	return cmd.Run()
}

// ParseNmapOutput parses nmap output for port information
func (ktm *KaliToolsManager) ParseNmapOutput(outputFile string) ([]*PortScanResult, error) {
	results := []*PortScanResult{}
	file, err := os.Open(outputFile)
	if err != nil {
		return results, err
	}
	defer file.Close()

	// Simple parsing - in production, use proper XML parsing
	scanner := bufio.NewScanner(file)
	var currentResult *PortScanResult

	for scanner.Scan() {
		line := scanner.Text()
		
		if strings.Contains(line, "Nmap scan report for") {
			host := strings.TrimSpace(strings.Split(line, "for ")[1])
			currentResult = &PortScanResult{
				Host:      host,
				Timestamp: time.Now(),
				OpenPorts: []PortInfo{},
				ScanMethod: "nmap",
			}
		}

		if currentResult != nil && strings.Contains(line, "/tcp") && strings.Contains(line, "open") {
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				portInfo := PortInfo{
					Protocol: "tcp",
					State:    "open",
				}

				// Parse port number
				portParts := strings.Split(parts[0], "/")
				if len(portParts) > 0 {
					fmt.Sscanf(portParts[0], "%d", &portInfo.Port)
				}

				// Parse service
				if len(parts) > 2 {
					portInfo.Service = parts[2]
				}

				// Parse version if available
				if len(parts) > 3 {
					portInfo.Version = strings.Join(parts[3:], " ")
				}

				currentResult.OpenPorts = append(currentResult.OpenPorts, portInfo)
			}
		}

		if currentResult != nil && (strings.Contains(line, "Nmap done") || strings.TrimSpace(line) == "") {
			if len(currentResult.OpenPorts) > 0 {
				results = append(results, currentResult)
			}
			currentResult = nil
		}
	}

	return results, nil
}

// IsToolAvailable checks if a specific tool is available
func (ktm *KaliToolsManager) IsToolAvailable(toolName string) bool {
	tool, exists := ktm.tools[toolName]
	return exists && tool.Available
}

// GetAvailableTools returns list of available tools
func (ktm *KaliToolsManager) GetAvailableTools() []string {
	var available []string
	for name, tool := range ktm.tools {
		if tool.Available {
			available = append(available, name)
		}
	}
	return available
}

// GetToolInfo returns information about a specific tool
func (ktm *KaliToolsManager) GetToolInfo(toolName string) (*KaliTool, bool) {
	tool, exists := ktm.tools[toolName]
	return tool, exists
}

// ValidateKaliTools validates that essential Kali tools are available
func ValidateKaliTools(verbose bool) error {
	essentialTools := []string{"nmap", "whois", "dig"}
	missing := []string{}

	for _, tool := range essentialTools {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}

	if len(missing) > 0 {
		if verbose {
			fmt.Printf(" ⚠️ Missing essential tools: %s\n", strings.Join(missing, ", "))
			fmt.Printf(" 💡 Install with: sudo apt install %s\n", strings.Join(missing, " "))
		}
		return fmt.Errorf("missing essential tools: %s", strings.Join(missing, ", "))
	}

	if verbose {
		fmt.Println(" ✅ All essential tools are available")
	}

	return nil
}