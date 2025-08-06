package core

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// runAdvancedSubdomainEnum performs advanced subdomain enumeration using multiple tools
func (e *EnhancedEngine) runAdvancedSubdomainEnum(ctx context.Context, domain string) error {
	if e.config.Verbose {
		fmt.Printf(" 🔍 Starting advanced subdomain enumeration for %s...\n", domain)
	}

	var allSubdomains []SubdomainResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Channel for collecting results
	subdomainChan := make(chan []SubdomainResult, 10)
	done := make(chan bool)

	// Collect results from all sources
	go func() {
		for subs := range subdomainChan {
			mu.Lock()
			allSubdomains = append(allSubdomains, subs...)
			mu.Unlock()
		}
		done <- true
	}()

	// Certificate Transparency (passive)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if e.config.Verbose {
			fmt.Println(" 📜 Checking Certificate Transparency logs...")
		}
		subs, err := e.getCTSubdomains(domain)
		if err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] CT lookup failed: %v\n", err)
		} else if e.config.Debug {
			fmt.Printf(" [DEBUG] CT found %d subdomains\n", len(subs))
		}
		subdomainChan <- subs
	}()

	// Amass enumeration (if available)
	if e.tools.IsToolAvailable("amass") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" 🔬 Running Amass enumeration...")
			}
			subs, err := e.runAmassEnum(domain)
			if err != nil && e.config.Debug {
				fmt.Printf(" [DEBUG] Amass failed: %v\n", err)
			} else if e.config.Debug {
				fmt.Printf(" [DEBUG] Amass found %d subdomains\n", len(subs))
			}
			subdomainChan <- subs
		}()
	}

	// Subfinder enumeration (if available)
	if e.tools.IsToolAvailable("subfinder") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" 🔍 Running Subfinder enumeration...")
			}
			subs, err := e.runSubfinderEnum(domain)
			if err != nil && e.config.Debug {
				fmt.Printf(" [DEBUG] Subfinder failed: %v\n", err)
			} else if e.config.Debug {
				fmt.Printf(" [DEBUG] Subfinder found %d subdomains\n", len(subs))
			}
			subdomainChan <- subs
		}()
	}

	// Assetfinder enumeration (if available)
	if e.tools.IsToolAvailable("assetfinder") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" 🎯 Running Assetfinder enumeration...")
			}
			subs, err := e.runAssetfinderEnum(domain)
			if err != nil && e.config.Debug {
				fmt.Printf(" [DEBUG] Assetfinder failed: %v\n", err)
			} else if e.config.Debug {
				fmt.Printf(" [DEBUG] Assetfinder found %d subdomains\n", len(subs))
			}
			subdomainChan <- subs
		}()
	}

	// DNS brute force with custom wordlist
	wg.Add(1)
	go func() {
		defer wg.Done()
		if e.config.Verbose {
			fmt.Println(" 🔨 Running advanced DNS brute force...")
		}
		subs, err := e.runAdvancedDNSBruteForce(domain)
		if err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] DNS brute force failed: %v\n", err)
		} else if e.config.Debug {
			fmt.Printf(" [DEBUG] DNS brute force found %d subdomains\n", len(subs))
		}
		subdomainChan <- subs
	}()

	// Google dorking for subdomains
	if e.config.DeepScan {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.config.Verbose {
				fmt.Println(" 🔍 Performing Google dorking...")
			}
			subs, err := e.googleDorkSubdomains(domain)
			if err != nil && e.config.Debug {
				fmt.Printf(" [DEBUG] Google dorking failed: %v\n", err)
			} else if e.config.Debug {
				fmt.Printf(" [DEBUG] Google dorking found %d subdomains\n", len(subs))
			}
			subdomainChan <- subs
		}()
	}

	// Wait for all enumeration to complete
	wg.Wait()
	close(subdomainChan)
	<-done

	if e.config.Debug {
		fmt.Printf(" [DEBUG] Total subdomains before deduplication: %d\n", len(allSubdomains))
	}

	// Deduplicate and validate subdomains
	uniqueSubdomains := e.deduplicateSubdomains(allSubdomains)

	if e.config.Debug {
		fmt.Printf(" [DEBUG] After deduplication: %d subdomains\n", len(uniqueSubdomains))
	}

	// Validate and enrich subdomain information
	enrichedSubdomains := e.enrichSubdomainInfo(uniqueSubdomains)

	// Limit results if configured
	if e.config.MaxSubdomains > 0 && len(enrichedSubdomains) > e.config.MaxSubdomains {
		enrichedSubdomains = enrichedSubdomains[:e.config.MaxSubdomains]
	}

	e.results.Subdomains = enrichedSubdomains

	if e.config.Verbose {
		aliveCount := 0
		for _, sub := range enrichedSubdomains {
			if sub.IsAlive {
				aliveCount++
			}
		}
		fmt.Printf(" ✅ Found %d subdomains (%d alive, %d total)\n", aliveCount, len(enrichedSubdomains), len(allSubdomains))

		if e.config.Debug && len(enrichedSubdomains) > 0 {
			fmt.Println(" 📋 Top alive subdomains:")
			count := 0
			for _, sub := range enrichedSubdomains {
				if sub.IsAlive && count < 10 {
					fmt.Printf("   • %s [%d] - %s\n", sub.Subdomain, sub.StatusCode, sub.Title)
					count++
				}
			}
		}
	}

	return nil
}

func (e *EnhancedEngine) getCTSubdomains(domain string) ([]SubdomainResult, error) {
	client := &http.Client{Timeout: time.Duration(e.config.Timeout) * time.Second}
	url := fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", domain)

	if e.config.Debug {
		fmt.Printf(" [DEBUG] Querying CT logs: %s\n", url)
	}

	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("CT API returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if e.config.Debug {
		fmt.Printf(" [DEBUG] CT API response length: %d bytes\n", len(body))
	}

	var entries []struct {
		NameValue string `json:"name_value"`
	}

	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}

	var subdomains []SubdomainResult
	seen := make(map[string]bool)

	for _, entry := range entries {
		names := strings.Split(entry.NameValue, "\n")
		for _, name := range names {
			name = strings.TrimSpace(strings.ToLower(name))
			// Remove wildcard prefix
			name = strings.TrimPrefix(name, "*.")
			if name != "" && strings.HasSuffix(name, domain) && !seen[name] && name != domain {
				seen[name] = true
				subdomains = append(subdomains, SubdomainResult{
					Subdomain: name,
					Source:    "crt.sh",
					Timestamp: time.Now(),
				})
			}
		}
	}

	return subdomains, nil
}

func (e *EnhancedEngine) runAmassEnum(domain string) ([]SubdomainResult, error) {
	timeout := time.Duration(e.config.Timeout*5) * time.Second
	outputFile := fmt.Sprintf("/tmp/amass_%s_%d.txt", domain, time.Now().Unix())

	args := []string{
		"enum",
		"-d", domain,
		"-o", outputFile,
		"-timeout", fmt.Sprintf("%d", e.config.Timeout),
	}

	if e.config.Aggressive {
		args = append(args, "-brute")
	}

	if !e.config.Verbose {
		args = append(args, "-silent")
	}

	_, err := e.tools.ExecuteCommand("amass", args, timeout)
	if err != nil {
		return nil, err
	}

	return e.parseSubdomainFile(outputFile, "amass")
}

func (e *EnhancedEngine) runSubfinderEnum(domain string) ([]SubdomainResult, error) {
	timeout := time.Duration(e.config.Timeout*3) * time.Second
	args := []string{
		"-d", domain,
		"-all",
		"-silent",
	}

	output, err := e.tools.ExecuteCommand("subfinder", args, timeout)
	if err != nil {
		return nil, err
	}

	var subdomains []SubdomainResult
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && strings.Contains(line, domain) {
			subdomains = append(subdomains, SubdomainResult{
				Subdomain: line,
				Source:    "subfinder",
				Timestamp: time.Now(),
			})
		}
	}

	return subdomains, nil
}

func (e *EnhancedEngine) runAssetfinderEnum(domain string) ([]SubdomainResult, error) {
	timeout := time.Duration(e.config.Timeout*2) * time.Second
	args := []string{
		"--subs-only",
		domain,
	}

	output, err := e.tools.ExecuteCommand("assetfinder", args, timeout)
	if err != nil {
		return nil, err
	}

	var subdomains []SubdomainResult
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			subdomains = append(subdomains, SubdomainResult{
				Subdomain: line,
				Source:    "assetfinder",
				Timestamp: time.Now(),
			})
		}
	}

	return subdomains, nil
}

func (e *EnhancedEngine) runAdvancedDNSBruteForce(domain string) ([]SubdomainResult, error) {
	// Use a comprehensive wordlist
	wordlist := e.getSubdomainWordlist()
	var subdomains []SubdomainResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	semaphore := make(chan struct{}, e.config.Threads)
	subChan := make(chan SubdomainResult, len(wordlist))

	for _, word := range wordlist {
		wg.Add(1)
		go func(w string) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			subdomain := fmt.Sprintf("%s.%s", w, domain)
			if e.resolveDNS(subdomain) {
				subChan <- SubdomainResult{
					Subdomain: subdomain,
					Source:    "dns_bruteforce",
					Timestamp: time.Now(),
				}
			}
		}(word)
	}

	go func() {
		wg.Wait()
		close(subChan)
	}()

	for sub := range subChan {
		mu.Lock()
		subdomains = append(subdomains, sub)
		mu.Unlock()
	}

	return subdomains, nil
}

func (e *EnhancedEngine) googleDorkSubdomains(domain string) ([]SubdomainResult, error) {
	// Google dorking queries for subdomains
	dorkQueries := []string{
		fmt.Sprintf("site:*.%s", domain),
		fmt.Sprintf("site:%s filetype:pdf", domain),
		fmt.Sprintf("site:%s -www", domain),
	}

	var subdomains []SubdomainResult
	client := &http.Client{Timeout: time.Duration(e.config.Timeout) * time.Second}

	for _, query := range dorkQueries {
		// Note: In production, you'd want to use Google's Custom Search API
		// This is a simplified example
		searchURL := fmt.Sprintf("https://www.google.com/search?q=%s", strings.ReplaceAll(query, " ", "+"))

		req, err := http.NewRequest("GET", searchURL, nil)
		if err != nil {
			continue
		}

		req.Header.Set("User-Agent", e.config.UserAgent)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}

		// Extract subdomains from Google results
		re := regexp.MustCompile(`https?://([a-zA-Z0-9.-]+\.)` + regexp.QuoteMeta(domain))
		matches := re.FindAllStringSubmatch(string(body), -1)

		for _, match := range matches {
			if len(match) > 1 {
				subdomain := strings.TrimSuffix(match[1], ".") + domain
				subdomains = append(subdomains, SubdomainResult{
					Subdomain: subdomain,
					Source:    "google_dork",
					Timestamp: time.Now(),
				})
			}
		}

		// Rate limiting for Google
		time.Sleep(2 * time.Second)
	}

	return subdomains, nil
}

func (e *EnhancedEngine) getSubdomainWordlist() []string {
	// If custom wordlist is specified, use it
	if e.config.WordlistPath != "" {
		if wordlist := e.loadWordlistFromFile(e.config.WordlistPath); len(wordlist) > 0 {
			return wordlist
		}
	}

	// Try to load from common wordlist locations
	commonPaths := []string{
		"./wordlists/subdomains.txt",
		"/usr/share/wordlists/dirb/common.txt",
		"./subdomains.txt",
	}

	for _, path := range commonPaths {
		if wordlist := e.loadWordlistFromFile(path); len(wordlist) > 0 {
			if e.config.Debug {
				fmt.Printf(" [DEBUG] Using wordlist: %s (%d words)\n", path, len(wordlist))
			}
			return wordlist
		}
	}

	// Default comprehensive wordlist
	return []string{
		"www", "mail", "ftp", "admin", "api", "blog", "shop", "test", "dev", "staging",
		"app", "mobile", "m", "secure", "portal", "login", "dashboard", "panel", "cpanel",
		"webmail", "email", "support", "help", "docs", "wiki", "forum", "news", "media",
		"assets", "static", "cdn", "img", "images", "download", "files", "uploads",
		"backup", "old", "new", "beta", "alpha", "demo", "sandbox", "git", "svn",
		"db", "database", "mysql", "sql", "redis", "mongo", "elastic", "search",
		"monitor", "status", "health", "metrics", "analytics", "stats", "log", "logs",
		"vpn", "proxy", "gateway", "firewall", "router", "switch", "server", "host",
		"cloud", "aws", "azure", "gcp", "docker", "k8s", "kubernetes", "jenkins",
		"gitlab", "github", "bitbucket", "ci", "cd", "deploy", "release", "build",
	}
}

func (e *EnhancedEngine) loadWordlistFromFile(filepath string) []string {
	file, err := os.Open(filepath)
	if err != nil {
		return []string{}
	}
	defer file.Close()

	var wordlist []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word != "" && !strings.HasPrefix(word, "#") {
			wordlist = append(wordlist, word)
		}
	}

	return wordlist
}

func (e *EnhancedEngine) parseSubdomainFile(filepath, source string) ([]SubdomainResult, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var subdomains []SubdomainResult
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			subdomains = append(subdomains, SubdomainResult{
				Subdomain: line,
				Source:    source,
				Timestamp: time.Now(),
			})
		}
	}

	// Clean up temp file
	os.Remove(filepath)
	return subdomains, nil
}

func (e *EnhancedEngine) deduplicateSubdomains(subdomains []SubdomainResult) []SubdomainResult {
	seen := make(map[string]*SubdomainResult)

	for _, sub := range subdomains {
		subdomain := strings.ToLower(sub.Subdomain)
		if existing, exists := seen[subdomain]; exists {
			// Keep the one with the most comprehensive source
			if e.getSourcePriority(sub.Source) > e.getSourcePriority(existing.Source) {
				seen[subdomain] = &sub
			}
		} else {
			seen[subdomain] = &sub
		}
	}

	var unique []SubdomainResult
	for _, sub := range seen {
		unique = append(unique, *sub)
	}

	return unique
}

func (e *EnhancedEngine) enrichSubdomainInfo(subdomains []SubdomainResult) []SubdomainResult {
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, 20) // Limit concurrent requests

	for i := range subdomains {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			sub := &subdomains[idx]

			// Resolve IP addresses
			if ips, err := net.LookupHost(sub.Subdomain); err == nil {
				sub.IPAddresses = ips
				sub.IsAlive = true

				// Get HTTP status and title
				if status, title := e.getHTTPInfo(sub.Subdomain); status > 0 {
					sub.StatusCode = status
					sub.Title = title
				}
			}
		}(i)
	}

	wg.Wait()
	return subdomains
}

func (e *EnhancedEngine) getHTTPInfo(subdomain string) (int, string) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, scheme := range []string{"https", "http"} {
		url := fmt.Sprintf("%s://%s", scheme, subdomain)
		resp, err := client.Get(url)
		if err != nil {
			continue
		}

		title := ""
		if resp.StatusCode == 200 {
			body, err := io.ReadAll(resp.Body)
			if err == nil {
				titleRegex := regexp.MustCompile(`<title[^>]*>([^<]+)</title>`)
				if matches := titleRegex.FindStringSubmatch(string(body)); len(matches) > 1 {
					title = strings.TrimSpace(matches[1])
					if len(title) > 100 {
						title = title[:100] + "..."
					}
				}
			}
		}

		resp.Body.Close()
		return resp.StatusCode, title
	}

	return 0, ""
}