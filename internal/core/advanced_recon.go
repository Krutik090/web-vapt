package core

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// runReconnaissance performs comprehensive reconnaissance
func (e *EnhancedEngine) runReconnaissance(ctx context.Context, domain string) error {
	if e.config.Verbose {
		fmt.Printf(" 🔍 Starting comprehensive reconnaissance for %s...\n", domain)
	}

	recon := &ReconResults{
		DNSRecords:     make(map[string][]string),
		EmailAddresses: []string{},
		SocialMedia:    []string{},
		Technologies:   []string{},
	}

	// WHOIS Information
	if e.config.Verbose {
		fmt.Println(" 📋 Gathering WHOIS information...")
	}

	whois, err := e.getWhoisInfo(domain)
	if err != nil && e.config.Debug {
		fmt.Printf(" [DEBUG] WHOIS lookup failed: %v\n", err)
	} else {
		recon.Whois = whois
		if e.config.Debug {
			fmt.Printf(" [DEBUG] WHOIS info length: %d characters\n", len(whois))
		}
	}

	// DNS Record Enumeration
	if e.config.Verbose {
		fmt.Println(" 🌐 Enumerating DNS records...")
	}

	dnsRecords, err := e.enumerateDNSRecords(domain)
	if err != nil && e.config.Debug {
		fmt.Printf(" [DEBUG] DNS enumeration failed: %v\n", err)
	} else {
		recon.DNSRecords = dnsRecords
		totalRecords := 0
		for _, records := range dnsRecords {
			totalRecords += len(records)
		}
		if e.config.Debug {
			fmt.Printf(" [DEBUG] Found %d total DNS records\n", totalRecords)
		}
	}

	// Email Harvesting using theHarvester
	if e.tools.IsToolAvailable("theHarvester") {
		if e.config.Verbose {
			fmt.Println(" 📧 Harvesting email addresses...")
		}

		emails, err := e.harvestEmails(domain)
		if err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] Email harvesting failed: %v\n", err)
		} else {
			recon.EmailAddresses = emails
			if e.config.Debug {
				fmt.Printf(" [DEBUG] Found %d email addresses\n", len(emails))
			}
		}
	}

	// Technology Detection using WhatWeb
	if e.tools.IsToolAvailable("whatweb") {
		if e.config.Verbose {
			fmt.Println(" 🔧 Detecting web technologies...")
		}

		techs, err := e.detectTechnologies(domain)
		if err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] Technology detection failed: %v\n", err)
		} else {
			recon.Technologies = techs
			if e.config.Debug {
				fmt.Printf(" [DEBUG] Found %d technologies\n", len(techs))
			}
		}
	}

	// Social Media Discovery
	if e.config.DeepScan {
		if e.config.Verbose {
			fmt.Println(" 📱 Discovering social media profiles...")
		}

		social, err := e.findSocialMediaProfiles(domain)
		if err != nil && e.config.Debug {
			fmt.Printf(" [DEBUG] Social media discovery failed: %v\n", err)
		} else {
			recon.SocialMedia = social
			if e.config.Debug {
				fmt.Printf(" [DEBUG] Found %d social media profiles\n", len(social))
			}
		}
	}

	e.results.ReconData = recon

	if e.config.Verbose {
		totalDNSRecords := 0
		for _, records := range recon.DNSRecords {
			totalDNSRecords += len(records)
		}
		fmt.Printf(" ✅ Reconnaissance completed: %d DNS records, %d emails, %d technologies\n",
			totalDNSRecords, len(recon.EmailAddresses), len(recon.Technologies))
	}

	return nil
}

func (e *EnhancedEngine) getWhoisInfo(domain string) (string, error) {
	timeout := time.Duration(e.config.Timeout) * time.Second
	output, err := e.tools.ExecuteCommand("whois", []string{domain}, timeout)
	if err != nil {
		return "", err
	}
	return output, nil
}

func (e *EnhancedEngine) enumerateDNSRecords(domain string) (map[string][]string, error) {
	records := make(map[string][]string)
	recordTypes := []string{"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV"}

	for _, recordType := range recordTypes {
		timeout := time.Duration(e.config.Timeout) * time.Second
		// Use dig command for DNS enumeration
		output, err := e.tools.ExecuteCommand("dig", []string{"+short", recordType, domain}, timeout)
		if err != nil {
			if e.config.Debug {
				fmt.Printf(" [DEBUG] DNS %s lookup failed: %v\n", recordType, err)
			}
			continue
		}

		lines := strings.Split(strings.TrimSpace(output), "\n")
		var validRecords []string
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, ";") {
				validRecords = append(validRecords, line)
			}
		}

		if len(validRecords) > 0 {
			records[recordType] = validRecords
		}
	}

	return records, nil
}

func (e *EnhancedEngine) harvestEmails(domain string) ([]string, error) {
	timeout := time.Duration(e.config.Timeout*3) * time.Second
	args := []string{
		"-d", domain,
		"-b", "all",
		"-l", "200",
	}

	output, err := e.tools.ExecuteCommand("theHarvester", args, timeout)
	if err != nil {
		return []string{}, err
	}

	// Extract emails using regex
	emailRegex := regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)
	matches := emailRegex.FindAllString(output, -1)

	// Deduplicate emails
	emailSet := make(map[string]bool)
	var emails []string
	for _, email := range matches {
		email = strings.ToLower(email)
		if !emailSet[email] && strings.Contains(email, domain) {
			emailSet[email] = true
			emails = append(emails, email)
		}
	}

	return emails, nil
}

func (e *EnhancedEngine) detectTechnologies(domain string) ([]string, error) {
	timeout := time.Duration(e.config.Timeout*2) * time.Second
	args := []string{
		"-v",
		"--color=never",
		domain,
	}

	output, err := e.tools.ExecuteCommand("whatweb", args, timeout)
	if err != nil {
		return []string{}, err
	}

	// Parse WhatWeb output
	var technologies []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, domain) {
			// Extract technologies from WhatWeb output
			if idx := strings.Index(line, "["); idx != -1 {
				techPart := line[idx:]
				// Simple parsing - extract items between [ ]
				re := regexp.MustCompile(`\[([^\]]+)\]`)
				matches := re.FindAllStringSubmatch(techPart, -1)
				for _, match := range matches {
					if len(match) > 1 {
						tech := strings.TrimSpace(match[1])
						if tech != "" && !strings.Contains(tech, "Country") {
							technologies = append(technologies, tech)
						}
					}
				}
			}
		}
	}

	return technologies, nil
}

func (e *EnhancedEngine) findSocialMediaProfiles(domain string) ([]string, error) {
	// Social media platforms to check
	platforms := map[string]string{
		"twitter":   "https://twitter.com/%s",
		"facebook":  "https://facebook.com/%s",
		"linkedin":  "https://linkedin.com/company/%s",
		"instagram": "https://instagram.com/%s",
		"youtube":   "https://youtube.com/c/%s",
		"github":    "https://github.com/%s",
	}

	var profiles []string
	companyName := strings.Split(domain, ".")[0] // Extract company name from domain

	for platform, urlTemplate := range platforms {
		profileURL := fmt.Sprintf(urlTemplate, companyName)
		
		if e.config.Debug {
			fmt.Printf(" [DEBUG] Checking social media platform: %s\n", platform)
		}

		// Use httpx to check if profile exists
		if e.tools.IsToolAvailable("httpx") {
			args := []string{
				"-silent",
				"-status-code",
				"-timeout", "10",
			}

			timeout := 15 * time.Second
			output, err := e.tools.ExecuteCommand("httpx", append(args, profileURL), timeout)
			if err == nil && (strings.Contains(output, "200") || strings.Contains(output, "301") || strings.Contains(output, "302")) {
				profiles = append(profiles, profileURL)
				if e.config.Debug {
					fmt.Printf(" [DEBUG] Found social media profile: %s\n", profileURL)
				}
			}
		}
	}

	return profiles, nil
}