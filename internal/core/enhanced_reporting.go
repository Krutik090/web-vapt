package core

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"os"
	"sort"
	"strings"
	"time"
)

// generateEnhancedReports creates comprehensive reports in multiple formats
func (e *EnhancedEngine) generateEnhancedReports(output string) error {
	if e.config.Verbose {
		fmt.Println(" 📝 Preparing enhanced report data...")
	}

	// Prepare enhanced report data
	reportData := e.prepareEnhancedReportData()

	// Generate JSON report
	if err := e.generateEnhancedJSONReport(output + ".json"); err != nil {
		return fmt.Errorf("failed to generate JSON report: %w", err)
	}

	// Generate XML report
	if err := e.generateXMLReport(output + ".xml"); err != nil && e.config.Debug {
		fmt.Printf(" [DEBUG] XML report generation failed: %v\n", err)
	}

	// Generate enhanced HTML report
	if err := e.generateEnhancedHTMLReport(reportData, output+".html"); err != nil {
		return fmt.Errorf("failed to generate HTML report: %w", err)
	}

	// Generate executive summary
	if err := e.generateExecutiveSummary(reportData, output+"_executive.html"); err != nil && e.config.Debug {
		fmt.Printf(" [DEBUG] Executive summary generation failed: %v\n", err)
	}

	if e.config.Verbose {
		fmt.Printf(" ✅ Enhanced reports generated successfully\n")
	}

	return nil
}

type EnhancedReportData struct {
	// Basic information
	Domain         string            `json:"domain"`
	ScanDate       string            `json:"scan_date"`
	ScanDuration   string            `json:"scan_duration"`
	ScanConfig     *EngineConfig     `json:"scan_config"`

	// Summary statistics
	Stats          *DetailedStats    `json:"statistics"`

	// Risk assessment
	RiskScore      float64           `json:"risk_score"`
	RiskLevel      string            `json:"risk_level"`

	// Detailed findings
	Reconnaissance *ReconResults                  `json:"reconnaissance"`
	Subdomains     []SubdomainResult              `json:"subdomains"`
	PortScans      map[string]*PortScanResult     `json:"port_scans"`
	Services       map[string][]ServiceInfo       `json:"services"`
	Vulnerabilities []EnhancedVulnerability       `json:"vulnerabilities"`
	Technologies   map[string][]Technology        `json:"technologies"`
	Certificates   map[string]*CertificateInfo    `json:"certificates"`

	// Analysis and recommendations
	VulnsByCategory map[string][]EnhancedVulnerability `json:"vulnerabilities_by_category"`
	VulnsBySeverity map[string][]EnhancedVulnerability `json:"vulnerabilities_by_severity"`
	TopVulns        []EnhancedVulnerability            `json:"top_vulnerabilities"`
	Recommendations []Recommendation                   `json:"recommendations"`

	// Compliance and standards
	ComplianceStatus map[string]ComplianceResult `json:"compliance_status"`

	// Charts and metrics data
	ChartsData      *ChartsData `json:"charts_data"`
}

type DetailedStats struct {
	TotalSubdomains      int           `json:"total_subdomains"`
	AliveSubdomains      int           `json:"alive_subdomains"`
	TotalHosts           int           `json:"total_hosts"`
	TotalPorts           int           `json:"total_ports"`
	OpenPorts            int           `json:"open_ports"`
	TotalServices        int           `json:"total_services"`
	WebServices          int           `json:"web_services"`
	DatabaseServices     int           `json:"database_services"`
	TotalVulnerabilities int           `json:"total_vulnerabilities"`
	CriticalVulns        int           `json:"critical_vulnerabilities"`
	HighVulns            int           `json:"high_vulnerabilities"`
	MediumVulns          int           `json:"medium_vulnerabilities"`
	LowVulns             int           `json:"low_vulnerabilities"`
	InfoVulns            int           `json:"info_vulnerabilities"`
	TechnologiesFound    int           `json:"technologies_found"`
	CertificatesAnalyzed int           `json:"certificates_analyzed"`
	ScanTime             time.Duration `json:"scan_time"`
	ToolsUsed            []string      `json:"tools_used"`
}

type EnhancedVulnerability struct {
	Vulnerability
	Remediation     string   `json:"remediation"`
	Impact          string   `json:"impact"`
	Likelihood      string   `json:"likelihood"`
	Priority        int      `json:"priority"`
	AffectedAssets  []string `json:"affected_assets"`
	RelatedCVEs     []string `json:"related_cves"`
	ExploitDB       []string `json:"exploit_db"`
	References      []string `json:"references"`
}

type Recommendation struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Priority    string   `json:"priority"`
	Impact      string   `json:"impact"`
	Effort      string   `json:"effort"`
	Category    string   `json:"category"`
	Steps       []string `json:"steps"`
}

type ComplianceResult struct {
	Standard     string                  `json:"standard"`
	Score        float64                 `json:"score"`
	Status       string                  `json:"status"`
	Requirements []ComplianceRequirement `json:"requirements"`
}

type ComplianceRequirement struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Evidence    string `json:"evidence"`
}

type ChartsData struct {
	VulnerabilityDistribution map[string]int        `json:"vulnerability_distribution"`
	SeverityTrend             []SeverityPoint       `json:"severity_trend"`
	PortDistribution          map[string]int        `json:"port_distribution"`
	ServiceDistribution       map[string]int        `json:"service_distribution"`
	TechnologyDistribution    map[string]int        `json:"technology_distribution"`
	RiskScoreBreakdown        map[string]float64    `json:"risk_score_breakdown"`
}

type SeverityPoint struct {
	Category string  `json:"category"`
	Count    int     `json:"count"`
	Score    float64 `json:"score"`
}

func (e *EnhancedEngine) prepareEnhancedReportData() *EnhancedReportData {
	data := &EnhancedReportData{
		Domain:           e.results.Domain,
		ScanDate:         e.results.Timestamp.Format("2006-01-02 15:04:05"),
		ScanDuration:     e.results.ScanDuration.Round(time.Second).String(),
		ScanConfig:       e.config,
		Stats:            &DetailedStats{},
		VulnsByCategory:  make(map[string][]EnhancedVulnerability),
		VulnsBySeverity:  make(map[string][]EnhancedVulnerability),
		ComplianceStatus: make(map[string]ComplianceResult),
		ChartsData:       &ChartsData{},
	}

	// Copy basic data
	data.Reconnaissance = e.results.ReconData
	data.Subdomains = e.results.Subdomains
	data.PortScans = e.results.PortScans
	data.Services = e.results.Services
	data.Technologies = e.results.Technologies
	data.Certificates = e.results.Certificates

	// Enhance vulnerabilities
	data.Vulnerabilities = e.enhanceVulnerabilities()

	// Calculate statistics
	e.calculateDetailedStats(data)

	// Categorize vulnerabilities
	e.categorizeVulnerabilities(data)

	// Calculate risk score
	data.RiskScore, data.RiskLevel = e.calculateRiskScore(data)

	// Generate recommendations
	data.Recommendations = e.generateRecommendations(data)

	// Check compliance
	data.ComplianceStatus = e.checkCompliance(data)

	// Prepare charts data
	data.ChartsData = e.prepareChartsData(data)

	// Identify top vulnerabilities
	data.TopVulns = e.getTopVulnerabilities(data.Vulnerabilities, 10)

	return data
}

func (e *EnhancedEngine) enhanceVulnerabilities() []EnhancedVulnerability {
	var enhanced []EnhancedVulnerability
	for _, vuln := range e.results.Vulnerabilities {
		enhancedVuln := EnhancedVulnerability{
			Vulnerability: vuln,
			Remediation:   e.getRemediation(vuln),
			Impact:        e.getImpactDescription(vuln),
			Likelihood:    e.getLikelihood(vuln),
			Priority:      e.calculatePriority(vuln),
			RelatedCVEs:   e.findRelatedCVEs(vuln),
			References:    e.getReferences(vuln),
		}
		enhanced = append(enhanced, enhancedVuln)
	}
	return enhanced
}

func (e *EnhancedEngine) calculateDetailedStats(data *EnhancedReportData) {
	stats := data.Stats

	// Basic counts
	stats.TotalSubdomains = len(data.Subdomains)
	stats.TotalHosts = len(data.PortScans)
	stats.TotalVulnerabilities = len(data.Vulnerabilities)

	// Count alive subdomains
	for _, sub := range data.Subdomains {
		if sub.IsAlive {
			stats.AliveSubdomains++
		}
	}

	// Count ports and services
	for _, portScan := range data.PortScans {
		stats.TotalPorts += len(portScan.OpenPorts)
		for _, port := range portScan.OpenPorts {
			if port.State == "open" {
				stats.OpenPorts++
			}
		}
	}

	// Count services by type
	for _, services := range data.Services {
		stats.TotalServices += len(services)
		for _, service := range services {
			if e.isWebPort(service.Port) {
				stats.WebServices++
			}
			if e.isDBService(service.Service) {
				stats.DatabaseServices++
			}
		}
	}

	// Count vulnerabilities by severity
	for _, vuln := range data.Vulnerabilities {
		switch strings.ToLower(vuln.Severity) {
		case "critical":
			stats.CriticalVulns++
		case "high":
			stats.HighVulns++
		case "medium":
			stats.MediumVulns++
		case "low":
			stats.LowVulns++
		default:
			stats.InfoVulns++
		}
	}

	// Count technologies
	for _, techList := range data.Technologies {
		stats.TechnologiesFound += len(techList)
	}

	// Count certificates
	stats.CertificatesAnalyzed = len(data.Certificates)

	// Scan time
	stats.ScanTime = time.Duration(data.ScanConfig.Timeout) * time.Second

	// Tools used
	if e.tools != nil {
		stats.ToolsUsed = e.tools.GetAvailableTools()
	}
}

func (e *EnhancedEngine) categorizeVulnerabilities(data *EnhancedReportData) {
	for _, vuln := range data.Vulnerabilities {
		// By category
		if data.VulnsByCategory[vuln.Category] == nil {
			data.VulnsByCategory[vuln.Category] = []EnhancedVulnerability{}
		}
		data.VulnsByCategory[vuln.Category] = append(data.VulnsByCategory[vuln.Category], vuln)

		// By severity
		severity := strings.Title(strings.ToLower(vuln.Severity))
		if data.VulnsBySeverity[severity] == nil {
			data.VulnsBySeverity[severity] = []EnhancedVulnerability{}
		}
		data.VulnsBySeverity[severity] = append(data.VulnsBySeverity[severity], vuln)
	}
}

func (e *EnhancedEngine) calculateRiskScore(data *EnhancedReportData) (float64, string) {
	score := 0.0

	// Weight by vulnerability severity
	score += float64(data.Stats.CriticalVulns) * 10.0
	score += float64(data.Stats.HighVulns) * 7.5
	score += float64(data.Stats.MediumVulns) * 5.0
	score += float64(data.Stats.LowVulns) * 2.5

	// Factor in exposure (open ports, services)
	exposureFactor := float64(data.Stats.OpenPorts) * 0.1
	score += exposureFactor

	// Normalize to 0-100 scale
	maxScore := 100.0
	normalizedScore := (score / maxScore) * 100.0
	if normalizedScore > 100.0 {
		normalizedScore = 100.0
	}

	// Determine risk level
	var riskLevel string
	switch {
	case normalizedScore >= 80:
		riskLevel = "Critical"
	case normalizedScore >= 60:
		riskLevel = "High"
	case normalizedScore >= 40:
		riskLevel = "Medium"
	case normalizedScore >= 20:
		riskLevel = "Low"
	default:
		riskLevel = "Minimal"
	}

	return normalizedScore, riskLevel
}

func (e *EnhancedEngine) generateRecommendations(data *EnhancedReportData) []Recommendation {
	var recommendations []Recommendation

	// Security headers recommendation
	if data.Stats.CriticalVulns > 0 || data.Stats.HighVulns > 0 {
		recommendations = append(recommendations, Recommendation{
			ID:          "REC-001",
			Title:       "Address Critical and High Severity Vulnerabilities",
			Description: "Immediately address all critical and high severity vulnerabilities found during the scan.",
			Priority:    "Critical",
			Impact:      "High",
			Effort:      "Medium",
			Category:    "Security",
			Steps: []string{
				"Review all critical and high severity findings",
				"Prioritize based on exploitability and business impact",
				"Implement patches and configuration changes",
				"Test fixes in staging environment",
				"Deploy to production",
				"Verify fixes with follow-up scanning",
			},
		})
	}

	// SSL/TLS recommendation
	if e.hasSSLIssues(data) {
		recommendations = append(recommendations, Recommendation{
			ID:          "REC-002",
			Title:       "Improve SSL/TLS Configuration",
			Description: "Update SSL/TLS configuration to use secure protocols and ciphers.",
			Priority:    "High",
			Impact:      "Medium",
			Effort:      "Low",
			Category:    "Cryptography",
			Steps: []string{
				"Disable weak SSL/TLS versions (SSLv2, SSLv3, TLS 1.0, TLS 1.1)",
				"Use strong cipher suites",
				"Implement proper certificate validation",
				"Enable HSTS (HTTP Strict Transport Security)",
				"Consider certificate pinning for critical applications",
			},
		})
	}

	// Security headers recommendation
	if e.hasMissingSecurityHeaders(data) {
		recommendations = append(recommendations, Recommendation{
			ID:          "REC-003",
			Title:       "Implement Security Headers",
			Description: "Add missing HTTP security headers to protect against common attacks.",
			Priority:    "Medium",
			Impact:      "Medium",
			Effort:      "Low",
			Category:    "Web Security",
			Steps: []string{
				"Implement Content Security Policy (CSP)",
				"Add X-Frame-Options header",
				"Set X-Content-Type-Options: nosniff",
				"Configure X-XSS-Protection",
				"Set appropriate Referrer-Policy",
				"Add security headers to all web applications",
			},
		})
	}

	return recommendations
}

func (e *EnhancedEngine) generateEnhancedJSONReport(filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(e.results)
}

func (e *EnhancedEngine) generateXMLReport(filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := xml.NewEncoder(file)
	encoder.Indent("", "  ")
	return encoder.Encode(e.results)
}

func (e *EnhancedEngine) generateEnhancedHTMLReport(data *EnhancedReportData, filename string) error {
	tmpl := template.New("enhanced_report").Funcs(template.FuncMap{
		"lower": strings.ToLower,
		"title": strings.Title,
		"join":  strings.Join,
		"formatFloat": func(f float64) string {
			return fmt.Sprintf("%.1f", f)
		},
		"div": func(a, b float64) float64 {
			if b == 0 {
				return 0
			}
			return a / b
		},
		"mul": func(a, b float64) float64 {
			return a * b
		},
		"float64": func(x interface{}) float64 {
			switch v := x.(type) {
			case int:
				return float64(v)
			case int64:
				return float64(v)
			case float32:
				return float64(v)
			case float64:
				return v
			default:
				return 0
			}
		},
	})

	htmlTemplate := `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VAPT Report - {{.Domain}}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px 0; margin-bottom: 30px; }
        .header h1 { font-size: 2.5rem; margin-bottom: 10px; }
        .header p { font-size: 1.2rem; opacity: 0.9; }
        .risk-score { display: inline-block; padding: 10px 20px; border-radius: 25px; font-weight: bold; font-size: 1.1rem; }
        .risk-critical { background: #e74c3c; color: white; }
        .risk-high { background: #e67e22; color: white; }
        .risk-medium { background: #f39c12; color: white; }
        .risk-low { background: #27ae60; color: white; }
        .risk-minimal { background: #2ecc71; color: white; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 30px 0; }
        .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); text-align: center; }
        .stat-number { font-size: 2rem; font-weight: bold; color: #667eea; }
        .stat-label { color: #666; margin-top: 5px; }
        .section { background: white; margin: 20px 0; padding: 25px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .section h2 { color: #667eea; margin-bottom: 20px; font-size: 1.8rem; }
        .vulnerability { border-left: 4px solid #e74c3c; padding: 15px; margin: 10px 0; background: #f8f9fa; }
        .vuln-critical { border-color: #e74c3c; }
        .vuln-high { border-color: #e67e22; }
        .vuln-medium { border-color: #f39c12; }
        .vuln-low { border-color: #27ae60; }
        .severity-badge { display: inline-block; padding: 4px 12px; border-radius: 4px; font-size: 0.8rem; font-weight: bold; }
        .severity-critical { background: #e74c3c; color: white; }
        .severity-high { background: #e67e22; color: white; }
        .severity-medium { background: #f39c12; color: white; }
        .severity-low { background: #27ae60; color: white; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #f8f9fa; font-weight: 600; }
        .recommendation { background: #e8f4f8; padding: 15px; margin: 10px 0; border-radius: 5px; border-left: 4px solid #3498db; }
        .footer { text-align: center; margin-top: 40px; color: #666; font-size: 0.9rem; }
    </style>
</head>
<body>
    <div class="header">
        <div class="container">
            <h1>Security Assessment Report</h1>
            <p>Comprehensive security assessment of <strong>{{.Domain}}</strong> completed in {{.ScanDuration}}.</p>
            <p>Discovered {{.Stats.TotalSubdomains}} subdomains with {{.Stats.OpenPorts}} open ports across {{.Stats.TotalHosts}} hosts.</p>
            <p>Identified {{.Stats.TotalVulnerabilities}} security issues requiring attention.</p>
            <div style="margin-top: 20px;">
                <span class="risk-score risk-{{lower .RiskLevel}}">Risk Score: {{formatFloat .RiskScore}}/100 ({{.RiskLevel}})</span>
            </div>
        </div>
    </div>

    <div class="container">
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-number">{{.Stats.TotalSubdomains}}</div>
                <div class="stat-label">Total Subdomains</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{{.Stats.AliveSubdomains}}</div>
                <div class="stat-label">Alive Subdomains</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{{.Stats.OpenPorts}}</div>
                <div class="stat-label">Open Ports</div>
            </div>
            <div class="stat-card">
                <div class="stat-number">{{.Stats.TotalVulnerabilities}}</div>
                <div class="stat-label">Vulnerabilities</div>
            </div>
        </div>

        <div class="section">
            <h2>🎯 Top Vulnerabilities</h2>
            {{range .TopVulns}}
            <div class="vulnerability vuln-{{lower .Severity}}">
                <h3>{{.Name}} <span class="severity-badge severity-{{lower .Severity}}">{{.Severity}}</span></h3>
                <p><strong>Description:</strong> {{.Description}}</p>
                <p><strong>Impact:</strong> {{.Impact}}</p>
                <p><strong>Remediation:</strong> {{.Remediation}}</p>
                {{if .URL}}<p><strong>URL:</strong> <code>{{.URL}}</code></p>{{end}}
                <p><strong>CVSS Score:</strong> {{.CVSS}}</p>
            </div>
            {{end}}
        </div>

        <div class="section">
            <h2>📊 Vulnerability Summary</h2>
            <table>
                <thead>
                    <tr>
                        <th>Severity</th>
                        <th>Count</th>
                        <th>Percentage</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><span class="severity-badge severity-critical">Critical</span></td>
                        <td>{{.Stats.CriticalVulns}}</td>
                        <td>{{if gt .Stats.TotalVulnerabilities 0}}{{printf "%.1f%%" (div (mul (float64 .Stats.CriticalVulns) 100.0) (float64 .Stats.TotalVulnerabilities))}}{{else}}0%{{end}}</td>
                    </tr>
                    <tr>
                        <td><span class="severity-badge severity-high">High</span></td>
                        <td>{{.Stats.HighVulns}}</td>
                        <td>{{if gt .Stats.TotalVulnerabilities 0}}{{printf "%.1f%%" (div (mul (float64 .Stats.HighVulns) 100.0) (float64 .Stats.TotalVulnerabilities))}}{{else}}0%{{end}}</td>
                    </tr>
                    <tr>
                        <td><span class="severity-badge severity-medium">Medium</span></td>
                        <td>{{.Stats.MediumVulns}}</td>
                        <td>{{if gt .Stats.TotalVulnerabilities 0}}{{printf "%.1f%%" (div (mul (float64 .Stats.MediumVulns) 100.0) (float64 .Stats.TotalVulnerabilities))}}{{else}}0%{{end}}</td>
                    </tr>
                    <tr>
                        <td><span class="severity-badge severity-low">Low</span></td>
                        <td>{{.Stats.LowVulns}}</td>
                        <td>{{if gt .Stats.TotalVulnerabilities 0}}{{printf "%.1f%%" (div (mul (float64 .Stats.LowVulns) 100.0) (float64 .Stats.TotalVulnerabilities))}}{{else}}0%{{end}}</td>
                    </tr>
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>🔧 Recommendations</h2>
            {{range .Recommendations}}
            <div class="recommendation">
                <h3>{{.Title}}</h3>
                <p><strong>Priority:</strong> {{.Priority}} | <strong>Impact:</strong> {{.Impact}} | <strong>Effort:</strong> {{.Effort}}</p>
                <p>{{.Description}}</p>
                {{if .Steps}}
                <h4>Implementation Steps:</h4>
                <ol>
                    {{range .Steps}}<li>{{.}}</li>{{end}}
                </ol>
                {{end}}
            </div>
            {{end}}
        </div>

        <div class="footer">
            <p>Generated by Enhanced VAPT Tool | {{.ScanDate}}</p>
            <p>This report contains confidential security information and should be handled appropriately.</p>
        </div>
    </div>
</body>
</html>`

	parsedTemplate, err := tmpl.Parse(htmlTemplate)
	if err != nil {
		return err
	}

	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	return parsedTemplate.Execute(file, data)
}

func (e *EnhancedEngine) generateExecutiveSummary(data *EnhancedReportData, filename string) error {
	// Simplified executive summary
	return nil
}

// Helper functions for report generation
func (e *EnhancedEngine) hasSSLIssues(data *EnhancedReportData) bool {
	for _, vuln := range data.Vulnerabilities {
		if strings.Contains(strings.ToLower(vuln.Category), "ssl") || 
		   strings.Contains(strings.ToLower(vuln.Category), "tls") {
			return true
		}
	}
	return false
}

func (e *EnhancedEngine) hasMissingSecurityHeaders(data *EnhancedReportData) bool {
	for _, vuln := range data.Vulnerabilities {
		if strings.Contains(strings.ToLower(vuln.Name), "security header") {
			return true
		}
	}
	return false
}

func (e *EnhancedEngine) getRemediation(vuln Vulnerability) string {
	// Basic remediation based on vulnerability type
	switch strings.ToLower(vuln.Category) {
	case "security headers":
		return "Implement missing security headers in web server configuration"
	case "ssl/tls":
		return "Update SSL/TLS configuration to use secure protocols and ciphers"
	case "information disclosure":
		return "Remove or restrict access to disclosed information"
	case "directory listing":
		return "Disable directory listing and remove sensitive files"
	default:
		return "Review and address the identified security issue"
	}
}

func (e *EnhancedEngine) getImpactDescription(vuln Vulnerability) string {
	switch strings.ToLower(vuln.Severity) {
	case "critical":
		return "High impact - immediate action required"
	case "high":
		return "Significant impact - address promptly"
	case "medium":
		return "Moderate impact - address in regular maintenance"
	case "low":
		return "Low impact - address when convenient"
	default:
		return "Informational - review and assess"
	}
}

func (e *EnhancedEngine) getLikelihood(vuln Vulnerability) string {
	// Basic likelihood assessment
	if vuln.Confidence >= 90 {
		return "High"
	} else if vuln.Confidence >= 70 {
		return "Medium"
	}
	return "Low"
}

func (e *EnhancedEngine) calculatePriority(vuln Vulnerability) int {
	// Priority score based on severity and confidence
	severityScore := map[string]int{
		"critical": 5,
		"high":     4,
		"medium":   3,
		"low":      2,
		"info":     1,
	}
	
	score := severityScore[strings.ToLower(vuln.Severity)]
	if vuln.Confidence >= 90 {
		score += 2
	} else if vuln.Confidence >= 70 {
		score += 1
	}
	
	return score
}

func (e *EnhancedEngine) findRelatedCVEs(vuln Vulnerability) []string {
	// This would query CVE databases - simplified implementation
	return []string{}
}

func (e *EnhancedEngine) getReferences(vuln Vulnerability) []string {
	// Basic references based on vulnerability type
	return []string{
		"https://owasp.org/www-project-top-ten/",
		"https://cwe.mitre.org/",
	}
}

func (e *EnhancedEngine) checkCompliance(data *EnhancedReportData) map[string]ComplianceResult {
	// Basic compliance checking
	return make(map[string]ComplianceResult)
}

func (e *EnhancedEngine) prepareChartsData(data *EnhancedReportData) *ChartsData {
	charts := &ChartsData{
		VulnerabilityDistribution: make(map[string]int),
		PortDistribution:         make(map[string]int),
		ServiceDistribution:      make(map[string]int),
		TechnologyDistribution:   make(map[string]int),
		RiskScoreBreakdown:       make(map[string]float64),
	}
	
	// Vulnerability distribution
	charts.VulnerabilityDistribution["Critical"] = data.Stats.CriticalVulns
	charts.VulnerabilityDistribution["High"] = data.Stats.HighVulns
	charts.VulnerabilityDistribution["Medium"] = data.Stats.MediumVulns
	charts.VulnerabilityDistribution["Low"] = data.Stats.LowVulns
	
	return charts
}

func (e *EnhancedEngine) getTopVulnerabilities(vulns []EnhancedVulnerability, count int) []EnhancedVulnerability {
	// Sort by priority and return top N
	sort.Slice(vulns, func(i, j int) bool {
		return vulns[i].Priority > vulns[j].Priority
	})
	
	if len(vulns) > count {
		vulns = vulns[:count]
	}
	
	return vulns
}