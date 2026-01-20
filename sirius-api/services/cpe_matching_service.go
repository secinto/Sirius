package services

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// CPEMatchingService handles CPE-based vulnerability matching
type CPEMatchingService struct {
	nvdCache *NVDCacheService
}

// CPEMatchResult represents the result of a CPE match
type CPEMatchResult struct {
	Matched           bool                `json:"matched"`
	MatchedCriteria   []string            `json:"matched_criteria"`
	VersionInRange    bool                `json:"version_in_range"`
	MatchType         string              `json:"match_type"` // "exact", "range", "partial", "none"
	Confidence        float64             `json:"confidence"` // 0.0-1.0
	ConfidenceReasons []string            `json:"confidence_reasons"`
	DetectedVersion   string              `json:"detected_version"`
	VulnerableRange   *VersionRange       `json:"vulnerable_range,omitempty"`
	Details           []CPEMatchDetail    `json:"details"`
}

// VersionRange represents a version range from CPE
type VersionRange struct {
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
}

// CPEMatchDetail represents detailed match information
type CPEMatchDetail struct {
	CPECriteria    string `json:"cpe_criteria"`
	MatchedPart    string `json:"matched_part"`
	VersionMatched bool   `json:"version_matched"`
	Reason         string `json:"reason"`
}

// ParsedCPE represents a parsed CPE 2.3 string
type ParsedCPE struct {
	Part            string // a (application), o (OS), h (hardware)
	Vendor          string
	Product         string
	Version         string
	Update          string
	Edition         string
	Language        string
	SWEdition       string
	TargetSW        string
	TargetHW        string
	Other           string
	IsWildcard      bool
	VersionWildcard bool
}

// NewCPEMatchingService creates a new CPE matching service
func NewCPEMatchingService(nvdCache *NVDCacheService) *CPEMatchingService {
	return &CPEMatchingService{
		nvdCache: nvdCache,
	}
}

// MatchVulnerability checks if detected software matches CVE's CPE configurations
func (s *CPEMatchingService) MatchVulnerability(cveID string, detectedProduct string, detectedVersion string, detectedVendor string) (*CPEMatchResult, error) {
	result := &CPEMatchResult{
		Matched:         false,
		MatchType:       "none",
		Confidence:      0.0,
		DetectedVersion: detectedVersion,
	}

	// Get CVE data from cache
	cveData, err := s.nvdCache.GetCVE(cveID)
	if err != nil {
		return nil, fmt.Errorf("failed to get CVE data: %w", err)
	}

	if len(cveData.CPEConfigurations) == 0 {
		result.ConfidenceReasons = append(result.ConfidenceReasons, "No CPE configurations available for this CVE")
		result.Confidence = 0.3 // Low confidence without CPE data
		result.MatchType = "unknown"
		return result, nil
	}

	// Normalize inputs
	normalizedProduct := normalizeString(detectedProduct)
	normalizedVendor := normalizeString(detectedVendor)
	normalizedVersion := normalizeVersion(detectedVersion)

	// Check each CPE configuration
	for _, config := range cveData.CPEConfigurations {
		configMatch := s.evaluateConfiguration(config, normalizedProduct, normalizedVersion, normalizedVendor)
		if configMatch.Matched {
			result.Matched = true
			result.MatchedCriteria = append(result.MatchedCriteria, configMatch.MatchedCriteria...)
			result.Details = append(result.Details, configMatch.Details...)

			// Use the highest confidence from matches
			if configMatch.Confidence > result.Confidence {
				result.Confidence = configMatch.Confidence
				result.MatchType = configMatch.MatchType
				result.VersionInRange = configMatch.VersionInRange
				result.VulnerableRange = configMatch.VulnerableRange
				result.ConfidenceReasons = configMatch.ConfidenceReasons
			}
		}
	}

	// If no match found, set appropriate confidence
	if !result.Matched {
		result.Confidence = 0.0
		result.ConfidenceReasons = append(result.ConfidenceReasons, "No CPE criteria matched the detected software")
	}

	return result, nil
}

// evaluateConfiguration evaluates a single CPE configuration
func (s *CPEMatchingService) evaluateConfiguration(config CPEConfiguration, product, version, vendor string) *CPEMatchResult {
	result := &CPEMatchResult{
		Matched:    false,
		MatchType:  "none",
		Confidence: 0.0,
	}

	// Evaluate nodes based on operator
	nodeResults := make([]bool, len(config.Nodes))
	for i, node := range config.Nodes {
		nodeResult := s.evaluateNode(node, product, version, vendor, result)
		nodeResults[i] = nodeResult
	}

	// Apply configuration-level operator (AND/OR)
	switch strings.ToUpper(config.Operator) {
	case "AND":
		result.Matched = true
		for _, nodeResult := range nodeResults {
			if !nodeResult {
				result.Matched = false
				break
			}
		}
	case "OR", "":
		for _, nodeResult := range nodeResults {
			if nodeResult {
				result.Matched = true
				break
			}
		}
	}

	if config.Negate {
		result.Matched = !result.Matched
	}

	return result
}

// evaluateNode evaluates a single CPE node
func (s *CPEMatchingService) evaluateNode(node CPENode, product, version, vendor string, result *CPEMatchResult) bool {
	matchResults := make([]bool, 0)

	for _, cpeMatch := range node.CPEMatch {
		if !cpeMatch.Vulnerable {
			continue
		}

		matched, confidence, matchType, reasons := s.matchCPE(cpeMatch, product, version, vendor)
		matchResults = append(matchResults, matched)

		if matched {
			result.MatchedCriteria = append(result.MatchedCriteria, cpeMatch.Criteria)
			result.Details = append(result.Details, CPEMatchDetail{
				CPECriteria:    cpeMatch.Criteria,
				MatchedPart:    fmt.Sprintf("%s:%s", vendor, product),
				VersionMatched: true,
				Reason:         strings.Join(reasons, "; "),
			})

			if confidence > result.Confidence {
				result.Confidence = confidence
				result.MatchType = matchType
				result.ConfidenceReasons = reasons

				// Set version range if available
				if cpeMatch.VersionStartIncluding != "" || cpeMatch.VersionStartExcluding != "" ||
					cpeMatch.VersionEndIncluding != "" || cpeMatch.VersionEndExcluding != "" {
					result.VulnerableRange = &VersionRange{
						StartIncluding: cpeMatch.VersionStartIncluding,
						StartExcluding: cpeMatch.VersionStartExcluding,
						EndIncluding:   cpeMatch.VersionEndIncluding,
						EndExcluding:   cpeMatch.VersionEndExcluding,
					}
					result.VersionInRange = true
				}
			}
		}
	}

	// Apply node-level operator
	nodeMatch := false
	switch strings.ToUpper(node.Operator) {
	case "AND":
		nodeMatch = true
		for _, m := range matchResults {
			if !m {
				nodeMatch = false
				break
			}
		}
	case "OR", "":
		for _, m := range matchResults {
			if m {
				nodeMatch = true
				break
			}
		}
	}

	if node.Negate {
		nodeMatch = !nodeMatch
	}

	return nodeMatch
}

// matchCPE matches a single CPE criteria against detected software
func (s *CPEMatchingService) matchCPE(cpeMatch CPEMatch, product, version, vendor string) (bool, float64, string, []string) {
	parsedCPE := parseCPE23(cpeMatch.Criteria)
	if parsedCPE == nil {
		return false, 0.0, "none", []string{"Failed to parse CPE criteria"}
	}

	var reasons []string
	confidence := 0.0
	matchType := "none"

	// Check vendor match
	vendorMatched := matchCPEComponent(parsedCPE.Vendor, vendor)
	if !vendorMatched && parsedCPE.Vendor != "*" && parsedCPE.Vendor != "-" {
		return false, 0.0, "none", []string{"Vendor mismatch"}
	}
	if vendorMatched {
		confidence += 0.2
		reasons = append(reasons, "Vendor matched")
	}

	// Check product match
	productMatched := matchCPEComponent(parsedCPE.Product, product)
	if !productMatched && parsedCPE.Product != "*" && parsedCPE.Product != "-" {
		return false, 0.0, "none", []string{"Product mismatch"}
	}
	if productMatched {
		confidence += 0.3
		reasons = append(reasons, "Product matched")
	}

	// Check version
	if version == "" {
		// No version to check
		confidence += 0.1
		matchType = "partial"
		reasons = append(reasons, "No version detected - assuming potential match")
		return true, confidence, matchType, reasons
	}

	// Version range matching
	versionMatched := false
	hasVersionRange := cpeMatch.VersionStartIncluding != "" || cpeMatch.VersionStartExcluding != "" ||
		cpeMatch.VersionEndIncluding != "" || cpeMatch.VersionEndExcluding != ""

	if hasVersionRange {
		// Range-based version matching
		inRange, rangeReason := isVersionInRange(version,
			cpeMatch.VersionStartIncluding, cpeMatch.VersionStartExcluding,
			cpeMatch.VersionEndIncluding, cpeMatch.VersionEndExcluding)
		versionMatched = inRange
		reasons = append(reasons, rangeReason)

		if versionMatched {
			confidence += 0.4
			matchType = "range"
		}
	} else if parsedCPE.Version == "*" || parsedCPE.VersionWildcard {
		// Wildcard version - all versions affected
		versionMatched = true
		confidence += 0.3
		matchType = "partial"
		reasons = append(reasons, "All versions affected (wildcard)")
	} else {
		// Exact version matching
		versionMatched = matchCPEComponent(parsedCPE.Version, version)
		if versionMatched {
			confidence += 0.5
			matchType = "exact"
			reasons = append(reasons, "Exact version match")
		}
	}

	if !versionMatched {
		return false, 0.0, "none", []string{"Version not in vulnerable range"}
	}

	// Cap confidence at 1.0
	if confidence > 1.0 {
		confidence = 1.0
	}

	return true, confidence, matchType, reasons
}

// parseCPE23 parses a CPE 2.3 formatted string
func parseCPE23(cpe string) *ParsedCPE {
	// CPE 2.3 format: cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
	if !strings.HasPrefix(cpe, "cpe:2.3:") {
		return nil
	}

	parts := strings.Split(cpe, ":")
	if len(parts) < 5 {
		return nil
	}

	parsed := &ParsedCPE{
		Part:       getPartOrWildcard(parts, 3),
		Vendor:     getPartOrWildcard(parts, 4),
		Product:    getPartOrWildcard(parts, 5),
		Version:    getPartOrWildcard(parts, 6),
		Update:     getPartOrWildcard(parts, 7),
		Edition:    getPartOrWildcard(parts, 8),
		Language:   getPartOrWildcard(parts, 9),
		SWEdition:  getPartOrWildcard(parts, 10),
		TargetSW:   getPartOrWildcard(parts, 11),
		TargetHW:   getPartOrWildcard(parts, 12),
		Other:      getPartOrWildcard(parts, 13),
	}

	parsed.IsWildcard = parsed.Version == "*"
	parsed.VersionWildcard = strings.Contains(parsed.Version, "*")

	return parsed
}

func getPartOrWildcard(parts []string, index int) string {
	if index < len(parts) {
		return parts[index]
	}
	return "*"
}

// matchCPEComponent matches a CPE component with detected value
func matchCPEComponent(cpeValue, detectedValue string) bool {
	if cpeValue == "*" || cpeValue == "-" {
		return true
	}

	cpeValue = normalizeString(cpeValue)
	detectedValue = normalizeString(detectedValue)

	// Exact match
	if cpeValue == detectedValue {
		return true
	}

	// Wildcard matching
	if strings.Contains(cpeValue, "*") {
		pattern := "^" + strings.ReplaceAll(regexp.QuoteMeta(cpeValue), "\\*", ".*") + "$"
		matched, _ := regexp.MatchString(pattern, detectedValue)
		return matched
	}

	// Fuzzy matching for common variations
	// e.g., "apache" matches "apache_http_server", "httpd" might match apache
	if strings.Contains(detectedValue, cpeValue) || strings.Contains(cpeValue, detectedValue) {
		return true
	}

	return false
}

// isVersionInRange checks if a version is within the specified range
func isVersionInRange(version, startIncl, startExcl, endIncl, endExcl string) (bool, string) {
	// Parse versions for comparison
	v := parseVersionComponents(version)

	// Check start boundary
	if startIncl != "" {
		start := parseVersionComponents(startIncl)
		cmp := compareVersions(v, start)
		if cmp < 0 {
			return false, fmt.Sprintf("Version %s is below minimum %s", version, startIncl)
		}
	}
	if startExcl != "" {
		start := parseVersionComponents(startExcl)
		cmp := compareVersions(v, start)
		if cmp <= 0 {
			return false, fmt.Sprintf("Version %s is at or below excluded minimum %s", version, startExcl)
		}
	}

	// Check end boundary
	if endIncl != "" {
		end := parseVersionComponents(endIncl)
		cmp := compareVersions(v, end)
		if cmp > 0 {
			return false, fmt.Sprintf("Version %s is above maximum %s", version, endIncl)
		}
	}
	if endExcl != "" {
		end := parseVersionComponents(endExcl)
		cmp := compareVersions(v, end)
		if cmp >= 0 {
			return false, fmt.Sprintf("Version %s is at or above excluded maximum %s", version, endExcl)
		}
	}

	rangeStr := formatVersionRange(startIncl, startExcl, endIncl, endExcl)
	return true, fmt.Sprintf("Version %s is within vulnerable range %s", version, rangeStr)
}

// parseVersionComponents parses a version string into comparable components
func parseVersionComponents(version string) []int {
	// Remove common prefixes
	version = strings.TrimPrefix(version, "v")
	version = strings.TrimPrefix(version, "V")

	// Split by common delimiters
	re := regexp.MustCompile(`[.\-_]`)
	parts := re.Split(version, -1)

	components := make([]int, 0, len(parts))
	for _, part := range parts {
		// Extract numeric portion
		numStr := regexp.MustCompile(`^\d+`).FindString(part)
		if numStr != "" {
			num, _ := strconv.Atoi(numStr)
			components = append(components, num)
		}
	}

	return components
}

// compareVersions compares two version component arrays
// Returns: -1 if a < b, 0 if a == b, 1 if a > b
func compareVersions(a, b []int) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}

	for i := 0; i < maxLen; i++ {
		aVal := 0
		bVal := 0
		if i < len(a) {
			aVal = a[i]
		}
		if i < len(b) {
			bVal = b[i]
		}

		if aVal < bVal {
			return -1
		}
		if aVal > bVal {
			return 1
		}
	}

	return 0
}

// formatVersionRange formats a version range for display
func formatVersionRange(startIncl, startExcl, endIncl, endExcl string) string {
	var parts []string

	if startIncl != "" {
		parts = append(parts, fmt.Sprintf(">= %s", startIncl))
	}
	if startExcl != "" {
		parts = append(parts, fmt.Sprintf("> %s", startExcl))
	}
	if endIncl != "" {
		parts = append(parts, fmt.Sprintf("<= %s", endIncl))
	}
	if endExcl != "" {
		parts = append(parts, fmt.Sprintf("< %s", endExcl))
	}

	if len(parts) == 0 {
		return "all versions"
	}

	return strings.Join(parts, " AND ")
}

// normalizeString normalizes a string for comparison
func normalizeString(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	s = strings.TrimSpace(s)
	return s
}

// normalizeVersion normalizes a version string
func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

// Global CPE matching service instance
var globalCPEMatcher *CPEMatchingService

// GetCPEMatchingService returns the global CPE matching service
func GetCPEMatchingService() *CPEMatchingService {
	if globalCPEMatcher == nil {
		globalCPEMatcher = NewCPEMatchingService(GetNVDCacheService())
	}
	return globalCPEMatcher
}
