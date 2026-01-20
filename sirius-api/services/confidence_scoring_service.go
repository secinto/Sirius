package services

import (
	"regexp"
	"strings"
	"sync"
)

// ConfidenceScoringService calculates detection confidence for vulnerabilities
type ConfidenceScoringService struct {
	rules       []ConfidenceRule
	rulesMutex  sync.RWMutex
	cpeMatcher  *CPEMatchingService
}

// ConfidenceRule represents a rule for adjusting confidence scores
type ConfidenceRule struct {
	ID              string  `json:"id"`
	ServicePattern  string  `json:"service_pattern"`
	VersionPattern  string  `json:"version_pattern"`
	ConfidenceBoost float64 `json:"confidence_boost"` // Can be negative
	Reason          string  `json:"reason"`
	Priority        int     `json:"priority"`
	IsActive        bool    `json:"is_active"`
}

// DetectionContext provides context for confidence calculation
type DetectionContext struct {
	DetectedService    string            `json:"detected_service"`
	DetectedVersion    string            `json:"detected_version"`
	DetectedVendor     string            `json:"detected_vendor"`
	DetectedOS         string            `json:"detected_os"`
	DetectionMethod    string            `json:"detection_method"` // "banner", "probe", "fingerprint"
	BannerRaw          string            `json:"banner_raw"`
	VersionCertainty   string            `json:"version_certainty"` // "exact", "range", "guess"
	PortNumber         int               `json:"port_number"`
	Protocol           string            `json:"protocol"`
	AdditionalMetadata map[string]string `json:"additional_metadata"`
}

// ConfidenceResult represents the confidence calculation result
type ConfidenceResult struct {
	BaseConfidence     float64           `json:"base_confidence"`
	AdjustedConfidence float64           `json:"adjusted_confidence"`
	FinalConfidence    float64           `json:"final_confidence"`
	ConfidenceLevel    string            `json:"confidence_level"` // "very_low", "low", "medium", "high", "very_high"
	Factors            []ConfidenceFactor `json:"factors"`
	Recommendations    []string          `json:"recommendations"`
	VersionMatchType   string            `json:"version_match_type"`
	CPEMatchResult     *CPEMatchResult   `json:"cpe_match_result,omitempty"`
}

// ConfidenceFactor represents a factor that affects confidence
type ConfidenceFactor struct {
	Factor      string  `json:"factor"`
	Impact      float64 `json:"impact"` // Positive or negative
	Description string  `json:"description"`
}

// NewConfidenceScoringService creates a new confidence scoring service
func NewConfidenceScoringService(cpeMatcher *CPEMatchingService) *ConfidenceScoringService {
	service := &ConfidenceScoringService{
		cpeMatcher: cpeMatcher,
		rules:      getDefaultConfidenceRules(),
	}
	return service
}

// getDefaultConfidenceRules returns the default confidence rules
func getDefaultConfidenceRules() []ConfidenceRule {
	return []ConfidenceRule{
		// Positive rules - increase confidence
		{
			ID:              "exact_version",
			ServicePattern:  ".*",
			VersionPattern:  `^\d+\.\d+\.\d+$`,
			ConfidenceBoost: 0.2,
			Reason:          "Exact semantic version detected (X.Y.Z format)",
			Priority:        100,
			IsActive:        true,
		},
		{
			ID:              "full_version_with_patch",
			ServicePattern:  ".*",
			VersionPattern:  `^\d+\.\d+\.\d+[-_.]\d+$`,
			ConfidenceBoost: 0.25,
			Reason:          "Full version with patch level detected",
			Priority:        101,
			IsActive:        true,
		},
		{
			ID:              "apache_full_version",
			ServicePattern:  "(?i)apache|httpd",
			VersionPattern:  `^\d+\.\d+\.\d+$`,
			ConfidenceBoost: 0.15,
			Reason:          "Apache with full version number",
			Priority:        90,
			IsActive:        true,
		},
		{
			ID:              "nginx_full_version",
			ServicePattern:  "(?i)nginx",
			VersionPattern:  `^\d+\.\d+\.\d+$`,
			ConfidenceBoost: 0.15,
			Reason:          "Nginx with full version number",
			Priority:        90,
			IsActive:        true,
		},
		{
			ID:              "openssh_version",
			ServicePattern:  "(?i)openssh|ssh",
			VersionPattern:  `^\d+\.\d+p?\d*$`,
			ConfidenceBoost: 0.1,
			Reason:          "OpenSSH version format detected",
			Priority:        90,
			IsActive:        true,
		},

		// Negative rules - decrease confidence
		{
			ID:              "partial_version",
			ServicePattern:  ".*",
			VersionPattern:  `^\d+\.\d+$`,
			ConfidenceBoost: -0.1,
			Reason:          "Only major.minor version detected (missing patch level)",
			Priority:        80,
			IsActive:        true,
		},
		{
			ID:              "major_only",
			ServicePattern:  ".*",
			VersionPattern:  `^\d+$`,
			ConfidenceBoost: -0.3,
			Reason:          "Only major version detected",
			Priority:        80,
			IsActive:        true,
		},
		{
			ID:              "version_with_wildcard",
			ServicePattern:  ".*",
			VersionPattern:  `[*x]`,
			ConfidenceBoost: -0.4,
			Reason:          "Version contains wildcard",
			Priority:        90,
			IsActive:        true,
		},
		{
			ID:              "unknown_version",
			ServicePattern:  ".*",
			VersionPattern:  `^$`,
			ConfidenceBoost: -0.5,
			Reason:          "No version information available",
			Priority:        100,
			IsActive:        true,
		},
		{
			ID:              "debian_backport_indicator",
			ServicePattern:  ".*",
			VersionPattern:  `\+deb\d+u\d+`,
			ConfidenceBoost: -0.3,
			Reason:          "Debian backport version detected - may have security patches",
			Priority:        95,
			IsActive:        true,
		},
		{
			ID:              "ubuntu_backport_indicator",
			ServicePattern:  ".*",
			VersionPattern:  `ubuntu\d+`,
			ConfidenceBoost: -0.3,
			Reason:          "Ubuntu backport version detected - may have security patches",
			Priority:        95,
			IsActive:        true,
		},
		{
			ID:              "rhel_backport_indicator",
			ServicePattern:  ".*",
			VersionPattern:  `\.el\d+`,
			ConfidenceBoost: -0.3,
			Reason:          "RHEL/CentOS backport version detected - may have security patches",
			Priority:        95,
			IsActive:        true,
		},
	}
}

// CalculateConfidence calculates the confidence score for a vulnerability detection
func (s *ConfidenceScoringService) CalculateConfidence(cveID string, context DetectionContext) (*ConfidenceResult, error) {
	result := &ConfidenceResult{
		Factors:         make([]ConfidenceFactor, 0),
		Recommendations: make([]string, 0),
	}

	// Start with base confidence based on detection method
	baseConfidence := s.getBaseConfidence(context.DetectionMethod)
	result.BaseConfidence = baseConfidence
	result.AdjustedConfidence = baseConfidence

	// Factor 1: Detection method
	result.Factors = append(result.Factors, ConfidenceFactor{
		Factor:      "detection_method",
		Impact:      baseConfidence,
		Description: getDetectionMethodDescription(context.DetectionMethod),
	})

	// Factor 2: Version certainty
	versionFactor := s.getVersionCertaintyFactor(context.VersionCertainty)
	result.AdjustedConfidence += versionFactor.Impact
	result.Factors = append(result.Factors, versionFactor)

	// Factor 3: Apply custom rules
	s.rulesMutex.RLock()
	for _, rule := range s.rules {
		if !rule.IsActive {
			continue
		}

		serviceMatch, _ := regexp.MatchString(rule.ServicePattern, context.DetectedService)
		versionMatch, _ := regexp.MatchString(rule.VersionPattern, context.DetectedVersion)

		if serviceMatch && versionMatch {
			result.AdjustedConfidence += rule.ConfidenceBoost
			result.Factors = append(result.Factors, ConfidenceFactor{
				Factor:      rule.ID,
				Impact:      rule.ConfidenceBoost,
				Description: rule.Reason,
			})
		}
	}
	s.rulesMutex.RUnlock()

	// Factor 4: CPE matching (if available)
	if s.cpeMatcher != nil && cveID != "" {
		cpeResult, err := s.cpeMatcher.MatchVulnerability(
			cveID,
			context.DetectedService,
			context.DetectedVersion,
			context.DetectedVendor,
		)
		if err == nil {
			result.CPEMatchResult = cpeResult
			result.VersionMatchType = cpeResult.MatchType

			// Adjust confidence based on CPE match
			cpeImpact := s.getCPEMatchImpact(cpeResult)
			result.AdjustedConfidence += cpeImpact
			result.Factors = append(result.Factors, ConfidenceFactor{
				Factor:      "cpe_matching",
				Impact:      cpeImpact,
				Description: getCPEMatchDescription(cpeResult),
			})
		}
	}

	// Factor 5: Banner quality
	bannerFactor := s.getBannerQualityFactor(context.BannerRaw)
	if bannerFactor.Impact != 0 {
		result.AdjustedConfidence += bannerFactor.Impact
		result.Factors = append(result.Factors, bannerFactor)
	}

	// Calculate final confidence (clamped to 0.0-1.0)
	result.FinalConfidence = clampConfidence(result.AdjustedConfidence)
	result.ConfidenceLevel = getConfidenceLevel(result.FinalConfidence)

	// Generate recommendations
	result.Recommendations = s.generateRecommendations(result, context)

	return result, nil
}

// getBaseConfidence returns the base confidence for a detection method
func (s *ConfidenceScoringService) getBaseConfidence(method string) float64 {
	switch strings.ToLower(method) {
	case "active_probe", "exploit_check":
		return 0.9
	case "fingerprint":
		return 0.7
	case "banner", "passive_banner":
		return 0.5
	case "port_inference":
		return 0.2
	default:
		return 0.4
	}
}

// getVersionCertaintyFactor returns the confidence factor for version certainty
func (s *ConfidenceScoringService) getVersionCertaintyFactor(certainty string) ConfidenceFactor {
	switch strings.ToLower(certainty) {
	case "exact":
		return ConfidenceFactor{
			Factor:      "version_certainty",
			Impact:      0.2,
			Description: "Exact version detected with high certainty",
		}
	case "range":
		return ConfidenceFactor{
			Factor:      "version_certainty",
			Impact:      -0.1,
			Description: "Version detected as range (e.g., 2.x)",
		}
	case "guess", "inferred":
		return ConfidenceFactor{
			Factor:      "version_certainty",
			Impact:      -0.3,
			Description: "Version was guessed or inferred",
		}
	default:
		return ConfidenceFactor{
			Factor:      "version_certainty",
			Impact:      0.0,
			Description: "Unknown version certainty",
		}
	}
}

// getCPEMatchImpact returns the confidence impact of CPE matching
func (s *ConfidenceScoringService) getCPEMatchImpact(result *CPEMatchResult) float64 {
	if !result.Matched {
		return -0.3 // Reduce confidence if CPE doesn't match
	}

	switch result.MatchType {
	case "exact":
		return 0.3
	case "range":
		return 0.2
	case "partial":
		return 0.1
	default:
		return 0.0
	}
}

// getBannerQualityFactor assesses the quality of the banner
func (s *ConfidenceScoringService) getBannerQualityFactor(banner string) ConfidenceFactor {
	if banner == "" {
		return ConfidenceFactor{
			Factor:      "banner_quality",
			Impact:      -0.1,
			Description: "No banner information available",
		}
	}

	// Check for common indicators of detailed banners
	hasVersion := regexp.MustCompile(`\d+\.\d+`).MatchString(banner)
	hasProduct := regexp.MustCompile(`(?i)(apache|nginx|openssh|mysql|postgresql|iis|tomcat)`).MatchString(banner)
	isLong := len(banner) > 50

	quality := 0.0
	description := "Banner quality: "

	if hasVersion {
		quality += 0.05
		description += "contains version, "
	}
	if hasProduct {
		quality += 0.05
		description += "contains product name, "
	}
	if isLong {
		quality += 0.02
		description += "detailed "
	}

	if quality == 0 {
		return ConfidenceFactor{
			Factor:      "banner_quality",
			Impact:      -0.05,
			Description: "Banner lacks version/product information",
		}
	}

	return ConfidenceFactor{
		Factor:      "banner_quality",
		Impact:      quality,
		Description: strings.TrimSuffix(description, ", "),
	}
}

// generateRecommendations generates recommendations based on confidence result
func (s *ConfidenceScoringService) generateRecommendations(result *ConfidenceResult, context DetectionContext) []string {
	recommendations := make([]string, 0)

	if result.FinalConfidence < 0.5 {
		recommendations = append(recommendations, "Consider manual verification - confidence is low")
	}

	if result.VersionMatchType == "partial" || result.VersionMatchType == "" {
		recommendations = append(recommendations, "Perform active version probing for more accurate results")
	}

	if strings.Contains(context.DetectedVersion, "deb") ||
		strings.Contains(context.DetectedVersion, "ubuntu") ||
		strings.Contains(context.DetectedVersion, ".el") {
		recommendations = append(recommendations, "Check distribution-specific security advisories for backported patches")
	}

	if context.DetectionMethod == "banner" || context.DetectionMethod == "passive_banner" {
		recommendations = append(recommendations, "Banner can be spoofed - consider active verification if security-critical")
	}

	if result.CPEMatchResult != nil && !result.CPEMatchResult.Matched {
		recommendations = append(recommendations, "CPE match failed - vulnerability may not apply to this software configuration")
	}

	return recommendations
}

// clampConfidence clamps confidence to valid range
func clampConfidence(confidence float64) float64 {
	if confidence < 0.0 {
		return 0.0
	}
	if confidence > 1.0 {
		return 1.0
	}
	return confidence
}

// getConfidenceLevel returns a human-readable confidence level
func getConfidenceLevel(confidence float64) string {
	switch {
	case confidence >= 0.9:
		return "very_high"
	case confidence >= 0.7:
		return "high"
	case confidence >= 0.5:
		return "medium"
	case confidence >= 0.3:
		return "low"
	default:
		return "very_low"
	}
}

// getDetectionMethodDescription returns a description for the detection method
func getDetectionMethodDescription(method string) string {
	switch strings.ToLower(method) {
	case "active_probe":
		return "Active vulnerability probe performed"
	case "exploit_check":
		return "Exploit verification performed"
	case "fingerprint":
		return "Service fingerprinting used"
	case "banner", "passive_banner":
		return "Passive banner grabbing used"
	case "port_inference":
		return "Version inferred from port/protocol"
	default:
		return "Unknown detection method"
	}
}

// getCPEMatchDescription returns a description for CPE match result
func getCPEMatchDescription(result *CPEMatchResult) string {
	if !result.Matched {
		return "CPE criteria did not match detected software"
	}

	switch result.MatchType {
	case "exact":
		return "Exact CPE version match confirmed"
	case "range":
		return "Version confirmed within vulnerable range via CPE"
	case "partial":
		return "Partial CPE match - version may be affected"
	default:
		return "CPE match with unknown precision"
	}
}

// AddRule adds a custom confidence rule
func (s *ConfidenceScoringService) AddRule(rule ConfidenceRule) {
	s.rulesMutex.Lock()
	defer s.rulesMutex.Unlock()
	s.rules = append(s.rules, rule)
}

// GetRules returns all confidence rules
func (s *ConfidenceScoringService) GetRules() []ConfidenceRule {
	s.rulesMutex.RLock()
	defer s.rulesMutex.RUnlock()

	rules := make([]ConfidenceRule, len(s.rules))
	copy(rules, s.rules)
	return rules
}

// Global confidence scoring service instance
var globalConfidenceScorer *ConfidenceScoringService
var confidenceScorerOnce sync.Once

// GetConfidenceScoringService returns the global confidence scoring service
func GetConfidenceScoringService() *ConfidenceScoringService {
	confidenceScorerOnce.Do(func() {
		globalConfidenceScorer = NewConfidenceScoringService(GetCPEMatchingService())
	})
	return globalConfidenceScorer
}
