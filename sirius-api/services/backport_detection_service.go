package services

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// BackportDetectionService handles detection of backported security patches
type BackportDetectionService struct {
	httpClient     *http.Client
	advisoryCache  map[string]*BackportAdvisory
	cacheMutex     sync.RWMutex
	cacheTTL       time.Duration
}

// BackportAdvisory represents a security advisory for backported patches
type BackportAdvisory struct {
	CVEID               string    `json:"cve_id"`
	Distribution        string    `json:"distribution"` // debian, ubuntu, rhel, centos, suse
	DistributionVersion string    `json:"distribution_version"`
	PackageName         string    `json:"package_name"`
	PatchedVersion      string    `json:"patched_version"`
	AdvisoryID          string    `json:"advisory_id"` // DSA-xxxx, RHSA-xxxx, USN-xxxx
	AdvisoryURL         string    `json:"advisory_url"`
	PublishedDate       time.Time `json:"published_date"`
	FetchedAt           time.Time `json:"fetched_at"`
}

// BackportCheckResult represents the result of a backport check
type BackportCheckResult struct {
	BackportDetected bool               `json:"backport_detected"`
	IsPatched        bool               `json:"is_patched"`
	Confidence       float64            `json:"confidence"`
	Distribution     string             `json:"distribution"`
	DistroVersion    string             `json:"distro_version"`
	DetectedVersion  string             `json:"detected_version"`
	PatchedVersion   string             `json:"patched_version,omitempty"`
	Advisory         *BackportAdvisory  `json:"advisory,omitempty"`
	Reasons          []string           `json:"reasons"`
	Recommendations  []string           `json:"recommendations"`
}

// VersionInfo represents parsed version information
type VersionInfo struct {
	BaseVersion     string `json:"base_version"`
	DistroSuffix    string `json:"distro_suffix"`
	Distribution    string `json:"distribution"`
	DistroVersion   string `json:"distro_version"`
	PatchLevel      string `json:"patch_level"`
	IsBackport      bool   `json:"is_backport"`
	FullVersion     string `json:"full_version"`
}

// NewBackportDetectionService creates a new backport detection service
func NewBackportDetectionService(cacheTTL time.Duration) *BackportDetectionService {
	return &BackportDetectionService{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		advisoryCache: make(map[string]*BackportAdvisory),
		cacheTTL:      cacheTTL,
	}
}

// CheckBackport checks if a vulnerability is patched via backport
func (s *BackportDetectionService) CheckBackport(cveID string, detectedVersion string, osInfo string) (*BackportCheckResult, error) {
	result := &BackportCheckResult{
		BackportDetected: false,
		IsPatched:        false,
		Confidence:       0.0,
		DetectedVersion:  detectedVersion,
		Reasons:          make([]string, 0),
		Recommendations:  make([]string, 0),
	}

	// Parse version to detect distribution indicators
	versionInfo := parseVersionForBackport(detectedVersion)

	// Also check OS info for distribution
	if osInfo != "" {
		distroFromOS := detectDistributionFromOS(osInfo)
		if distroFromOS != "" && versionInfo.Distribution == "" {
			versionInfo.Distribution = distroFromOS
		}
	}

	result.Distribution = versionInfo.Distribution
	result.DistroVersion = versionInfo.DistroVersion

	if versionInfo.IsBackport {
		result.BackportDetected = true
		result.Reasons = append(result.Reasons, fmt.Sprintf("Version string contains %s backport indicator", versionInfo.Distribution))
	}

	// If we detected a distribution, check for security advisories
	if versionInfo.Distribution != "" {
		advisory, err := s.lookupAdvisory(cveID, versionInfo.Distribution, versionInfo.DistroVersion)
		if err == nil && advisory != nil {
			result.Advisory = advisory
			result.PatchedVersion = advisory.PatchedVersion

			// Compare versions to see if patched
			if isVersionPatched(versionInfo, advisory.PatchedVersion) {
				result.IsPatched = true
				result.Confidence = 0.9
				result.Reasons = append(result.Reasons, fmt.Sprintf("Version %s is at or above patched version %s", detectedVersion, advisory.PatchedVersion))
			} else {
				result.Confidence = 0.7
				result.Reasons = append(result.Reasons, fmt.Sprintf("Version %s is below patched version %s", detectedVersion, advisory.PatchedVersion))
			}
		} else {
			result.Reasons = append(result.Reasons, "No security advisory found for this CVE/distribution combination")
			result.Recommendations = append(result.Recommendations, "Check distribution security tracker manually")
		}
	}

	// Generate recommendations
	if result.BackportDetected && !result.IsPatched {
		result.Recommendations = append(result.Recommendations,
			"Verify patch status using distribution's security tracker",
			"Consider the detected version may have security patches not reflected in version number")
	}

	if result.Distribution == "" {
		result.Recommendations = append(result.Recommendations,
			"Could not determine distribution - manual verification recommended")
	}

	return result, nil
}

// parseVersionForBackport parses a version string to detect backport indicators
func parseVersionForBackport(version string) *VersionInfo {
	info := &VersionInfo{
		FullVersion: version,
		IsBackport:  false,
	}

	// Debian patterns: 1.2.3+deb10u1, 1.2.3-1+deb11u2
	debianPattern := regexp.MustCompile(`^(.+?)(?:[-+])?(deb\d+)(u\d+)?`)
	if matches := debianPattern.FindStringSubmatch(version); matches != nil {
		info.BaseVersion = matches[1]
		info.Distribution = "debian"
		info.DistroSuffix = matches[2]
		if len(matches) > 3 {
			info.PatchLevel = matches[3]
		}
		info.IsBackport = true
		// Extract Debian version number
		debVerMatch := regexp.MustCompile(`deb(\d+)`).FindStringSubmatch(matches[2])
		if len(debVerMatch) > 1 {
			info.DistroVersion = mapDebianVersion(debVerMatch[1])
		}
		return info
	}

	// Ubuntu patterns: 1.2.3-0ubuntu1, 1.2.3ubuntu0.20.04.1
	ubuntuPattern := regexp.MustCompile(`^(.+?)[-.]?(ubuntu\d*\.?\d*\.?\d*)`)
	if matches := ubuntuPattern.FindStringSubmatch(version); matches != nil {
		info.BaseVersion = matches[1]
		info.Distribution = "ubuntu"
		info.DistroSuffix = matches[2]
		info.IsBackport = true
		// Try to extract Ubuntu version
		ubuntuVerMatch := regexp.MustCompile(`ubuntu.*?(\d+\.\d+)`).FindStringSubmatch(version)
		if len(ubuntuVerMatch) > 1 {
			info.DistroVersion = ubuntuVerMatch[1]
		}
		return info
	}

	// RHEL/CentOS patterns: 1.2.3-1.el7, 1.2.3-1.el8_4
	rhelPattern := regexp.MustCompile(`^(.+?)[-.]?(el\d+)(?:_\d+)?`)
	if matches := rhelPattern.FindStringSubmatch(version); matches != nil {
		info.BaseVersion = matches[1]
		info.Distribution = "rhel"
		info.DistroSuffix = matches[2]
		info.IsBackport = true
		// Extract RHEL version
		elVerMatch := regexp.MustCompile(`el(\d+)`).FindStringSubmatch(matches[2])
		if len(elVerMatch) > 1 {
			info.DistroVersion = elVerMatch[1]
		}
		return info
	}

	// SUSE patterns: 1.2.3-150400.3.11.1
	susePattern := regexp.MustCompile(`^(.+?)-(\d{6}\.\d+\.\d+\.\d+)`)
	if matches := susePattern.FindStringSubmatch(version); matches != nil {
		info.BaseVersion = matches[1]
		info.Distribution = "suse"
		info.DistroSuffix = matches[2]
		info.IsBackport = true
		// SUSE version is embedded in the number (15.4 = 150400)
		suseVerMatch := regexp.MustCompile(`^(\d{2})(\d{2})`).FindStringSubmatch(matches[2])
		if len(suseVerMatch) > 2 {
			major := strings.TrimLeft(suseVerMatch[1], "0")
			minor := strings.TrimLeft(suseVerMatch[2], "0")
			if minor == "" {
				minor = "0"
			}
			info.DistroVersion = fmt.Sprintf("%s.%s", major, minor)
		}
		return info
	}

	// Amazon Linux pattern: 1.2.3-1.amzn2
	amznPattern := regexp.MustCompile(`^(.+?)[-.]?(amzn\d*)`)
	if matches := amznPattern.FindStringSubmatch(version); matches != nil {
		info.BaseVersion = matches[1]
		info.Distribution = "amazon"
		info.DistroSuffix = matches[2]
		info.IsBackport = true
		amznVerMatch := regexp.MustCompile(`amzn(\d+)?`).FindStringSubmatch(matches[2])
		if len(amznVerMatch) > 1 && amznVerMatch[1] != "" {
			info.DistroVersion = amznVerMatch[1]
		} else {
			info.DistroVersion = "1"
		}
		return info
	}

	// No backport indicators found
	info.BaseVersion = version
	return info
}

// mapDebianVersion maps Debian version numbers to codenames
func mapDebianVersion(verNum string) string {
	mapping := map[string]string{
		"8":  "jessie",
		"9":  "stretch",
		"10": "buster",
		"11": "bullseye",
		"12": "bookworm",
		"13": "trixie",
	}
	if name, ok := mapping[verNum]; ok {
		return name
	}
	return verNum
}

// detectDistributionFromOS detects distribution from OS string
func detectDistributionFromOS(osInfo string) string {
	osLower := strings.ToLower(osInfo)

	patterns := map[string][]string{
		"debian":  {"debian"},
		"ubuntu":  {"ubuntu"},
		"rhel":    {"red hat", "rhel", "centos", "rocky", "alma"},
		"suse":    {"suse", "sles", "opensuse"},
		"amazon":  {"amazon linux", "amzn"},
		"fedora":  {"fedora"},
		"arch":    {"arch linux"},
	}

	for distro, keywords := range patterns {
		for _, kw := range keywords {
			if strings.Contains(osLower, kw) {
				return distro
			}
		}
	}

	return ""
}

// lookupAdvisory looks up a security advisory for a CVE
func (s *BackportDetectionService) lookupAdvisory(cveID, distribution, distroVersion string) (*BackportAdvisory, error) {
	cacheKey := fmt.Sprintf("%s:%s:%s", cveID, distribution, distroVersion)

	// Check cache
	s.cacheMutex.RLock()
	if cached, ok := s.advisoryCache[cacheKey]; ok {
		if time.Since(cached.FetchedAt) < s.cacheTTL {
			s.cacheMutex.RUnlock()
			return cached, nil
		}
	}
	s.cacheMutex.RUnlock()

	// Fetch from distribution security tracker
	var advisory *BackportAdvisory
	var err error

	switch distribution {
	case "debian":
		advisory, err = s.fetchDebianAdvisory(cveID, distroVersion)
	case "ubuntu":
		advisory, err = s.fetchUbuntuAdvisory(cveID, distroVersion)
	case "rhel":
		advisory, err = s.fetchRHELAdvisory(cveID, distroVersion)
	default:
		return nil, fmt.Errorf("unsupported distribution: %s", distribution)
	}

	if err != nil {
		return nil, err
	}

	// Cache the result
	if advisory != nil {
		advisory.FetchedAt = time.Now()
		s.cacheMutex.Lock()
		s.advisoryCache[cacheKey] = advisory
		s.cacheMutex.Unlock()
	}

	return advisory, nil
}

// fetchDebianAdvisory fetches Debian security advisory
func (s *BackportDetectionService) fetchDebianAdvisory(cveID, distroVersion string) (*BackportAdvisory, error) {
	// Debian Security Tracker API
	url := fmt.Sprintf("https://security-tracker.debian.org/tracker/%s", cveID)

	resp, err := s.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch Debian advisory: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Debian tracker returned status %d", resp.StatusCode)
	}

	// Parse HTML response to extract package versions
	// This is a simplified implementation - in production, you'd use proper HTML parsing
	// For now, return a placeholder that indicates the advisory exists
	return &BackportAdvisory{
		CVEID:        cveID,
		Distribution: "debian",
		DistributionVersion: distroVersion,
		AdvisoryURL:  url,
	}, nil
}

// fetchUbuntuAdvisory fetches Ubuntu security advisory
func (s *BackportDetectionService) fetchUbuntuAdvisory(cveID, distroVersion string) (*BackportAdvisory, error) {
	// Ubuntu CVE Tracker API
	url := fmt.Sprintf("https://ubuntu.com/security/%s", cveID)

	resp, err := s.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch Ubuntu advisory: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Ubuntu tracker returned status %d", resp.StatusCode)
	}

	return &BackportAdvisory{
		CVEID:        cveID,
		Distribution: "ubuntu",
		DistributionVersion: distroVersion,
		AdvisoryURL:  url,
	}, nil
}

// fetchRHELAdvisory fetches RHEL security advisory
func (s *BackportDetectionService) fetchRHELAdvisory(cveID, distroVersion string) (*BackportAdvisory, error) {
	// Red Hat Security API
	url := fmt.Sprintf("https://access.redhat.com/hydra/rest/securitydata/cve/%s.json", cveID)

	resp, err := s.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch RHEL advisory: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Red Hat API returned status %d", resp.StatusCode)
	}

	var data map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("failed to parse RHEL response: %w", err)
	}

	advisory := &BackportAdvisory{
		CVEID:        cveID,
		Distribution: "rhel",
		DistributionVersion: distroVersion,
		AdvisoryURL:  fmt.Sprintf("https://access.redhat.com/security/cve/%s", cveID),
	}

	// Extract advisory ID if available
	if details, ok := data["details"].([]interface{}); ok && len(details) > 0 {
		if detail, ok := details[0].(string); ok {
			advisory.AdvisoryID = detail
		}
	}

	return advisory, nil
}

// isVersionPatched compares detected version with patched version
func isVersionPatched(detected *VersionInfo, patchedVersion string) bool {
	if patchedVersion == "" {
		return false
	}

	// Simple comparison - in production, use proper version comparison
	detectedClean := strings.TrimSpace(detected.FullVersion)
	patchedClean := strings.TrimSpace(patchedVersion)

	// If versions are equal, it's patched
	if detectedClean == patchedClean {
		return true
	}

	// Try numeric comparison
	detectedParts := parseVersionParts(detectedClean)
	patchedParts := parseVersionParts(patchedClean)

	return compareVersionParts(detectedParts, patchedParts) >= 0
}

// parseVersionParts extracts numeric version parts
func parseVersionParts(version string) []int {
	re := regexp.MustCompile(`(\d+)`)
	matches := re.FindAllString(version, -1)

	parts := make([]int, len(matches))
	for i, m := range matches {
		var n int
		fmt.Sscanf(m, "%d", &n)
		parts[i] = n
	}
	return parts
}

// compareVersionParts compares two version part arrays
func compareVersionParts(a, b []int) int {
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

// GetDistributionSecurityURL returns the security tracker URL for a distribution
func GetDistributionSecurityURL(distribution, cveID string) string {
	urls := map[string]string{
		"debian":  fmt.Sprintf("https://security-tracker.debian.org/tracker/%s", cveID),
		"ubuntu":  fmt.Sprintf("https://ubuntu.com/security/%s", cveID),
		"rhel":    fmt.Sprintf("https://access.redhat.com/security/cve/%s", cveID),
		"centos":  fmt.Sprintf("https://access.redhat.com/security/cve/%s", cveID),
		"suse":    fmt.Sprintf("https://www.suse.com/security/cve/%s/", cveID),
		"amazon":  fmt.Sprintf("https://alas.aws.amazon.com/cve/html/%s.html", cveID),
		"fedora":  fmt.Sprintf("https://bodhi.fedoraproject.org/updates/?search=%s", cveID),
	}

	if url, ok := urls[strings.ToLower(distribution)]; ok {
		return url
	}
	return ""
}

// Global backport detection service instance
var globalBackportDetector *BackportDetectionService
var backportDetectorOnce sync.Once

// GetBackportDetectionService returns the global backport detection service
func GetBackportDetectionService() *BackportDetectionService {
	backportDetectorOnce.Do(func() {
		globalBackportDetector = NewBackportDetectionService(6 * time.Hour)
	})
	return globalBackportDetector
}

// LogBackportCheck logs backport check for debugging
func (s *BackportDetectionService) LogBackportCheck(cveID, version, os string, result *BackportCheckResult) {
	log.Printf("[BackportCheck] CVE=%s Version=%s OS=%s BackportDetected=%v IsPatched=%v Confidence=%.2f",
		cveID, version, os, result.BackportDetected, result.IsPatched, result.Confidence)
	for _, reason := range result.Reasons {
		log.Printf("[BackportCheck]   Reason: %s", reason)
	}
}
