package services

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

// NVDCacheService handles local caching of NVD CVE data
type NVDCacheService struct {
	cache           map[string]*CachedCVE
	mutex           sync.RWMutex
	cacheTTL        time.Duration
	nvdAPIKey       string
	nvdBaseURL      string
	syncInterval    time.Duration
	lastSyncTime    time.Time
	httpClient      *http.Client
	onCacheUpdate   func(cveID string, data *CachedCVE)
}

// CachedCVE represents a cached CVE entry with metadata
type CachedCVE struct {
	CVEID             string                 `json:"cve_id"`
	RawData           map[string]interface{} `json:"raw_data"`
	Description       string                 `json:"description"`
	CVSSV2Score       float64                `json:"cvss_v2_score"`
	CVSSV2Vector      string                 `json:"cvss_v2_vector"`
	CVSSV31Score      float64                `json:"cvss_v31_score"`
	CVSSV31Vector     string                 `json:"cvss_v31_vector"`
	CVSSV40Score      float64                `json:"cvss_v40_score"`
	CVSSV40Vector     string                 `json:"cvss_v40_vector"`
	CPEConfigurations []CPEConfiguration     `json:"cpe_configurations"`
	PublishedDate     time.Time              `json:"published_date"`
	LastModifiedDate  time.Time              `json:"last_modified_date"`
	CISAKev           bool                   `json:"cisa_kev"`
	CISAKevDueDate    *time.Time             `json:"cisa_kev_due_date"`
	Weaknesses        []string               `json:"weaknesses"`
	References        []Reference            `json:"references"`
	FetchedAt         time.Time              `json:"fetched_at"`
	ExpiresAt         time.Time              `json:"expires_at"`
	FetchSource       string                 `json:"fetch_source"`
}

// CPEConfiguration represents CPE matching configuration from NVD
type CPEConfiguration struct {
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	Nodes    []CPENode `json:"nodes"`
}

// CPENode represents a node in CPE configuration
type CPENode struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate"`
	CPEMatch []CPEMatch `json:"cpe_match"`
}

// CPEMatch represents a CPE match criteria
type CPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	MatchCriteriaID       string `json:"match_criteria_id"`
	VersionStartIncluding string `json:"version_start_including,omitempty"`
	VersionStartExcluding string `json:"version_start_excluding,omitempty"`
	VersionEndIncluding   string `json:"version_end_including,omitempty"`
	VersionEndExcluding   string `json:"version_end_excluding,omitempty"`
}

// Reference represents a CVE reference
type Reference struct {
	URL    string   `json:"url"`
	Source string   `json:"source"`
	Tags   []string `json:"tags"`
}

// NVDAPIResponse represents the NVD API response structure
type NVDAPIResponse struct {
	ResultsPerPage  int             `json:"resultsPerPage"`
	StartIndex      int             `json:"startIndex"`
	TotalResults    int             `json:"totalResults"`
	Format          string          `json:"format"`
	Version         string          `json:"version"`
	Timestamp       string          `json:"timestamp"`
	Vulnerabilities []NVDVulnEntry  `json:"vulnerabilities"`
}

// NVDVulnEntry represents a single vulnerability entry from NVD
type NVDVulnEntry struct {
	CVE NVDCVEItem `json:"cve"`
}

// NVDCVEItem represents the CVE item structure from NVD
type NVDCVEItem struct {
	ID               string                 `json:"id"`
	SourceIdentifier string                 `json:"sourceIdentifier"`
	Published        string                 `json:"published"`
	LastModified     string                 `json:"lastModified"`
	VulnStatus       string                 `json:"vulnStatus"`
	Descriptions     []NVDLangString        `json:"descriptions"`
	Metrics          NVDMetrics             `json:"metrics"`
	Configurations   []NVDConfiguration     `json:"configurations"`
	References       []NVDReference         `json:"references"`
	Weaknesses       []NVDWeakness          `json:"weaknesses"`
	CISAExploitAdd   string                 `json:"cisaExploitAdd,omitempty"`
	CISAActionDue    string                 `json:"cisaActionDue,omitempty"`
	CISARequiredAction string               `json:"cisaRequiredAction,omitempty"`
}

// NVDLangString represents a language-specific string
type NVDLangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// NVDMetrics represents CVSS metrics
type NVDMetrics struct {
	CVSSMetricV40 []NVDCVSSMetricV40 `json:"cvssMetricV40,omitempty"`
	CVSSMetricV31 []NVDCVSSMetricV31 `json:"cvssMetricV31,omitempty"`
	CVSSMetricV30 []NVDCVSSMetricV30 `json:"cvssMetricV30,omitempty"`
	CVSSMetricV2  []NVDCVSSMetricV2  `json:"cvssMetricV2,omitempty"`
}

// NVDCVSSMetricV40 represents CVSS v4.0 metric
type NVDCVSSMetricV40 struct {
	Source   string        `json:"source"`
	Type     string        `json:"type"`
	CVSSData NVDCVSSDataV4 `json:"cvssData"`
}

// NVDCVSSDataV4 represents CVSS v4.0 data
type NVDCVSSDataV4 struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

// NVDCVSSMetricV31 represents CVSS v3.1 metric
type NVDCVSSMetricV31 struct {
	Source              string         `json:"source"`
	Type                string         `json:"type"`
	CVSSData            NVDCVSSDataV31 `json:"cvssData"`
	ExploitabilityScore float64        `json:"exploitabilityScore,omitempty"`
	ImpactScore         float64        `json:"impactScore,omitempty"`
}

// NVDCVSSDataV31 represents CVSS v3.1 data
type NVDCVSSDataV31 struct {
	Version               string  `json:"version"`
	VectorString          string  `json:"vectorString"`
	BaseScore             float64 `json:"baseScore"`
	BaseSeverity          string  `json:"baseSeverity"`
	AttackVector          string  `json:"attackVector"`
	AttackComplexity      string  `json:"attackComplexity"`
	PrivilegesRequired    string  `json:"privilegesRequired"`
	UserInteraction       string  `json:"userInteraction"`
	Scope                 string  `json:"scope"`
	ConfidentialityImpact string  `json:"confidentialityImpact"`
	IntegrityImpact       string  `json:"integrityImpact"`
	AvailabilityImpact    string  `json:"availabilityImpact"`
}

// NVDCVSSMetricV30 represents CVSS v3.0 metric
type NVDCVSSMetricV30 struct {
	Source              string         `json:"source"`
	Type                string         `json:"type"`
	CVSSData            NVDCVSSDataV31 `json:"cvssData"` // Same structure as v3.1
	ExploitabilityScore float64        `json:"exploitabilityScore,omitempty"`
	ImpactScore         float64        `json:"impactScore,omitempty"`
}

// NVDCVSSMetricV2 represents CVSS v2 metric
type NVDCVSSMetricV2 struct {
	Source              string        `json:"source"`
	Type                string        `json:"type"`
	CVSSData            NVDCVSSDataV2 `json:"cvssData"`
	BaseSeverity        string        `json:"baseSeverity,omitempty"`
	ExploitabilityScore float64       `json:"exploitabilityScore,omitempty"`
	ImpactScore         float64       `json:"impactScore,omitempty"`
}

// NVDCVSSDataV2 represents CVSS v2 data
type NVDCVSSDataV2 struct {
	Version               string  `json:"version"`
	VectorString          string  `json:"vectorString"`
	BaseScore             float64 `json:"baseScore"`
	AccessVector          string  `json:"accessVector"`
	AccessComplexity      string  `json:"accessComplexity"`
	Authentication        string  `json:"authentication"`
	ConfidentialityImpact string  `json:"confidentialityImpact"`
	IntegrityImpact       string  `json:"integrityImpact"`
	AvailabilityImpact    string  `json:"availabilityImpact"`
}

// NVDConfiguration represents CPE configuration
type NVDConfiguration struct {
	Operator string    `json:"operator,omitempty"`
	Negate   bool      `json:"negate,omitempty"`
	Nodes    []NVDNode `json:"nodes"`
}

// NVDNode represents a configuration node
type NVDNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate,omitempty"`
	CPEMatch []NVDCPEMatch `json:"cpeMatch,omitempty"`
}

// NVDCPEMatch represents a CPE match
type NVDCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	MatchCriteriaID       string `json:"matchCriteriaId"`
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
}

// NVDReference represents a reference
type NVDReference struct {
	URL    string   `json:"url"`
	Source string   `json:"source,omitempty"`
	Tags   []string `json:"tags,omitempty"`
}

// NVDWeakness represents a weakness
type NVDWeakness struct {
	Source      string          `json:"source"`
	Type        string          `json:"type"`
	Description []NVDLangString `json:"description"`
}

// NewNVDCacheService creates a new NVD cache service
func NewNVDCacheService(apiKey string, cacheTTL time.Duration, syncInterval time.Duration) *NVDCacheService {
	service := &NVDCacheService{
		cache:        make(map[string]*CachedCVE),
		cacheTTL:     cacheTTL,
		nvdAPIKey:    apiKey,
		nvdBaseURL:   "https://services.nvd.nist.gov/rest/json/cves/2.0",
		syncInterval: syncInterval,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}

	return service
}

// SetCacheUpdateCallback sets a callback for cache updates
func (s *NVDCacheService) SetCacheUpdateCallback(callback func(cveID string, data *CachedCVE)) {
	s.onCacheUpdate = callback
}

// GetCVE retrieves a CVE from cache or fetches from NVD
func (s *NVDCacheService) GetCVE(cveID string) (*CachedCVE, error) {
	// Check cache first
	s.mutex.RLock()
	cached, exists := s.cache[cveID]
	s.mutex.RUnlock()

	if exists && time.Now().Before(cached.ExpiresAt) {
		log.Printf("NVD Cache HIT for %s", cveID)
		return cached, nil
	}

	log.Printf("NVD Cache MISS for %s, fetching from API", cveID)

	// Fetch from NVD API
	cve, err := s.fetchFromNVD(cveID)
	if err != nil {
		// If we have stale cache, return it with warning
		if exists {
			log.Printf("Warning: Using stale cache for %s due to API error: %v", cveID, err)
			return cached, nil
		}
		return nil, fmt.Errorf("failed to fetch CVE %s: %w", cveID, err)
	}

	// Update cache
	s.mutex.Lock()
	s.cache[cveID] = cve
	s.mutex.Unlock()

	// Trigger callback if set
	if s.onCacheUpdate != nil {
		s.onCacheUpdate(cveID, cve)
	}

	return cve, nil
}

// fetchFromNVD fetches CVE data from NVD API
func (s *NVDCacheService) fetchFromNVD(cveID string) (*CachedCVE, error) {
	url := fmt.Sprintf("%s?cveId=%s", s.nvdBaseURL, cveID)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Add API key if available (increases rate limit)
	if s.nvdAPIKey != "" {
		req.Header.Set("apiKey", s.nvdAPIKey)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch from NVD: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("NVD API returned status %d", resp.StatusCode)
	}

	var nvdResp NVDAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&nvdResp); err != nil {
		return nil, fmt.Errorf("failed to decode NVD response: %w", err)
	}

	if len(nvdResp.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("CVE %s not found in NVD", cveID)
	}

	// Convert NVD response to CachedCVE
	return s.convertNVDToCached(nvdResp.Vulnerabilities[0].CVE)
}

// convertNVDToCached converts NVD CVE item to cached format
func (s *NVDCacheService) convertNVDToCached(nvd NVDCVEItem) (*CachedCVE, error) {
	cached := &CachedCVE{
		CVEID:       nvd.ID,
		FetchedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(s.cacheTTL),
		FetchSource: "nvd_api",
	}

	// Extract description (prefer English)
	for _, desc := range nvd.Descriptions {
		if desc.Lang == "en" {
			cached.Description = desc.Value
			break
		}
	}

	// Extract CVSS scores
	if len(nvd.Metrics.CVSSMetricV40) > 0 {
		cached.CVSSV40Score = nvd.Metrics.CVSSMetricV40[0].CVSSData.BaseScore
		cached.CVSSV40Vector = nvd.Metrics.CVSSMetricV40[0].CVSSData.VectorString
	}
	if len(nvd.Metrics.CVSSMetricV31) > 0 {
		cached.CVSSV31Score = nvd.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
		cached.CVSSV31Vector = nvd.Metrics.CVSSMetricV31[0].CVSSData.VectorString
	}
	if len(nvd.Metrics.CVSSMetricV30) > 0 && cached.CVSSV31Score == 0 {
		cached.CVSSV31Score = nvd.Metrics.CVSSMetricV30[0].CVSSData.BaseScore
		cached.CVSSV31Vector = nvd.Metrics.CVSSMetricV30[0].CVSSData.VectorString
	}
	if len(nvd.Metrics.CVSSMetricV2) > 0 {
		cached.CVSSV2Score = nvd.Metrics.CVSSMetricV2[0].CVSSData.BaseScore
		cached.CVSSV2Vector = nvd.Metrics.CVSSMetricV2[0].CVSSData.VectorString
	}

	// Parse dates
	if nvd.Published != "" {
		if t, err := time.Parse(time.RFC3339, nvd.Published); err == nil {
			cached.PublishedDate = t
		}
	}
	if nvd.LastModified != "" {
		if t, err := time.Parse(time.RFC3339, nvd.LastModified); err == nil {
			cached.LastModifiedDate = t
		}
	}

	// Extract CPE configurations
	for _, config := range nvd.Configurations {
		cpeConfig := CPEConfiguration{
			Operator: config.Operator,
			Negate:   config.Negate,
		}
		for _, node := range config.Nodes {
			cpeNode := CPENode{
				Operator: node.Operator,
				Negate:   node.Negate,
			}
			for _, match := range node.CPEMatch {
				cpeNode.CPEMatch = append(cpeNode.CPEMatch, CPEMatch{
					Vulnerable:            match.Vulnerable,
					Criteria:              match.Criteria,
					MatchCriteriaID:       match.MatchCriteriaID,
					VersionStartIncluding: match.VersionStartIncluding,
					VersionStartExcluding: match.VersionStartExcluding,
					VersionEndIncluding:   match.VersionEndIncluding,
					VersionEndExcluding:   match.VersionEndExcluding,
				})
			}
			cpeConfig.Nodes = append(cpeConfig.Nodes, cpeNode)
		}
		cached.CPEConfigurations = append(cached.CPEConfigurations, cpeConfig)
	}

	// Extract weaknesses (CWE IDs)
	for _, weakness := range nvd.Weaknesses {
		for _, desc := range weakness.Description {
			if desc.Lang == "en" {
				cached.Weaknesses = append(cached.Weaknesses, desc.Value)
			}
		}
	}

	// Extract references
	for _, ref := range nvd.References {
		cached.References = append(cached.References, Reference{
			URL:    ref.URL,
			Source: ref.Source,
			Tags:   ref.Tags,
		})
	}

	// Check CISA KEV status
	if nvd.CISAExploitAdd != "" {
		cached.CISAKev = true
		if nvd.CISAActionDue != "" {
			if t, err := time.Parse("2006-01-02", nvd.CISAActionDue); err == nil {
				cached.CISAKevDueDate = &t
			}
		}
	}

	// Store raw data for future reference
	rawData := make(map[string]interface{})
	rawBytes, _ := json.Marshal(nvd)
	json.Unmarshal(rawBytes, &rawData)
	cached.RawData = rawData

	return cached, nil
}

// PrefetchCVEs prefetches multiple CVEs into cache
func (s *NVDCacheService) PrefetchCVEs(cveIDs []string) {
	for _, cveID := range cveIDs {
		go func(id string) {
			_, err := s.GetCVE(id)
			if err != nil {
				log.Printf("Failed to prefetch CVE %s: %v", id, err)
			}
		}(cveID)
		// Rate limiting - NVD allows 5 requests per 30 seconds without API key
		time.Sleep(6 * time.Second)
	}
}

// GetCacheStats returns cache statistics
func (s *NVDCacheService) GetCacheStats() map[string]interface{} {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	validCount := 0
	expiredCount := 0
	now := time.Now()

	for _, entry := range s.cache {
		if now.Before(entry.ExpiresAt) {
			validCount++
		} else {
			expiredCount++
		}
	}

	return map[string]interface{}{
		"total_entries":   len(s.cache),
		"valid_entries":   validCount,
		"expired_entries": expiredCount,
		"cache_ttl":       s.cacheTTL.String(),
		"last_sync":       s.lastSyncTime,
	}
}

// ClearExpired removes expired entries from cache
func (s *NVDCacheService) ClearExpired() int {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	now := time.Now()
	count := 0

	for cveID, entry := range s.cache {
		if now.After(entry.ExpiresAt) {
			delete(s.cache, cveID)
			count++
		}
	}

	log.Printf("Cleared %d expired NVD cache entries", count)
	return count
}

// Global NVD cache service instance
var globalNVDCache *NVDCacheService
var nvdCacheOnce sync.Once

// GetNVDCacheService returns the global NVD cache service
func GetNVDCacheService() *NVDCacheService {
	nvdCacheOnce.Do(func() {
		// Default: 24-hour cache TTL, 1-hour sync interval
		globalNVDCache = NewNVDCacheService("", 24*time.Hour, 1*time.Hour)
	})
	return globalNVDCache
}

// InitNVDCacheService initializes the NVD cache service with custom settings
func InitNVDCacheService(apiKey string, cacheTTL time.Duration, syncInterval time.Duration) {
	globalNVDCache = NewNVDCacheService(apiKey, cacheTTL, syncInterval)
}
