package db

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/cgilbert61/G1-Warrant/internal/models"
	"github.com/jackc/pgx/v5"
)

var reEmbeddedCVEOrAdvisory = regexp.MustCompile(`(?i)\b((?:CVE-\d{4}-\d{4,8})|(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})|(?:GO-\d{4}-\d{4,6})|(?:PYSEC-\d{4}-\d{2,6})|(?:RUSTSEC-\d{4}-\d{4,6}))\b`)

// NormalizeCVEQuery normalizes pasted CVE / advisory search strings from PDFs, web advisories, Word docs, and CISA bulletins:
//   - Replaces all Unicode hyphen/dash variants (U+2010, U+2011 non-breaking hyphen '‑', U+2012, U+2013 en-dash '–',
//     U+2014 em-dash '—', U+2015, U+2212 minus '−', U+00AD soft hyphen, U+FE58, U+FE63, U+FF0D) with ASCII '-'.
//   - Strips zero-width / BOM runes (U+200B..U+200D, U+2060, U+FEFF) and collapses non-breaking/irregular whitespace.
//   - If the input contains an embedded CVE/GHSA/GO identifier alongside pasted title prose (e.g. "CVE‑2026‑150705 (Title):"),
//     extracts the canonical identifier so SQL LIKE and drill-down lookups match immediately.
func NormalizeCVEQuery(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch r {
		case '\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2212', '\u00AD', '\uFE58', '\uFE63', '\uFF0D':
			b.WriteByte('-')
		case '\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF':
			// drop zero-width characters
		case '\u00A0':
			b.WriteByte(' ')
		default:
			if unicode.IsSpace(r) {
				b.WriteByte(' ')
			} else {
				b.WriteRune(r)
			}
		}
	}
	cleaned := strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
	if m := reEmbeddedCVEOrAdvisory.FindString(cleaned); m != "" {
		return m
	}
	return strings.Trim(cleaned, ":;,()[]\"'")
}

// CISAKEVDBRow represents a raw PostgreSQL row from cisa_kev_catalog enriched with active pipeline match metadata.
type CISAKEVDBRow struct {
	CVEID              string    `json:"cve_id"`
	CWEID              string    `json:"cwe_id"`
	DateAdded          string    `json:"date_added"`
	DueDate            string    `json:"due_date"`
	RansomwareCampaign string    `json:"ransomware_campaign"`
	SyncedAt           time.Time `json:"synced_at"`
	InPipeline         bool      `json:"in_pipeline"`
	MatchedServices    []string  `json:"matched_services,omitempty"`
}

// OSVAdvisoryDBRow represents a raw PostgreSQL row from osv_advisories enriched with active pipeline match metadata.
type OSVAdvisoryDBRow struct {
	OSVID        string    `json:"osv_id"`
	CVEID        string    `json:"cve_id"`
	CWEID        string    `json:"cwe_id"`
	ServiceID    string    `json:"service_id"`
	PackagePURL  string    `json:"package_purl"`
	CVSSScore    float64   `json:"cvss_score"`
	FixedVersion string    `json:"fixed_version"`
	IsKEV        bool      `json:"is_kev"`
	SyncedAt     time.Time `json:"synced_at"`
	InPipeline   bool      `json:"in_pipeline"`
}

// CVEDatabaseSummary summarizes live PostgreSQL row counts across all CVE & advisory tables.
type CVEDatabaseSummary struct {
	PipelineRemediationCount int    `json:"pipeline_remediation_count"`
	DistinctPipelineCVECount int    `json:"distinct_pipeline_cve_count"`
	OSVAdvisoryCount         int    `json:"osv_advisory_count"`
	CISAKEVCatalogCount      int    `json:"cisa_kev_catalog_count"`
	KEVRansomwareKnownCount  int    `json:"kev_ransomware_known_count"`
	EarliestKEVCVE           string `json:"earliest_kev_cve,omitempty"`
	LatestKEVCVE             string `json:"latest_kev_cve,omitempty"`
}

// CVEDatabaseDrilldown returns the complete relational PostgreSQL record graph for a single CVE / OSV identifier.
type CVEDatabaseDrilldown struct {
	QueryID        string                     `json:"query_id"`
	ResolvedCVEID  string                     `json:"resolved_cve_id"`
	KEVRecord      *CISAKEVDBRow              `json:"kev_record,omitempty"`
	OSVRecords     []OSVAdvisoryDBRow         `json:"osv_records"`
	Remediations   []models.RemediationItem   `json:"remediations"`
	Bridges        []models.ContainmentBridge `json:"bridges"`
	Lockouts       []models.AdmissionLockout  `json:"lockouts"`
	DriftIncidents []models.DriftIncident     `json:"drift_incidents"`
	Exceptions     []models.CeilingException  `json:"exceptions"`
	Attestations   []models.AttestationRecord `json:"attestations"`
	Traces         []models.TraceEvent        `json:"traces"`
}

// GetCVEDatabaseSummary returns live table counts across remediation_items, osv_advisories, and cisa_kev_catalog.
func (s *Store) GetCVEDatabaseSummary(ctx context.Context) (*CVEDatabaseSummary, error) {
	var sum CVEDatabaseSummary
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(DISTINCT UPPER(cve_id)) FROM remediation_items`).Scan(
		&sum.PipelineRemediationCount,
		&sum.DistinctPipelineCVECount,
	)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM osv_advisories`).Scan(&sum.OSVAdvisoryCount)
	_ = s.pool.QueryRow(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN LOWER(ransomware_campaign) = 'known' THEN 1 ELSE 0 END), 0),
		       COALESCE(MIN(cve_id), ''),
		       COALESCE(MAX(cve_id), '')
		FROM cisa_kev_catalog
	`).Scan(
		&sum.CISAKEVCatalogCount,
		&sum.KEVRansomwareKnownCount,
		&sum.EarliestKEVCVE,
		&sum.LatestKEVCVE,
	)
	return &sum, nil
}

func (s *Store) buildPipelineCVEServiceMap(ctx context.Context) map[string][]string {
	cveSvcs := map[string][]string{}
	seen := map[string]bool{}
	rems, err := s.ListRemediations(ctx)
	if err != nil {
		return cveSvcs
	}
	for _, r := range rems {
		k := strings.ToUpper(strings.TrimSpace(r.CVEID))
		if k == "" {
			continue
		}
		pair := k + "|" + r.ServiceID
		if !seen[pair] {
			seen[pair] = true
			cveSvcs[k] = append(cveSvcs[k], r.ServiceID)
		}
	}
	return cveSvcs
}

// SearchCISAKEVCatalog queries cisa_kev_catalog with full-text substring filtering and pagination.
func (s *Store) SearchCISAKEVCatalog(
	ctx context.Context,
	query string,
	ransomwareOnly bool,
	inPipelineOnly bool,
	limit int,
	offset int,
) ([]CISAKEVDBRow, int, error) {
	if limit <= 0 {
		limit = 100
	} else if limit > 2000 {
		limit = 2000
	}
	if offset < 0 {
		offset = 0
	}
	normQuery := NormalizeCVEQuery(query)
	q := "%" + strings.ToLower(normQuery) + "%"
	cveSvcs := s.buildPipelineCVEServiceMap(ctx)

	rows, err := s.pool.Query(ctx, `
		SELECT cve_id, cwe_id, date_added, due_date, ransomware_campaign, synced_at
		FROM cisa_kev_catalog
		WHERE ($1 = '%%' OR LOWER(cve_id) LIKE $1 OR LOWER(cwe_id) LIKE $1 OR LOWER(date_added) LIKE $1 OR LOWER(ransomware_campaign) LIKE $1)
		  AND (NOT $2 OR LOWER(ransomware_campaign) = 'known')
		ORDER BY date_added DESC, cve_id DESC
	`, q, ransomwareOnly)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	all := make([]CISAKEVDBRow, 0, 256)
	for rows.Next() {
		var r CISAKEVDBRow
		if err := rows.Scan(&r.CVEID, &r.CWEID, &r.DateAdded, &r.DueDate, &r.RansomwareCampaign, &r.SyncedAt); err != nil {
			return nil, 0, err
		}
		svcs := cveSvcs[strings.ToUpper(r.CVEID)]
		r.InPipeline = len(svcs) > 0
		r.MatchedServices = svcs
		if inPipelineOnly && !r.InPipeline {
			continue
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	total := len(all)
	if offset >= total {
		return []CISAKEVDBRow{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

// SearchOSVAdvisoriesDB queries all rows in osv_advisories with optional search and KEV filter.
func (s *Store) SearchOSVAdvisoriesDB(ctx context.Context, query string, kevOnly bool) ([]OSVAdvisoryDBRow, error) {
	normQuery := NormalizeCVEQuery(query)
	q := "%" + strings.ToLower(normQuery) + "%"
	cveSvcs := s.buildPipelineCVEServiceMap(ctx)

	rows, err := s.pool.Query(ctx, `
		SELECT osv_id, cve_id, cwe_id, service_id, package_purl, cvss_score, fixed_version, is_kev, synced_at
		FROM osv_advisories
		WHERE ($1 = '%%'
		       OR LOWER(osv_id) LIKE $1
		       OR LOWER(cve_id) LIKE $1
		       OR LOWER(cwe_id) LIKE $1
		       OR LOWER(service_id) LIKE $1
		       OR LOWER(package_purl) LIKE $1)
		  AND (NOT $2 OR is_kev = TRUE)
		ORDER BY is_kev DESC, cvss_score DESC, osv_id ASC
	`, q, kevOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OSVAdvisoryDBRow{}
	for rows.Next() {
		var r OSVAdvisoryDBRow
		if err := rows.Scan(
			&r.OSVID, &r.CVEID, &r.CWEID, &r.ServiceID, &r.PackagePURL,
			&r.CVSSScore, &r.FixedVersion, &r.IsKEV, &r.SyncedAt,
		); err != nil {
			return nil, err
		}
		r.InPipeline = len(cveSvcs[strings.ToUpper(r.CVEID)]) > 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// InspectCVERecordDrilldown loads the complete relational PostgreSQL record graph across all tables for a CVE or OSV ID.
func (s *Store) InspectCVERecordDrilldown(ctx context.Context, rawID string) (*CVEDatabaseDrilldown, error) {
	id := NormalizeCVEQuery(rawID)
	upperID := strings.ToUpper(id)
	resolvedCVE := upperID

	dd := &CVEDatabaseDrilldown{
		QueryID:        id,
		ResolvedCVEID:  resolvedCVE,
		OSVRecords:     []OSVAdvisoryDBRow{},
		Remediations:   []models.RemediationItem{},
		Bridges:        []models.ContainmentBridge{},
		Lockouts:       []models.AdmissionLockout{},
		DriftIncidents: []models.DriftIncident{},
		Exceptions:     []models.CeilingException{},
		Attestations:   []models.AttestationRecord{},
		Traces:         []models.TraceEvent{},
	}

	// 1. Check osv_advisories by either cve_id or osv_id (resolving GHSA/GO-* -> CVE-* when available)
	osvRows, err := s.pool.Query(ctx, `
		SELECT osv_id, cve_id, cwe_id, service_id, package_purl, cvss_score, fixed_version, is_kev, synced_at
		FROM osv_advisories
		WHERE UPPER(cve_id) = $1 OR UPPER(osv_id) = $1
		ORDER BY cvss_score DESC, service_id ASC
	`, upperID)
	if err == nil {
		for osvRows.Next() {
			var r OSVAdvisoryDBRow
			if sErr := osvRows.Scan(
				&r.OSVID, &r.CVEID, &r.CWEID, &r.ServiceID, &r.PackagePURL,
				&r.CVSSScore, &r.FixedVersion, &r.IsKEV, &r.SyncedAt,
			); sErr == nil {
				if !strings.HasPrefix(resolvedCVE, "CVE-") && strings.HasPrefix(strings.ToUpper(r.CVEID), "CVE-") && r.CVEID != "CVE-0000-0000" {
					resolvedCVE = strings.ToUpper(r.CVEID)
					dd.ResolvedCVEID = resolvedCVE
				}
				dd.OSVRecords = append(dd.OSVRecords, r)
			}
		}
		osvRows.Close()
	}

	// 2. Lookup cisa_kev_catalog
	var kev CISAKEVDBRow
	kErr := s.pool.QueryRow(ctx, `
		SELECT cve_id, cwe_id, date_added, due_date, ransomware_campaign, synced_at
		FROM cisa_kev_catalog
		WHERE UPPER(cve_id) = $1
	`, resolvedCVE).Scan(&kev.CVEID, &kev.CWEID, &kev.DateAdded, &kev.DueDate, &kev.RansomwareCampaign, &kev.SyncedAt)
	if kErr == nil {
		dd.KEVRecord = &kev
	} else if !errors.Is(kErr, pgx.ErrNoRows) {
		return nil, kErr
	}

	// 3. Lookup remediation_items (also matching remediation_id if operator searched rem-*)
	remIDSet := map[string]bool{}
	matchedSvcs := []string{}
	seenSvc := map[string]bool{}
	if allRems, rErr := s.ListRemediations(ctx); rErr == nil {
		for _, r := range allRems {
			if strings.EqualFold(r.CVEID, resolvedCVE) || strings.EqualFold(r.CVEID, upperID) || strings.EqualFold(r.RemediationID, id) {
				if !strings.HasPrefix(dd.ResolvedCVEID, "CVE-") && strings.HasPrefix(strings.ToUpper(r.CVEID), "CVE-") {
					resolvedCVE = strings.ToUpper(r.CVEID)
					dd.ResolvedCVEID = resolvedCVE
				}
				dd.Remediations = append(dd.Remediations, r)
				remIDSet[r.RemediationID] = true
				if !seenSvc[r.ServiceID] {
					seenSvc[r.ServiceID] = true
					matchedSvcs = append(matchedSvcs, r.ServiceID)
				}
			}
		}
	}
	if dd.KEVRecord != nil {
		dd.KEVRecord.InPipeline = len(dd.Remediations) > 0
		dd.KEVRecord.MatchedServices = matchedSvcs
	}
	for i := range dd.OSVRecords {
		dd.OSVRecords[i].InPipeline = len(dd.Remediations) > 0
	}

	// 4. Lookup containment_bridges
	if allBridges, bErr := s.ListBridges(ctx); bErr == nil {
		for _, b := range allBridges {
			if strings.EqualFold(b.CVEID, resolvedCVE) || remIDSet[b.RemediationID] {
				dd.Bridges = append(dd.Bridges, b)
			}
		}
	}

	// 5. Lookup admission_lockouts
	if allLockouts, lErr := s.ListLockouts(ctx); lErr == nil {
		for _, l := range allLockouts {
			if strings.EqualFold(l.CVEID, resolvedCVE) {
				dd.Lockouts = append(dd.Lockouts, l)
			}
		}
	}

	// 6. Lookup drift_incidents
	if allDrifts, dErr := s.ListDriftIncidents(ctx); dErr == nil {
		for _, d := range allDrifts {
			if strings.EqualFold(d.CVEID, resolvedCVE) || remIDSet[d.RemediationID] {
				dd.DriftIncidents = append(dd.DriftIncidents, d)
			}
		}
	}

	// 7. Lookup ceiling_exceptions
	if allEx, eErr := s.ListExceptions(ctx); eErr == nil {
		for _, ex := range allEx {
			if strings.EqualFold(ex.CVEID, resolvedCVE) || remIDSet[ex.RemediationID] {
				dd.Exceptions = append(dd.Exceptions, ex)
			}
		}
	}

	// 8. Lookup attestation_records
	if allAtts, aErr := s.ListAttestations(ctx); aErr == nil {
		for _, att := range allAtts {
			if strings.EqualFold(att.CVEID, resolvedCVE) || remIDSet[att.RemediationID] {
				dd.Attestations = append(dd.Attestations, att)
			}
		}
	}

	// 9. Lookup WORM remediation_traces across all matching remediation_ids
	for remID := range remIDSet {
		if trs, tErr := s.ListTraces(ctx, remID); tErr == nil {
			dd.Traces = append(dd.Traces, trs...)
		}
	}

	return dd, nil
}
