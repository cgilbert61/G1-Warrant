package e2e

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cgilbert61/G1-Warrant/internal/db"
	"github.com/cgilbert61/G1-Warrant/internal/models"
	"github.com/cgilbert61/G1-Warrant/internal/server"
)

func TestCVEDatabaseExplorer_UncappedListsAnd9TableRelationalDrilldown(t *testing.T) {
	h := setupIsolatedHarness(t)

	// 1. Seed CISA KEV entries (including 6-digit CVE-2026-105519 IIS Path Equivalence CWE-41 and historical CVE-2002-0367)
	err := h.store.UpsertCISAKEVCatalog(h.ctx, []models.ExtractedKEVEntry{
		{
			CVEID:              "CVE-2002-0367",
			CWEID:              "CWE-269",
			DateAdded:          "2022-03-03",
			DueDate:            "2022-03-24",
			RansomwareCampaign: "Unknown",
		},
		{
			CVEID:              "CVE-2026-105519",
			CWEID:              "CWE-41",
			DateAdded:          "2026-12-10",
			DueDate:            "2026-12-13",
			RansomwareCampaign: "Unknown",
		},
		{
			CVEID:              "CVE-2023-44487",
			CWEID:              "CWE-400",
			DateAdded:          "2023-10-10",
			DueDate:            "2023-10-31",
			RansomwareCampaign: "Known",
		},
	})
	if err != nil {
		t.Fatalf("UpsertCISAKEVCatalog: %v", err)
	}

	// 2. Seed OSV advisory and run a remediation item through Stage 02 containment
	err = h.store.UpsertOSVAdvisories(h.ctx, []models.ExtractedOSVEntry{
		{
			OSVID:        "GO-2023-2102",
			CVEID:        "CVE-2023-44487",
			CWEID:        "CWE-400",
			ServiceID:    "payments-ledger-api",
			PackagePURL:  "pkg:golang/golang.org/x/net@0.16.0",
			CVSSScore:    7.5,
			FixedVersion: "0.17.0",
			IsKEV:        true,
		},
	})
	if err != nil {
		t.Fatalf("UpsertOSVAdvisories: %v", err)
	}

	sarif := server.BuildDeterministicSARIF(
		"CVE-2023-44487", "CWE-400", 7.5, true, "payments-ledger-api",
		"sha256:a100000000000000000000000000000000000000000000000000000000000001",
		"sha256:a155555555555555555555555555555555555555555555555555555555555501",
		"pkg:golang/golang.org/x/net@0.16.0", "HTTP2_RAPID_RESET", 8080,
	)
	if _, err := h.orch.ExecuteSARIFRemediation(h.ctx, sarif, "STATELESS_CLEAN"); err != nil {
		t.Fatalf("ExecuteSARIFRemediation: %v", err)
	}

	// 3. Query GET /api/v1/db/cves?tab=kev&q=105519 AND Unicode non-breaking hyphen input "CVE‑2026‑150705 " / "CVE‑2026‑105519 "
	if got := db.NormalizeCVEQuery("  CVE\u20112026\u2011150705  "); got != "CVE-2026-150705" {
		t.Fatalf("expected NormalizeCVEQuery to normalize U+2011 non-breaking hyphens to CVE-2026-150705, got %q", got)
	}
	if got := db.NormalizeCVEQuery("CVE\u20132026\u2014105519 (IIS Path Equivalence):"); got != "CVE-2026-105519" {
		t.Fatalf("expected NormalizeCVEQuery to extract CVE-2026-105519 from pasted title with en/em-dashes, got %q", got)
	}

	resp, err := http.Get(h.httpSrv.URL + "/api/v1/db/cves?tab=all&q=CVE%E2%80%912026%E2%80%91105519%20")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/db/cves?tab=all with U+2011 hyphens failed: resp=%v err=%v", resp, err)
	}
	var listPayload struct {
		Summary db.CVEDatabaseSummary `json:"summary"`
		Total   int                   `json:"total"`
		KEVRows []db.CISAKEVDBRow     `json:"kev_rows"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listPayload); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode listPayload: %v", err)
	}
	_ = resp.Body.Close()

	if listPayload.Total != 1 || listPayload.KEVRows[0].CVEID != "CVE-2026-105519" || listPayload.KEVRows[0].CWEID != "CWE-41" {
		t.Fatalf("unexpected KEV search result for 105519: %+v", listPayload)
	}
	if listPayload.Summary.EarliestKEVCVE != "CVE-2002-0367" {
		t.Fatalf("expected earliest_kev_cve=CVE-2002-0367, got %s", listPayload.Summary.EarliestKEVCVE)
	}

	// 4. Query full 9-table drill-down on CVE-2023-44487 (by OSV ID GO-2023-2102 -> resolves to CVE-2023-44487!)
	ddResp, err := http.Get(h.httpSrv.URL + "/api/v1/db/cves/GO-2023-2102")
	if err != nil || ddResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/db/cves/GO-2023-2102 failed: resp=%v err=%v", ddResp, err)
	}
	var dd db.CVEDatabaseDrilldown
	if err := json.NewDecoder(ddResp.Body).Decode(&dd); err != nil {
		_ = ddResp.Body.Close()
		t.Fatalf("decode drilldown: %v", err)
	}
	_ = ddResp.Body.Close()

	if dd.ResolvedCVEID != "CVE-2023-44487" || dd.KEVRecord == nil || len(dd.OSVRecords) != 1 || len(dd.Remediations) == 0 || len(dd.Bridges) == 0 || len(dd.Traces) == 0 {
		t.Fatalf("expected complete relational drill-down across KEV, OSV, remediations, bridges, and traces; got %+v", dd)
	}
}
