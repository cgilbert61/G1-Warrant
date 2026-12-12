package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/cgilbert61/G1-Warrant/internal/db"
	"github.com/cgilbert61/G1-Warrant/internal/models"
)

func filterPipelineRows(allRems []models.RemediationItem, normSearch string, kevOnly bool) []models.RemediationItem {
	sq := strings.ToLower(normSearch)
	filtered := make([]models.RemediationItem, 0, len(allRems))
	for _, item := range allRems {
		if kevOnly && !item.IsKEV {
			continue
		}
		if sq != "" {
			hay := strings.ToLower(strings.Join([]string{
				item.CVEID,
				item.CWEID,
				item.ServiceID,
				item.RemediationID,
				item.Stage,
				item.StatusHealth,
				item.BlockerCode,
				item.PackagePURL,
				item.FinderVendor,
				item.VendorDetectionID,
			}, " "))
			if !strings.Contains(hay, sq) {
				continue
			}
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func (o *ControlPlaneOrchestrator) registerCVEDatabaseRoutes(mux *http.ServeMux) {
	// GET /api/v1/db/cves lists & searches PostgreSQL CVE records across remediation_items, osv_advisories, and cisa_kev_catalog.
	mux.HandleFunc("GET /api/v1/db/cves", func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		q := r.URL.Query()
		tab := strings.ToLower(strings.TrimSpace(q.Get("tab")))
		if tab == "" {
			tab = "all"
		}
		rawSearch := q.Get("q")
		search := db.NormalizeCVEQuery(rawSearch)
		kevOnly := strings.EqualFold(q.Get("kev_only"), "true") || q.Get("kev_only") == "1"
		ransomwareOnly := strings.EqualFold(q.Get("ransomware_only"), "true") || q.Get("ransomware_only") == "1"
		inPipelineOnly := strings.EqualFold(q.Get("in_pipeline_only"), "true") || q.Get("in_pipeline_only") == "1"
		limit := 100
		if lRaw := q.Get("limit"); lRaw != "" {
			if parsed, err := strconv.Atoi(lRaw); err == nil && parsed > 0 {
				limit = parsed
			}
		}
		offset := 0
		if oRaw := q.Get("offset"); oRaw != "" {
			if parsed, err := strconv.Atoi(oRaw); err == nil && parsed >= 0 {
				offset = parsed
			}
		}

		summary, err := o.Store.GetCVEDatabaseSummary(ctx)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err)
			return
		}

		switch tab {
		case "all":
			allRems, err := o.Store.ListRemediations(ctx)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, err)
				return
			}
			pipeRows := filterPipelineRows(allRems, search, kevOnly)
			osvRows, err := o.Store.SearchOSVAdvisoriesDB(ctx, search, kevOnly)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, err)
				return
			}
			kevRows, kevTotal, err := o.Store.SearchCISAKEVCatalog(ctx, search, ransomwareOnly, inPipelineOnly, limit, offset)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, err)
				return
			}
			writeAPIJSON(w, http.StatusOK, map[string]any{
				"summary":          summary,
				"tab":              "all",
				"normalized_query": search,
				"total":            len(pipeRows) + len(osvRows) + kevTotal,
				"pipeline_total":   len(pipeRows),
				"osv_total":        len(osvRows),
				"kev_total":        kevTotal,
				"limit":            limit,
				"offset":           offset,
				"pipeline_rows":    pipeRows,
				"osv_rows":         osvRows,
				"kev_rows":         kevRows,
			})
		case "kev":
			rows, total, err := o.Store.SearchCISAKEVCatalog(ctx, search, ransomwareOnly, inPipelineOnly, limit, offset)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, err)
				return
			}
			writeAPIJSON(w, http.StatusOK, map[string]any{
				"summary":          summary,
				"tab":              "kev",
				"normalized_query": search,
				"total":            total,
				"limit":            limit,
				"offset":           offset,
				"kev_rows":         rows,
			})
		case "osv":
			rows, err := o.Store.SearchOSVAdvisoriesDB(ctx, search, kevOnly)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, err)
				return
			}
			writeAPIJSON(w, http.StatusOK, map[string]any{
				"summary":          summary,
				"tab":              "osv",
				"normalized_query": search,
				"total":            len(rows),
				"osv_rows":         rows,
			})
		default:
			allRems, err := o.Store.ListRemediations(ctx)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, err)
				return
			}
			filtered := filterPipelineRows(allRems, search, kevOnly)
			writeAPIJSON(w, http.StatusOK, map[string]any{
				"summary":          summary,
				"tab":              "pipeline",
				"normalized_query": search,
				"total":            len(filtered),
				"pipeline_rows":    filtered,
			})
		}
	})

	// GET /api/v1/db/cves/{id} drills down into all relational PostgreSQL records for a CVE or OSV identifier.
	mux.HandleFunc("GET /api/v1/db/cves/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := db.NormalizeCVEQuery(r.PathValue("id"))
		dd, err := o.Store.InspectCVERecordDrilldown(r.Context(), id)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err)
			return
		}
		writeAPIJSON(w, http.StatusOK, dd)
	})
}
