import React, { useCallback, useEffect, useState } from 'react';
import {
  Database,
  Search,
  X,
  ArrowLeft,
  ChevronRight,
  ShieldAlert,
  CheckCircle2,
  FileCode,
  RefreshCw,
  ExternalLink,
} from 'lucide-react';
import type {
  AdmissionLockout,
  AttestationRecord,
  CeilingException,
  ContainmentBridge,
  DriftIncident,
  RemediationItem,
  TraceEvent,
} from '../types';
import { shortHash } from '../lib/templates';

/**
 * Normalizes Unicode hyphens/dashes (e.g. U+2011 non-breaking hyphen '‑' in 'CVE‑2026‑150705',
 * en-dash '–', em-dash '—', minus '−', soft hyphen) and zero-width / non-breaking spaces to clean ASCII.
 */
export function normalizeUnicodeDashesInline(raw: string): string {
  return raw
    .replace(/[\u2010\u2011\u2012\u2013\u2014\u2015\u2212\u00AD\uFE58\uFE63\uFF0D]/g, '-')
    .replace(/[\u200B\u200C\u200D\u2060\uFEFF]/g, '')
    .replace(/\u00A0/g, ' ');
}

export function extractCanonicalCVEOrQuery(raw: string): string {
  const cleaned = normalizeUnicodeDashesInline(raw).trim().replace(/\s+/g, ' ');
  const m = cleaned.match(
    /\b((?:CVE-\d{4}-\d{4,8})|(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})|(?:GO-\d{4}-\d{4,6})|(?:PYSEC-\d{4}-\d{2,6})|(?:RUSTSEC-\d{4}-\d{4,6}))\b/i
  );
  if (m) {
    return m[1].toUpperCase();
  }
  return cleaned.replace(/^[:;,()[\]"']+|[:;,()[\]"']+$/g, '');
}

const RE_DIRECT_ADVISORY_ID =
  /^((?:CVE-\d{4}-\d{4,8})|(?:GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})|(?:GO-\d{4}-\d{4,6})|(?:PYSEC-\d{4}-\d{2,6})|(?:RUSTSEC-\d{4}-\d{4,6}))$/i;

interface CISAKEVDBRow {
  cve_id: string;
  cwe_id: string;
  date_added: string;
  due_date: string;
  ransomware_campaign: string;
  synced_at: string;
  in_pipeline: boolean;
  matched_services?: string[];
}

interface OSVAdvisoryDBRow {
  osv_id: string;
  cve_id: string;
  cwe_id: string;
  service_id: string;
  package_purl: string;
  cvss_score: number;
  fixed_version: string;
  is_kev: boolean;
  synced_at: string;
  in_pipeline: boolean;
}

interface CVEDatabaseSummary {
  pipeline_remediation_count: number;
  distinct_pipeline_cve_count: number;
  osv_advisory_count: number;
  cisa_kev_catalog_count: number;
  kev_ransomware_known_count: number;
  earliest_kev_cve?: string;
  latest_kev_cve?: string;
}

interface CVEDatabaseDrilldown {
  query_id: string;
  resolved_cve_id: string;
  kev_record?: CISAKEVDBRow;
  osv_records: OSVAdvisoryDBRow[];
  remediations: RemediationItem[];
  bridges: ContainmentBridge[];
  lockouts: AdmissionLockout[];
  drift_incidents: DriftIncident[];
  exceptions: CeilingException[];
  attestations: AttestationRecord[];
  traces: TraceEvent[];
}

interface CVEDatabaseModalProps {
  initialDrilldownId?: string | null;
  onClose: () => void;
}

type DBTab = 'all' | 'pipeline' | 'osv' | 'kev';

export const CVEDatabaseModal: React.FC<CVEDatabaseModalProps> = ({
  initialDrilldownId = null,
  onClose,
}) => {
  const [tab, setTab] = useState<DBTab>('all');
  const [search, setSearch] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [inPipelineOnly, setInPipelineOnly] = useState(false);
  const [offset, setOffset] = useState(0);
  const limit = 100;

  const [summary, setSummary] = useState<CVEDatabaseSummary | null>(null);
  const [normalizedQuery, setNormalizedQuery] = useState('');
  const [totalRows, setTotalRows] = useState(0);
  const [kevTotalRows, setKevTotalRows] = useState(0);
  const [pipelineRows, setPipelineRows] = useState<RemediationItem[]>([]);
  const [osvRows, setOsvRows] = useState<OSVAdvisoryDBRow[]>([]);
  const [kevRows, setKevRows] = useState<CISAKEVDBRow[]>([]);
  const [loadingList, setLoadingList] = useState(false);
  const [listError, setListError] = useState<string | null>(null);

  const [selectedID, setSelectedID] = useState<string | null>(
    initialDrilldownId ? extractCanonicalCVEOrQuery(initialDrilldownId) : null
  );
  const [drilldown, setDrilldown] = useState<CVEDatabaseDrilldown | null>(null);
  const [loadingDrill, setLoadingDrill] = useState(false);
  const [drillError, setDrillError] = useState<string | null>(null);
  const [showRawJSON, setShowRawJSON] = useState(false);
  const [expandedBridgeID, setExpandedBridgeID] = useState<string | null>(null);

  const effectiveSearch = extractCanonicalCVEOrQuery(search);
  const directCandidateID = RE_DIRECT_ADVISORY_ID.test(effectiveSearch) ? effectiveSearch.toUpperCase() : null;

  const loadList = useCallback(async () => {
    setLoadingList(true);
    setListError(null);
    try {
      const params = new URLSearchParams();
      params.set('tab', tab);
      if (effectiveSearch) params.set('q', effectiveSearch);
      if (kevOnly) params.set('kev_only', 'true');
      if (ransomwareOnly) params.set('ransomware_only', 'true');
      if (inPipelineOnly) params.set('in_pipeline_only', 'true');
      params.set('limit', String(limit));
      params.set('offset', String(offset));

      const res = await fetch(`/api/v1/db/cves?${params.toString()}`, {
        credentials: 'same-origin',
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      setSummary(data.summary || null);
      setNormalizedQuery(data.normalized_query || effectiveSearch);
      setTotalRows(data.total || 0);
      if (tab === 'all') {
        setPipelineRows(data.pipeline_rows || []);
        setOsvRows(data.osv_rows || []);
        setKevRows(data.kev_rows || []);
        setKevTotalRows(data.kev_total || 0);
      } else if (tab === 'pipeline') {
        setPipelineRows(data.pipeline_rows || []);
      } else if (tab === 'osv') {
        setOsvRows(data.osv_rows || []);
      } else if (tab === 'kev') {
        setKevRows(data.kev_rows || []);
        setKevTotalRows(data.total || 0);
      }
    } catch (err) {
      setListError(err instanceof Error ? err.message : 'Failed to query PostgreSQL CVE tables');
    } finally {
      setLoadingList(false);
    }
  }, [tab, effectiveSearch, kevOnly, ransomwareOnly, inPipelineOnly, offset]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const openDrilldown = useCallback(async (id: string) => {
    const clean = extractCanonicalCVEOrQuery(id);
    if (!clean) return;
    setSelectedID(clean);
    setLoadingDrill(true);
    setDrillError(null);
    setShowRawJSON(false);
    setExpandedBridgeID(null);
    try {
      const res = await fetch(`/api/v1/db/cves/${encodeURIComponent(clean)}`, {
        credentials: 'same-origin',
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as CVEDatabaseDrilldown;
      setDrilldown(data);
    } catch (err) {
      setDrillError(err instanceof Error ? err.message : 'Failed to load CVE record drill-down');
    } finally {
      setLoadingDrill(false);
    }
  }, []);

  useEffect(() => {
    if (initialDrilldownId) {
      void openDrilldown(initialDrilldownId);
    }
  }, [initialDrilldownId, openDrilldown]);

  const renderPipelineTable = () => (
    <table className="w-full text-left border-collapse text-xs font-mono">
      <thead>
        <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500">
          <th className="py-2 pr-3">cve_id</th>
          <th className="py-2 pr-3">service_id</th>
          <th className="py-2 pr-3">cvss / cwe</th>
          <th className="py-2 pr-3">stage</th>
          <th className="py-2 pr-3">warrant / blocker</th>
          <th className="py-2 text-right">drill down</th>
        </tr>
      </thead>
      <tbody>
        {pipelineRows.map((r) => (
          <tr
            key={r.remediation_id}
            onClick={() => void openDrilldown(r.cve_id)}
            className="border-b border-slate-100 hover:bg-slate-50 cursor-pointer transition"
          >
            <td className="py-2 pr-3 font-bold text-slate-900">
              <div className="flex items-center gap-1.5">
                <span>{r.cve_id}</span>
                {r.is_kev && (
                  <span className="px-1.5 py-0.5 rounded bg-red-100 border border-red-300 text-red-900 text-[10px]">
                    KEV
                  </span>
                )}
              </div>
            </td>
            <td className="py-2 pr-3 text-slate-800">{r.service_id}</td>
            <td className="py-2 pr-3 text-slate-800">
              {r.cvss_score.toFixed(1)} · {r.cwe_id}
            </td>
            <td className="py-2 pr-3">
              <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-300 text-slate-900 text-[10px] font-bold">
                {r.stage}
              </span>
            </td>
            <td className="py-2 pr-3 text-slate-700 truncate max-w-[260px]">
              {r.blocker_code || r.warrant_id || 'BOUND'}
            </td>
            <td className="py-2 text-right">
              <span className="inline-flex items-center gap-0.5 text-slate-700 font-semibold hover:underline">
                Inspect <ChevronRight className="w-3.5 h-3.5" />
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  const renderOSVTable = () => (
    <table className="w-full text-left border-collapse text-xs font-mono">
      <thead>
        <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500">
          <th className="py-2 pr-3">osv_id</th>
          <th className="py-2 pr-3">cve_id</th>
          <th className="py-2 pr-3">service_id</th>
          <th className="py-2 pr-3">package_purl</th>
          <th className="py-2 pr-3">cvss / fix</th>
          <th className="py-2 text-right">drill down</th>
        </tr>
      </thead>
      <tbody>
        {osvRows.map((o, idx) => (
          <tr
            key={`${o.osv_id}-${o.service_id}-${idx}`}
            onClick={() => void openDrilldown(o.cve_id && o.cve_id !== 'CVE-0000-0000' ? o.cve_id : o.osv_id)}
            className="border-b border-slate-100 hover:bg-slate-50 cursor-pointer transition"
          >
            <td className="py-2 pr-3 font-bold text-slate-900">{o.osv_id}</td>
            <td className="py-2 pr-3 text-slate-800">
              {o.cve_id}
              {o.is_kev && (
                <span className="ml-1.5 px-1.5 py-0.5 rounded bg-red-100 border border-red-300 text-red-900 text-[10px] font-bold">
                  KEV
                </span>
              )}
            </td>
            <td className="py-2 pr-3 text-slate-800">{o.service_id}</td>
            <td className="py-2 pr-3 text-slate-600 truncate max-w-[260px]">{o.package_purl}</td>
            <td className="py-2 pr-3 text-slate-800">
              {o.cvss_score.toFixed(1)} · fix {o.fixed_version || '—'}
            </td>
            <td className="py-2 text-right">
              <span className="inline-flex items-center gap-0.5 text-slate-700 font-semibold hover:underline">
                Inspect <ChevronRight className="w-3.5 h-3.5" />
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  const renderKEVTable = () => (
    <table className="w-full text-left border-collapse text-xs font-mono">
      <thead>
        <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500">
          <th className="py-2 pr-3">cve_id</th>
          <th className="py-2 pr-3">cwe_id</th>
          <th className="py-2 pr-3">date_added</th>
          <th className="py-2 pr-3">due_date</th>
          <th className="py-2 pr-3">ransomware</th>
          <th className="py-2 pr-3">estate match</th>
          <th className="py-2 text-right">drill down</th>
        </tr>
      </thead>
      <tbody>
        {kevRows.map((k) => (
          <tr
            key={k.cve_id}
            onClick={() => void openDrilldown(k.cve_id)}
            className="border-b border-slate-100 hover:bg-slate-50 cursor-pointer transition"
          >
            <td className="py-2 pr-3 font-bold text-slate-900">{k.cve_id}</td>
            <td className="py-2 pr-3 text-slate-700">{k.cwe_id}</td>
            <td className="py-2 pr-3 text-slate-700">{k.date_added}</td>
            <td className="py-2 pr-3 text-slate-700">{k.due_date}</td>
            <td className="py-2 pr-3">
              {k.ransomware_campaign?.toLowerCase() === 'known' ? (
                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-red-100 border border-red-300 text-red-900 text-[10px] font-bold">
                  <ShieldAlert className="w-3 h-3" /> Known
                </span>
              ) : (
                <span className="text-slate-500">{k.ransomware_campaign}</span>
              )}
            </td>
            <td className="py-2 pr-3">
              {k.in_pipeline ? (
                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-100 border border-emerald-300 text-emerald-900 text-[10px] font-bold">
                  <CheckCircle2 className="w-3 h-3" /> {(k.matched_services || []).join(', ')}
                </span>
              ) : (
                <span className="text-slate-400">Catalog</span>
              )}
            </td>
            <td className="py-2 text-right">
              <span className="inline-flex items-center gap-0.5 text-slate-700 font-semibold hover:underline">
                Inspect <ChevronRight className="w-3.5 h-3.5" />
              </span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="cve-db-explorer-title"
      className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="bg-white border border-slate-300 rounded-md shadow-2xl max-w-6xl w-full max-h-[92vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <div className="flex items-center gap-2.5">
            <Database className="w-5 h-5 text-slate-700" />
            <div>
              <h2 id="cve-db-explorer-title" className="text-sm font-bold uppercase tracking-wider text-slate-900">
                PostgreSQL CVE Database Explorer &amp; Relational Record Drill-Down
              </h2>
              <div className="text-xs font-mono text-slate-600">
                Direct Read Visibility Across remediation_items · osv_advisories · cisa_kev_catalog · containment_bridges · remediation_traces
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                void loadList();
                if (selectedID) void openDrilldown(selectedID);
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 text-xs font-mono font-semibold"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingList || loadingDrill ? 'animate-spin' : ''}`} />
              <span>Refresh DB</span>
            </button>
            <button
              type="button"
              aria-label="Close CVE Database Explorer"
              onClick={onClose}
              className="p-1 text-slate-500 hover:text-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Summary Scoreboard */}
        {summary && (
          <div className="px-5 py-2.5 bg-white border-b border-slate-200 grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div className="border border-slate-200 rounded px-3 py-2 bg-slate-50">
              <div className="text-[10px] font-mono uppercase text-slate-500">remediation_items (Pipeline)</div>
              <div className="text-sm font-bold font-mono text-slate-900">
                {summary.pipeline_remediation_count} rows ({summary.distinct_pipeline_cve_count} unique CVEs)
              </div>
            </div>
            <div className="border border-slate-200 rounded px-3 py-2 bg-slate-50">
              <div className="text-[10px] font-mono uppercase text-slate-500">osv_advisories (Google OSV.dev)</div>
              <div className="text-sm font-bold font-mono text-slate-900">{summary.osv_advisory_count} rows</div>
            </div>
            <div className="border border-slate-200 rounded px-3 py-2 bg-slate-50">
              <div className="text-[10px] font-mono uppercase text-slate-500">cisa_kev_catalog (US Gov KEV)</div>
              <div className="text-sm font-bold font-mono text-slate-900">
                {summary.cisa_kev_catalog_count.toLocaleString()} rows
              </div>
            </div>
            <div className="border border-slate-200 rounded px-3 py-2 bg-slate-50">
              <div className="text-[10px] font-mono uppercase text-slate-500">Historical Span &amp; Ransomware</div>
              <div className="text-xs font-bold font-mono text-slate-900 truncate">
                {summary.earliest_kev_cve || 'N/A'} → {summary.latest_kev_cve || 'N/A'} ({summary.kev_ransomware_known_count} Ransomware)
              </div>
            </div>
          </div>
        )}

        {/* Drilldown View vs Table Explorer View */}
        {selectedID ? (
          <div className="flex-1 overflow-y-auto p-5 space-y-4 bg-white">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedID(null);
                    setDrilldown(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded border border-slate-300 bg-slate-50 hover:bg-slate-100 text-slate-900 text-xs font-semibold"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Back to Database Tables</span>
                </button>
                <div>
                  <div className="text-sm font-bold font-mono text-slate-900">
                    Record Drill-Down: {drilldown?.resolved_cve_id || selectedID}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">
                    Joined across 9 PostgreSQL tables (KEV · OSV · Remediations · Bridges · Lockouts · Drifts · Exceptions · Attestations · WORM Traces)
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {(drilldown?.resolved_cve_id || selectedID).startsWith('CVE-') &&
                  !(drilldown?.resolved_cve_id || selectedID).startsWith('CVE-0000-') && (
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(drilldown?.resolved_cve_id || selectedID)}`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 text-xs font-mono"
                    >
                      <span>NVD Record</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                <button
                  type="button"
                  onClick={() => setShowRawJSON((v) => !v)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border text-xs font-mono font-semibold ${
                    showRawJSON
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  <FileCode className="w-3.5 h-3.5" />
                  <span>{showRawJSON ? 'Structured Tables View' : 'Raw PostgreSQL JSON'}</span>
                </button>
              </div>
            </div>

            {drillError && (
              <div role="alert" className="p-3 rounded border border-red-300 bg-red-50 text-red-900 text-xs font-mono">
                {drillError}
              </div>
            )}

            {loadingDrill ? (
              <div className="py-12 text-center text-xs font-mono text-slate-500">
                Querying relational PostgreSQL records for {selectedID}...
              </div>
            ) : drilldown && showRawJSON ? (
              <pre className="p-4 rounded border border-slate-300 bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto max-h-[62vh]">
                {JSON.stringify(drilldown, null, 2)}
              </pre>
            ) : drilldown ? (
              <div className="space-y-4">
                {/* 1. CISA KEV Record */}
                <section className="border border-slate-200 rounded p-3.5 bg-slate-50">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-800 mb-2">
                    1. Table: <code className="font-mono">cisa_kev_catalog</code>
                  </div>
                  {drilldown.kev_record ? (
                    <div className="grid grid-cols-2 md:grid-cols-6 gap-2 text-xs font-mono">
                      <div>
                        <span className="text-slate-500 block text-[10px]">cve_id</span>
                        <span className="font-bold text-red-800">{drilldown.kev_record.cve_id}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">cwe_id</span>
                        <span className="font-semibold text-slate-900">{drilldown.kev_record.cwe_id}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">date_added</span>
                        <span className="text-slate-900">{drilldown.kev_record.date_added}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">due_date</span>
                        <span className="text-slate-900">{drilldown.kev_record.due_date}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">ransomware_campaign</span>
                        <span className="font-semibold text-slate-900">{drilldown.kev_record.ransomware_campaign}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px]">synced_at</span>
                        <span className="text-slate-700">{new Date(drilldown.kev_record.synced_at).toLocaleString()}</span>
                      </div>
                    </div>
                  ) : (
                    <div className="text-xs font-mono text-slate-500">No row in cisa_kev_catalog for this identifier.</div>
                  )}
                </section>

                {/* 2. Google OSV.dev Advisories */}
                <section className="border border-slate-200 rounded p-3.5 bg-white">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-800 mb-2">
                    2. Table: <code className="font-mono">osv_advisories</code> ({drilldown.osv_records.length})
                  </div>
                  {drilldown.osv_records.length === 0 ? (
                    <div className="text-xs font-mono text-slate-500">No matching SBOM rows in osv_advisories.</div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs font-mono">
                        <thead>
                          <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-500">
                            <th className="py-1.5 pr-3">osv_id</th>
                            <th className="py-1.5 pr-3">cve_id</th>
                            <th className="py-1.5 pr-3">service_id</th>
                            <th className="py-1.5 pr-3">package_purl</th>
                            <th className="py-1.5 pr-3">cvss_score</th>
                            <th className="py-1.5 pr-3">fixed_version</th>
                          </tr>
                        </thead>
                        <tbody>
                          {drilldown.osv_records.map((o, idx) => (
                            <tr key={`${o.osv_id}-${o.service_id}-${idx}`} className="border-b border-slate-100">
                              <td className="py-1.5 pr-3 font-bold text-slate-900">{o.osv_id}</td>
                              <td className="py-1.5 pr-3 text-slate-800">{o.cve_id}</td>
                              <td className="py-1.5 pr-3 text-slate-800">{o.service_id}</td>
                              <td className="py-1.5 pr-3 text-slate-700">{o.package_purl}</td>
                              <td className="py-1.5 pr-3 font-semibold text-slate-900">{o.cvss_score.toFixed(1)}</td>
                              <td className="py-1.5 pr-3 text-emerald-800">{o.fixed_version || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>

                {/* 3. Pipeline Remediation Items */}
                <section className="border border-slate-200 rounded p-3.5 bg-white">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-800 mb-2">
                    3. Table: <code className="font-mono">remediation_items</code> ({drilldown.remediations.length})
                  </div>
                  {drilldown.remediations.length === 0 ? (
                    <div className="text-xs font-mono text-slate-500">
                      Not currently instantiated in remediation_items (catalog-only or external CVE record).
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {drilldown.remediations.map((r) => (
                        <div key={r.remediation_id} className="border border-slate-200 rounded p-3 bg-slate-50 space-y-2 text-xs font-mono">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="font-bold text-slate-900">{r.remediation_id}</span>
                              <span className="px-2 py-0.5 rounded bg-slate-900 text-white text-[11px] font-bold">
                                {r.stage}
                              </span>
                              <span className="px-2 py-0.5 rounded border border-slate-300 bg-white text-slate-800 text-[11px]">
                                {r.status_health}
                              </span>
                              {r.is_kev && (
                                <span className="px-1.5 py-0.5 rounded bg-red-100 border border-red-300 text-red-900 text-[10px] font-bold">
                                  CISA KEV
                                </span>
                              )}
                            </div>
                            <span className="text-slate-600">
                              CVSS {r.cvss_score.toFixed(1)} · {r.cwe_id} · Service: <strong>{r.service_id}</strong>
                            </span>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[11px] pt-1 border-t border-slate-200">
                            <div>
                              <span className="text-slate-500">warrant_id / binding:</span>{' '}
                              <span className="font-semibold text-slate-900">
                                {r.warrant_id || 'UNBOUND'} ({r.class_binding_status || 'UNBOUND'})
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">blocker_code:</span>{' '}
                              <span className="font-semibold text-red-900">{r.blocker_code || 'NONE'}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">exploit_vector / purl:</span>{' '}
                              <span className="text-slate-800">
                                {r.exploit_vector || '—'} {r.package_purl ? `· ${r.package_purl}` : ''}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">vulnerable_digest:</span>{' '}
                              <span className="text-slate-800">{shortHash(r.vulnerable_digest, 22)}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">patched_digest:</span>{' '}
                              <span className="text-emerald-900">{r.patched_digest ? shortHash(r.patched_digest, 22) : 'PENDING'}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">bridge / attestation:</span>{' '}
                              <span className="text-slate-800">
                                {r.bridge_id || '—'} / {r.attestation_id || '—'}
                              </span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                {/* 4. Containment Bridges & Lockouts */}
                <section className="border border-slate-200 rounded p-3.5 bg-white">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-800 mb-2">
                    4. Tables: <code className="font-mono">containment_bridges</code> ({drilldown.bridges.length}) &amp;{' '}
                    <code className="font-mono">admission_lockouts</code> ({drilldown.lockouts.length}) &amp;{' '}
                    <code className="font-mono">attestation_records</code> ({drilldown.attestations.length})
                  </div>
                  {drilldown.bridges.length === 0 && drilldown.lockouts.length === 0 && drilldown.attestations.length === 0 ? (
                    <div className="text-xs font-mono text-slate-500">No active/historical bridges, lockouts, or OSCAL attestations.</div>
                  ) : (
                    <div className="space-y-2 text-xs font-mono">
                      {drilldown.bridges.map((b) => (
                        <div key={b.bridge_id} className="border border-slate-200 rounded p-2.5 bg-slate-50">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <strong>{b.bridge_id}</strong> · {b.bridge_type} · Status: <strong>{b.status}</strong> · Service: {b.service_id} ·
                              Reason: {b.blocker_reason_code}
                            </div>
                            <button
                              type="button"
                              onClick={() => setExpandedBridgeID(expandedBridgeID === b.bridge_id ? null : b.bridge_id)}
                              className="px-2 py-0.5 rounded border border-slate-300 bg-white hover:bg-slate-100 text-[11px] font-semibold"
                            >
                              {expandedBridgeID === b.bridge_id ? 'Hide Manifest' : 'Inspect Policy Manifest'}
                            </button>
                          </div>
                          {expandedBridgeID === b.bridge_id && (
                            <pre className="mt-2 p-2.5 rounded bg-slate-950 text-slate-100 text-[11px] overflow-x-auto max-h-56">
                              {b.cilium_manifest_yaml}
                            </pre>
                          )}
                        </div>
                      ))}
                      {drilldown.lockouts.map((l) => (
                        <div key={l.lockout_id} className="border border-slate-200 rounded p-2 bg-slate-50">
                          Lockout <strong>{l.policy_name || l.lockout_id}</strong> · Service: {l.service_id} · Banned Digest:{' '}
                          {shortHash(l.banned_digest, 20)} · Enforced: {new Date(l.enforced_at).toLocaleString()}
                        </div>
                      ))}
                      {drilldown.attestations.map((a) => (
                        <div key={a.attestation_id} className="border border-emerald-300 rounded p-2 bg-emerald-50 text-emerald-950">
                          OSCAL 1.1.2 POA&amp;M <strong>{a.attestation_id}</strong> · Closure:{' '}
                          <strong>{a.closure_completeness || 'FULL'}</strong> · EntryHash: {shortHash(a.entry_hash, 20)} · Minted:{' '}
                          {new Date(a.minted_at).toLocaleString()}
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                {/* 5. WORM Remediation Traces */}
                <section className="border border-slate-200 rounded p-3.5 bg-white">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-800 mb-2">
                    5. Table: <code className="font-mono">remediation_traces</code> ({drilldown.traces.length} WORM events)
                  </div>
                  {drilldown.traces.length === 0 ? (
                    <div className="text-xs font-mono text-slate-500">No WORM trace events recorded for this CVE.</div>
                  ) : (
                    <div className="space-y-1.5 max-h-64 overflow-y-auto">
                      {drilldown.traces.map((t, i) => (
                        <div key={t.trace_id || i} className="border border-slate-200 rounded p-2 bg-slate-50 text-[11px] font-mono">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span>
                              <strong>
                                #{i + 1} [{t.engine}] {t.step_code}
                              </strong>{' '}
                              · rem: {t.remediation_id} · actor: {t.actor_or_token}
                            </span>
                            <span className={t.outcome === 'PASS' ? 'text-emerald-800 font-bold' : 'text-red-800 font-bold'}>
                              {t.outcome} · sha256:{shortHash(t.evidence_hash, 16)}
                            </span>
                          </div>
                          {t.fields && Object.keys(t.fields).length > 0 && (
                            <div className="text-slate-600 mt-1 break-all">fields: {JSON.stringify(t.fields)}</div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            ) : null}
          </div>
        ) : (
          /* Master Table Explorer View */
          <div className="flex-1 flex flex-col overflow-hidden bg-white">
            {/* Tabs & Search Controls */}
            <div className="px-5 py-3 border-b border-slate-200 space-y-2.5 bg-slate-50">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      setTab('all');
                      setOffset(0);
                    }}
                    className={`px-3 py-1.5 rounded text-xs font-mono font-bold border ${
                      tab === 'all'
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                    }`}
                  >
                    All Tables (
                    {(
                      (summary?.pipeline_remediation_count ?? 0) +
                      (summary?.osv_advisory_count ?? 0) +
                      (summary?.cisa_kev_catalog_count ?? 0)
                    ).toLocaleString()}
                    )
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setTab('pipeline');
                      setOffset(0);
                    }}
                    className={`px-3 py-1.5 rounded text-xs font-mono font-bold border ${
                      tab === 'pipeline'
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                    }`}
                  >
                    1. remediation_items ({summary?.pipeline_remediation_count ?? 0})
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setTab('osv');
                      setOffset(0);
                    }}
                    className={`px-3 py-1.5 rounded text-xs font-mono font-bold border ${
                      tab === 'osv'
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                    }`}
                  >
                    2. osv_advisories ({summary?.osv_advisory_count ?? 0})
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setTab('kev');
                      setOffset(0);
                    }}
                    className={`px-3 py-1.5 rounded text-xs font-mono font-bold border ${
                      tab === 'kev'
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'
                    }`}
                  >
                    3. cisa_kev_catalog ({(summary?.cisa_kev_catalog_count ?? 0).toLocaleString()})
                  </button>
                </div>

                <div className="text-xs font-mono text-slate-600">
                  Showing {totalRows.toLocaleString()} matching record{totalRows === 1 ? '' : 's'} — click any row or press Enter to drill down
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <div className="relative flex-1 min-w-[260px]">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
                  <input
                    type="text"
                    aria-label="Search CVE database records"
                    value={search}
                    onChange={(e) => {
                      // Normalize Unicode non-breaking hyphens (U+2011 '‑'), en/em-dashes, and zero-width chars immediately on paste/type
                      setSearch(normalizeUnicodeDashesInline(e.target.value));
                      setOffset(0);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && directCandidateID) {
                        e.preventDefault();
                        void openDrilldown(directCandidateID);
                      }
                    }}
                    placeholder="Paste or type any CVE ID (e.g. CVE-2026-150705, Unicode hyphens supported), CWE, workload, or package..."
                    className="w-full pl-8 pr-8 py-1.5 text-xs font-mono border border-slate-300 rounded bg-white text-slate-900"
                  />
                  {search && (
                    <button
                      type="button"
                      aria-label="Clear CVE search"
                      onClick={() => {
                        setSearch('');
                        setOffset(0);
                      }}
                      className="absolute right-2 top-2 text-slate-400 hover:text-slate-700"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                {directCandidateID && (
                  <button
                    type="button"
                    onClick={() => void openDrilldown(directCandidateID)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-white text-xs font-mono font-bold shrink-0"
                  >
                    <span>Drill Down: {directCandidateID}</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}

                {tab !== 'kev' && (
                  <label className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={kevOnly}
                      onChange={(e) => {
                        setKevOnly(e.target.checked);
                        setOffset(0);
                      }}
                    />
                    <span>CISA KEV Only</span>
                  </label>
                )}

                {(tab === 'kev' || tab === 'all') && (
                  <>
                    <label className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={ransomwareOnly}
                        onChange={(e) => {
                          setRansomwareOnly(e.target.checked);
                          setOffset(0);
                        }}
                      />
                      <span>Known Ransomware</span>
                    </label>
                    <label className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={inPipelineOnly}
                        onChange={(e) => {
                          setInPipelineOnly(e.target.checked);
                          setOffset(0);
                        }}
                      />
                      <span>Active in Pipeline</span>
                    </label>
                  </>
                )}
              </div>

              {normalizedQuery && search.trim() && normalizedQuery.toLowerCase() !== search.trim().toLowerCase() && (
                <div className="text-[11px] font-mono text-slate-600">
                  Normalized pasted query → <strong className="text-slate-900">{normalizedQuery}</strong>
                </div>
              )}
            </div>

            {listError && (
              <div role="alert" className="m-4 p-3 rounded border border-red-300 bg-red-50 text-red-900 text-xs font-mono">
                {listError}
              </div>
            )}

            {/* Table Body */}
            <div className="flex-1 overflow-y-auto px-5 py-3 space-y-5">
              {loadingList ? (
                <div className="py-12 text-center text-xs font-mono text-slate-500">Querying PostgreSQL...</div>
              ) : tab === 'all' ? (
                pipelineRows.length === 0 && osvRows.length === 0 && kevRows.length === 0 ? (
                  <div className="py-10 text-center space-y-3">
                    <div className="text-xs font-mono text-slate-600">
                      0 matching rows across <code className="font-mono">remediation_items</code>,{' '}
                      <code className="font-mono">osv_advisories</code>, and <code className="font-mono">cisa_kev_catalog</code>
                      {normalizedQuery ? ` for "${normalizedQuery}"` : ''}.
                    </div>
                    {directCandidateID && (
                      <div className="flex items-center justify-center gap-2">
                        <button
                          type="button"
                          onClick={() => void openDrilldown(directCandidateID)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-300 bg-slate-50 hover:bg-slate-100 text-slate-900 text-xs font-mono font-semibold"
                        >
                          <span>Inspect 9-Table DB Status for {directCandidateID}</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </button>
                        {directCandidateID.startsWith('CVE-') && (
                          <a
                            href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(directCandidateID)}`}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 text-xs font-mono"
                          >
                            <span>View {directCandidateID} on NIST NVD</span>
                            <ExternalLink className="w-3.5 h-3.5" />
                          </a>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="space-y-5">
                    {pipelineRows.length > 0 && (
                      <div>
                        <div className="text-[11px] font-bold font-mono uppercase tracking-wider text-slate-700 mb-1.5">
                          1. remediation_items ({pipelineRows.length} match{pipelineRows.length === 1 ? '' : 'es'})
                        </div>
                        {renderPipelineTable()}
                      </div>
                    )}
                    {osvRows.length > 0 && (
                      <div>
                        <div className="text-[11px] font-bold font-mono uppercase tracking-wider text-slate-700 mb-1.5">
                          2. osv_advisories ({osvRows.length} match{osvRows.length === 1 ? '' : 'es'})
                        </div>
                        {renderOSVTable()}
                      </div>
                    )}
                    {kevRows.length > 0 && (
                      <div>
                        <div className="text-[11px] font-bold font-mono uppercase tracking-wider text-slate-700 mb-1.5">
                          3. cisa_kev_catalog ({kevTotalRows.toLocaleString()} match{kevTotalRows === 1 ? '' : 'es'})
                        </div>
                        {renderKEVTable()}
                      </div>
                    )}
                  </div>
                )
              ) : tab === 'pipeline' ? (
                pipelineRows.length === 0 ? (
                  <div className="py-12 text-center text-xs font-mono text-slate-500">No matching rows in remediation_items.</div>
                ) : (
                  renderPipelineTable()
                )
              ) : tab === 'osv' ? (
                osvRows.length === 0 ? (
                  <div className="py-12 text-center text-xs font-mono text-slate-500">No matching rows in osv_advisories.</div>
                ) : (
                  renderOSVTable()
                )
              ) : kevRows.length === 0 ? (
                <div className="py-12 text-center text-xs font-mono text-slate-500">No matching rows in cisa_kev_catalog.</div>
              ) : (
                renderKEVTable()
              )}
            </div>

            {/* Pagination Footer for CISA KEV Catalog */}
            {(tab === 'kev' || tab === 'all') && kevTotalRows > limit && (
              <div className="px-5 py-2.5 border-t border-slate-200 bg-slate-50 flex items-center justify-between text-xs font-mono">
                <span className="text-slate-600">
                  CISA KEV Rows {offset + 1}–{Math.min(offset + limit, kevTotalRows)} of {kevTotalRows.toLocaleString()}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - limit))}
                    className="px-2.5 py-1 rounded border border-slate-300 bg-white hover:bg-slate-100 disabled:opacity-50 text-slate-800 font-semibold"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={offset + limit >= kevTotalRows}
                    onClick={() => setOffset(offset + limit)}
                    className="px-2.5 py-1 rounded border border-slate-300 bg-white hover:bg-slate-100 disabled:opacity-50 text-slate-800 font-semibold"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
