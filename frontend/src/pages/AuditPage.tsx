import { useEffect, useState } from "react";
import { api, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";

interface ChainEntry {
  [key: string]: unknown;
}

function downloadBlob(data: Blob, filename: string) {
  const url = URL.createObjectURL(data);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const REPORT_TYPES = ["daily", "monthly", "incident"] as const;

function ComplianceReportCard() {
  const [loadingType, setLoadingType] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function download(reportType: string) {
    setLoadingType(reportType);
    setError(null);
    try {
      const res = await api.get("/audit/report", {
        params: { report_type: reportType },
        responseType: "blob",
      });
      downloadBlob(res.data as Blob, `glba_${reportType}_report.pdf`);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Report generation failed"));
    } finally {
      setLoadingType(null);
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-3">Compliance report</h2>
      <div className="flex gap-3">
        {REPORT_TYPES.map((rt) => (
          <Button key={rt} variant="secondary" onClick={() => download(rt)} disabled={loadingType !== null}>
            {loadingType === rt ? "Generating…" : rt[0].toUpperCase() + rt.slice(1)}
          </Button>
        ))}
      </div>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
    </Card>
  );
}

function EvidencePackageCard() {
  const [regulationIds, setRegulationIds] = useState<string[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [sign, setSign] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signingWarning, setSigningWarning] = useState<string | null>(null);

  useEffect(() => {
    api
      .get<string[]>("/regulations")
      .then((res) => setRegulationIds(res.data))
      .catch(() => setRegulationIds([]));
  }, []);

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function exportEvidence() {
    setLoading(true);
    setError(null);
    setSigningWarning(null);
    try {
      const res = await api.post(
        "/audit/evidence",
        { regulations: selected.size > 0 ? Array.from(selected) : undefined, sign },
        { responseType: "blob" }
      );
      // The package can come back unsigned even when signing was requested —
      // e.g. no institutional key exists. Say so rather than handing over a
      // bundle that looks signed and is not.
      if (sign && res.headers["x-complychain-signed"] === "false") {
        setSigningWarning(
          res.headers["x-complychain-signing-error"] ||
            "The package was exported without a signature."
        );
      }
      downloadBlob(res.data as Blob, "complychain_evidence.zip");
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Evidence export failed"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-3">Evidence package</h2>
      <div className="flex flex-wrap gap-3 mb-3">
        {regulationIds.map((id) => (
          <label key={id} className="flex items-center gap-1 text-sm text-slate-700">
            <input type="checkbox" checked={selected.has(id)} onChange={() => toggle(id)} />
            {id}
          </label>
        ))}
      </div>
      <label className="flex items-center gap-2 text-sm text-slate-700 mb-3">
        <input type="checkbox" checked={sign} onChange={(e) => setSign(e.target.checked)} />
        Sign manifest
      </label>
      <p className="text-xs text-slate-500 mb-3">
        {selected.size === 0 ? "No regulations selected — exports all." : `Exporting: ${Array.from(selected).join(", ")}`}
      </p>
      <Button onClick={exportEvidence} disabled={loading}>
        {loading ? "Exporting…" : "Export evidence package"}
      </Button>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {signingWarning && (
        <p className="text-sm text-amber-700 mt-2">
          Exported <span className="font-semibold">unsigned</span>: {signingWarning}
        </p>
      )}
    </Card>
  );
}

export function AuditPage() {
  const [status, setStatus] = useState<Record<string, unknown> | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [entries, setEntries] = useState<ChainEntry[] | null>(null);
  const [chainError, setChainError] = useState<string | null>(null);
  const [coverage, setCoverage] = useState<{ coverage: number; merkle_root: string; entries: number } | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      setLoading(true);
      try {
        const res = await api.get("/audit/status");
        setStatus(res.data);
      } catch (err: unknown) {
        setStatusError(getApiErrorMessage(err, "Could not load audit status"));
      }
      try {
        const res = await api.get("/audit/coverage");
        setCoverage(res.data);
      } catch {
        // Coverage is supplementary to the status verdict.
      }
      try {
        const res = await api.get("/audit/chain");
        setEntries(Array.isArray(res.data) ? res.data : res.data.entries ?? []);
      } catch (err: unknown) {
        setChainError(getApiErrorMessage(err, "Could not load audit chain"));
      }
      setLoading(false);
    }
    load();
  }, []);

  const isValid =
    status && Object.entries(status).some(([k, v]) => /valid|ok|healthy/i.test(k) && v === true);

  // "Not started yet" and "tampered with" are very different things for an
  // audit log, and a fresh deployment showed the alarming one. An empty chain
  // is reported as its own neutral state.
  const totalEntries = typeof status?.total_entries === "number" ? status.total_entries : null;
  const isUninitialised = !isValid && totalEntries === 0;

  const columns = entries && entries.length > 0 ? Object.keys(entries[0]) : [];

  return (
    <div className="p-4 sm:p-6 max-w-5xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">Audit</h1>
      {loading && <p className="text-slate-500 text-sm">Loading…</p>}
      <Card className="mb-6">
        <h2 className="font-semibold text-slate-900 mb-2">Chain status</h2>
        {statusError && <p className="text-sm text-red-600">{statusError}</p>}
        {status && (
          <>
            <span
              className={`inline-block text-xs font-semibold px-2 py-1 rounded mb-2 ${
                isValid
                  ? "bg-green-100 text-green-800"
                  : isUninitialised
                    ? "bg-slate-100 text-slate-700"
                    : "bg-red-100 text-red-800"
              }`}
            >
              {isValid
                ? "Chain valid"
                : isUninitialised
                  ? "No audit chain yet"
                  : "Chain broken or unverifiable"}
            </span>
            {isUninitialised && (
              <p className="text-sm text-slate-600 mb-2">
                Nothing has been recorded yet. The chain is created the first time a
                transaction is scanned.
              </p>
            )}
            {coverage && (
              <p className="text-sm text-slate-700 mb-2">
                Coverage: {coverage.coverage}% · {coverage.entries} entr{coverage.entries === 1 ? "y" : "ies"} ·{" "}
                <span className="font-mono text-xs break-all">{coverage.merkle_root.slice(0, 24)}…</span>
              </p>
            )}
            <pre className="bg-slate-50 p-3 rounded text-xs overflow-x-auto">
              {JSON.stringify(status, null, 2)}
            </pre>
          </>
        )}
      </Card>
      <ComplianceReportCard />
      <EvidencePackageCard />
      <Card>
        <h2 className="font-semibold text-slate-900 mb-2">Chain entries</h2>
        {chainError && <p className="text-sm text-red-600">{chainError}</p>}
        {entries && entries.length === 0 && <p className="text-slate-500 text-sm">No entries.</p>}
        {entries && entries.length > 0 && (
          <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200">
                  {columns.map((col) => (
                    <th key={col} className="text-left py-2 pr-4 font-medium text-slate-700">
                      {col}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {entries.map((entry, i) => (
                  <tr key={i} className="border-b border-slate-100">
                    {columns.map((col) => (
                      <td key={col} className="py-2 pr-4 text-slate-700 max-w-xs truncate">
                        {typeof entry[col] === "object" ? JSON.stringify(entry[col]) : String(entry[col])}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
