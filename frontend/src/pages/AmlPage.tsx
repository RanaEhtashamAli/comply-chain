import { useEffect, useState } from "react";
import { api, downloadFile, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input, Textarea } from "@/components/ui/Input";
import type { AmlPattern, AmlPatterns } from "@/types";

const SAMPLE = `[
  {"sender": "acct-1", "receiver": "acct-9", "amount": 4200},
  {"sender": "acct-1", "receiver": "acct-8", "amount": 3800},
  {"sender": "acct-1", "receiver": "acct-7", "amount": 4500}
]`;

const CONFIDENCE_TONE = (c: number) =>
  c >= 0.7 ? "bg-red-100 text-red-800" : c >= 0.5 ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-700";

function PatternCard({ pattern }: { pattern: AmlPattern }) {
  return (
    <Card className="mb-3">
      <div className="flex items-start justify-between gap-3">
        <h3 className="font-semibold text-slate-900">{pattern.pattern_type.replace(/_/g, " ")}</h3>
        <span className={`shrink-0 text-xs font-semibold px-2 py-1 rounded ${CONFIDENCE_TONE(pattern.confidence)}`}>
          {(pattern.confidence * 100).toFixed(0)}% confidence
        </span>
      </div>
      <p className="mt-2 text-sm text-slate-700">{pattern.description}</p>
      <p className="mt-2 text-xs text-slate-500 break-words">
        Entities: {pattern.entities.join(", ")}
      </p>
      <p className="text-xs text-slate-500">
        {pattern.transaction_ids.length} transaction(s) involved
      </p>
    </Card>
  );
}

export function AmlPage() {
  const [patterns, setPatterns] = useState<AmlPatterns | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [raw, setRaw] = useState("");
  const [addError, setAddError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);

  const [entityId, setEntityId] = useState("");
  const [entityRisk, setEntityRisk] = useState<number | null>(null);
  const [entityError, setEntityError] = useState<string | null>(null);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.get<AmlPatterns>("/aml/patterns");
      setPatterns(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load AML patterns"));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function addTransactions() {
    setAddError(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      setAddError("Invalid JSON — expected an array of transactions.");
      return;
    }
    if (!Array.isArray(parsed)) {
      setAddError("Expected a JSON array of transactions.");
      return;
    }
    setAdding(true);
    try {
      await api.post("/aml/transactions", { transactions: parsed });
      setRaw("");
      await refresh();
    } catch (err: unknown) {
      setAddError(getApiErrorMessage(err, "Could not add transactions"));
    } finally {
      setAdding(false);
    }
  }

  async function lookupEntity() {
    setEntityError(null);
    setEntityRisk(null);
    try {
      const res = await api.get<{ risk: number }>(
        `/aml/entities/${encodeURIComponent(entityId)}/risk`
      );
      setEntityRisk(res.data.risk);
    } catch (err: unknown) {
      setEntityError(getApiErrorMessage(err, "Could not look up entity risk"));
    }
  }

  async function resetGraph() {
    if (
      !window.confirm(
        "This clears the entire accumulated transaction graph, on disk as well as in memory. Detected patterns will be lost. Continue?"
      )
    )
      return;
    try {
      await api.delete("/aml/graph");
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not reset the graph"));
    }
  }

  async function exportGexf() {
    setError(null);
    try {
      await downloadFile("/aml/export.gexf", "aml-graph.gexf");
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not export the graph"));
    }
  }

  return (
    <div className="p-4 sm:p-6 max-w-4xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">AML patterns</h1>
      <p className="text-sm text-slate-600 mb-4">
        Cross-transaction detection: structuring, layering, fan-out and common
        beneficiary. The graph accumulates every scanned transaction and persists
        across restarts, so patterns build up over time rather than being limited
        to one batch.
      </p>

      <Card className="mb-6">
        <h2 className="font-semibold text-slate-900 mb-3">Add transactions</h2>
        <Textarea
          rows={6}
          placeholder={SAMPLE}
          value={raw}
          onChange={(e) => setRaw(e.target.value)}
        />
        <p className="text-xs text-slate-500 mt-2">
          Each entry accepts <code>sender</code>/<code>receiver</code> or{" "}
          <code>originator</code>/<code>beneficiary</code>, plus{" "}
          <code>amount</code> and an optional <code>timestamp</code>.
        </p>
        {addError && <p className="text-sm text-red-600 mt-2">{addError}</p>}
        <Button className="mt-3" onClick={addTransactions} disabled={adding || !raw}>
          {adding ? "Adding…" : "Add to graph"}
        </Button>
      </Card>

      <Card className="mb-6">
        <h2 className="font-semibold text-slate-900 mb-3">Entity risk</h2>
        <div className="flex flex-wrap gap-3 items-end">
          <label className="text-sm text-slate-700 space-y-1">
            <span className="block">Entity ID</span>
            <Input value={entityId} onChange={(e) => setEntityId(e.target.value)} />
          </label>
          <Button variant="secondary" onClick={lookupEntity} disabled={!entityId}>
            Look up
          </Button>
        </div>
        {entityError && <p className="text-sm text-red-600 mt-2">{entityError}</p>}
        {entityRisk !== null && (
          <p className="text-sm text-slate-700 mt-2">
            Risk for <span className="font-mono">{entityId}</span>:{" "}
            <span className="font-semibold">{entityRisk.toFixed(2)}</span>{" "}
            <span className="text-xs text-slate-500">(0–1)</span>
          </p>
        )}
      </Card>

      <div className="flex flex-wrap gap-3 mb-4">
        <Button variant="secondary" onClick={refresh} disabled={loading}>
          {loading ? "Refreshing…" : "Refresh patterns"}
        </Button>
        <Button variant="secondary" onClick={exportGexf}>
          Export GEXF
        </Button>
        <Button variant="secondary" onClick={resetGraph}>
          Reset graph
        </Button>
      </div>

      {error && <p className="text-sm text-red-600 mb-3">{error}</p>}

      {patterns && patterns.pattern_count === 0 && (
        <Card>
          <p className="text-sm text-slate-600">
            No patterns detected yet. Patterns need several related transactions —
            for example, three or more sub-$10,000 transfers from one account
            totalling over $10,000, or one account paying five or more distinct
            beneficiaries.
          </p>
        </Card>
      )}

      {patterns?.patterns.map((p, i) => (
        <PatternCard key={`${p.pattern_type}-${i}`} pattern={p} />
      ))}
    </div>
  );
}
