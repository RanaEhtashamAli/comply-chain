import { useEffect, useState } from "react";
import { api, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Textarea } from "@/components/ui/Input";

// risk_weight is what moves the score. severity is metadata: a rule with
// severity HIGH and no risk_weight matches and adds nothing, which the old
// sample taught by omission.
const SAMPLE = `rules:
  - name: high_value
    condition: "amount > 10000"
    risk_weight: 40
    flag: HIGH_VALUE
    severity: HIGH
  - name: cross_border_wire
    condition: "is_cross_border and is_wire_transfer"
    risk_weight: 25
    flag: CROSS_BORDER_WIRE
    severity: MEDIUM`;

export function RulesPage() {
  const [yamlContent, setYamlContent] = useState("");
  const [stored, setStored] = useState<{
    stored: boolean;
    rule_count: number;
    saved_at?: string;
    zero_weight_rules?: string[];
  } | null>(null);
  const [txRaw, setTxRaw] = useState('{"amount": 50000, "is_cross_border": true, "is_wire_transfer": true}');
  const [result, setResult] = useState<unknown>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function refresh() {
    try {
      const res = await api.get<{
        stored: boolean;
        rule_count: number;
        yaml_content: string | null;
        saved_at?: string;
        zero_weight_rules?: string[];
      }>("/rules");
      setStored({
        stored: res.data.stored,
        rule_count: res.data.rule_count,
        saved_at: res.data.saved_at,
        zero_weight_rules: res.data.zero_weight_rules,
      });
      if (res.data.yaml_content) setYamlContent(res.data.yaml_content);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load rules"));
    }
  }

  useEffect(() => { refresh(); }, []);

  async function save() {
    setBusy(true); setError(null);
    try {
      await api.put("/rules", { yaml_content: yamlContent });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not save rules"));
    } finally { setBusy(false); }
  }

  async function evaluate() {
    setError(null); setResult(null);
    let tx: unknown;
    try { tx = JSON.parse(txRaw); } catch { setError("Invalid transaction JSON."); return; }
    try {
      const res = await api.post("/rules/evaluate", { tx_data: tx });
      setResult(res.data.result);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Evaluation failed"));
    }
  }

  async function clear() {
    if (!window.confirm("Remove the stored rule set? Scans will stop evaluating rules.")) return;
    await api.delete("/rules").catch(() => {});
    setYamlContent(""); await refresh();
  }

  return (
    <div className="p-4 sm:p-6 max-w-4xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">Rules</h1>
      <p className="text-sm text-slate-600 mb-4">
        The stored rule set is evaluated on every scan, which is what makes
        RULE_TRIGGERED events fire for real traffic. Validation alone never ran
        anything.
      </p>

      <Card className="mb-6">
        <h2 className="font-semibold text-slate-900 mb-3">Rule set</h2>
        {stored && (
          <p className="text-xs text-slate-500 mb-2">
            {stored.stored ? `${stored.rule_count} rule(s) active` : "No rule set stored"}
            {stored.saved_at && ` · saved ${stored.saved_at.slice(0, 19).replace("T", " ")}`}
          </p>
        )}
        {stored?.zero_weight_rules && stored.zero_weight_rules.length > 0 && (
          // Matching without scoring is almost never what someone means, and
          // it is invisible otherwise: the rule fires, added_risk stays 0.
          <p className="text-xs text-amber-700 mb-2">
            No <code>risk_weight</code> on {stored.zero_weight_rules.join(", ")} — these
            match and raise their flag, but add nothing to the risk score.
            <code> severity</code> is metadata; <code>risk_weight</code> is what scores.
          </p>
        )}
        <Textarea rows={10} placeholder={SAMPLE} value={yamlContent} onChange={(e) => setYamlContent(e.target.value)} />
        <div className="flex flex-wrap gap-3 mt-3">
          <Button onClick={save} disabled={busy || !yamlContent}>
            {busy ? "Saving…" : "Validate and save"}
          </Button>
          <Button variant="secondary" onClick={clear}>Clear stored rules</Button>
        </div>
        {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      </Card>

      <Card>
        <h2 className="font-semibold text-slate-900 mb-3">Try a transaction</h2>
        <Textarea rows={4} value={txRaw} onChange={(e) => setTxRaw(e.target.value)} />
        <Button className="mt-3" variant="secondary" onClick={evaluate}>Evaluate</Button>
        {result != null && (
          <pre className="bg-slate-50 p-3 rounded text-xs overflow-x-auto mt-3">
            {JSON.stringify(result, null, 2)}
          </pre>
        )}
      </Card>
    </div>
  );
}
