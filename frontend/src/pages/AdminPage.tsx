import { useEffect, useState } from "react";
import { api, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input, Textarea } from "@/components/ui/Input";
import type {
  BenchmarkResult,
  ComplianceCheckResult,
  GlbaSections,
  ComplianceRow,
  SanctionsStatus,
  TrainModelResult,
  ValidateRulesResult,
} from "@/types";

/**
 * One sanctions source. Distinguishes "live" from "fell back to static data"
 * from "never attempted" — these used to be reported as a hardcoded
 * "configured" for OFAC, UNSC and UK regardless of what actually loaded.
 */
function SourceLine({
  label,
  live,
  notAttempted = "not attempted",
}: {
  label: string;
  live: boolean | null;
  notAttempted?: string;
}) {
  const text = live === true ? "live" : live === false ? "stale — using fallback data" : notAttempted;
  const tone =
    live === true ? "text-green-700" : live === false ? "text-amber-700" : "text-slate-500";
  return (
    <p>
      {label}: <span className={tone}>{text}</span>
    </p>
  );
}

function SanctionsStatusCard() {
  const [status, setStatus] = useState<SanctionsStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .get<SanctionsStatus>("/sanctions-status")
      .then((res) => setStatus(res.data))
      .catch((err) => setError(getApiErrorMessage(err, "Could not load sanctions status")));
  }, []);

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-2">Sanctions status</h2>
      {error && <p className="text-sm text-red-600">{error}</p>}
      {status && (
        <div className="text-sm text-slate-700 space-y-1">
          <p>Cache status: {status.sanctions_cache_status}</p>
          <SourceLine label="OFAC list" live={status.ofac_live} />
          <SourceLine label="UNSC list" live={status.unsc_live} />
          <SourceLine label="UK list" live={status.uk_live} />
          <SourceLine
            label="FinCEN list"
            live={status.fincen_live}
            notAttempted={
              status.fincen_api_key_configured ? "not attempted" : "no API key configured"
            }
          />
        </div>
      )}
    </Card>
  );
}

function RuleValidatorCard() {
  const [yamlContent, setYamlContent] = useState("");
  const [result, setResult] = useState<ValidateRulesResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function validate() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.post<ValidateRulesResult>("/rules/validate", { yaml_content: yamlContent });
      setResult(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not parse YAML"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-3">Rule validator</h2>
      <Textarea
        rows={8}
        placeholder={'rules:\n  - name: high_value\n    condition: "amount > 10000"\n    risk_weight: 40\n    flag: HIGH_VALUE\n    severity: HIGH'}
        value={yamlContent}
        onChange={(e) => setYamlContent(e.target.value)}
      />
      <Button className="mt-3" onClick={validate} disabled={loading || !yamlContent}>
        {loading ? "Validating…" : "Validate"}
      </Button>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {result && (
        <div className="mt-3 text-sm">
          {result.valid ? (
            <p className="text-green-700">{result.rule_count} rule(s) valid.</p>
          ) : (
            <ul className="list-disc list-inside text-red-600">
              {result.errors.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
}

function BenchmarkCard() {
  const [samples, setSamples] = useState(100);
  const [algorithm, setAlgorithm] = useState("dilithium3");
  // Populated from /keys/algorithms rather than hardcoded: the build decides
  // what is really available, and a static list is how RSA timings ended up
  // labelled "dilithium3".
  const [options, setOptions] = useState<string[]>(["dilithium3", "rsa"]);

  useEffect(() => {
    api
      .get<{ algorithms: { name: string }[] }>("/keys/algorithms")
      .then((r) => {
        const names = r.data.algorithms.map((a) => a.name);
        if (names.length) {
          setOptions(names);
          setAlgorithm(names[0]);
        }
      })
      .catch(() => {
        // Keep the fallback list; the benchmark still reports what actually ran.
      });
  }, []);
  const [result, setResult] = useState<BenchmarkResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.post<BenchmarkResult>("/benchmark", {
        samples: Math.min(samples, 500),
        algorithm,
      });
      setResult(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Benchmark failed"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-3">Benchmark</h2>
      <div className="flex gap-3 items-end flex-wrap">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Samples (max 500)</span>
          <Input
            type="number"
            min={1}
            max={500}
            value={samples}
            onChange={(e) => setSamples(Number(e.target.value))}
          />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Algorithm</span>
          <select
            className="px-3 py-2 bg-white text-slate-900 border border-slate-300 rounded-md text-sm"
            value={algorithm}
            onChange={(e) => setAlgorithm(e.target.value)}
          >
            {options.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </label>
        <Button onClick={run} disabled={loading}>
          {loading ? "Running…" : "Run benchmark"}
        </Button>
      </div>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {result?.fallback_active && (
        <p className="text-sm text-amber-700 mt-2">
          {result.requested_algorithm} is unavailable on this deployment (liboqs is not
          installed) — these timings are for {result.effective_algorithm}, not a
          post-quantum algorithm.
        </p>
      )}
      {result && !result.fallback_active && result.effective_algorithm && (
        <p className="text-xs text-slate-500 mt-2">
          Measured with {result.effective_algorithm}.
        </p>
      )}
      {result && (
        <table className="mt-3 text-sm">
          <thead>
            <tr className="border-b border-slate-200">
              <th className="text-left py-1 pr-4 font-medium text-slate-700">Operation</th>
              <th className="text-left py-1 pr-4 font-medium text-slate-700">Avg (ms)</th>
              <th className="text-left py-1 pr-4 font-medium text-slate-700">Samples</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td className="py-1 pr-4">Key generation</td>
              <td className="py-1 pr-4">{result.key_generation.avg_ms.toFixed(3)}</td>
              <td className="py-1 pr-4">{result.key_generation.samples}</td>
            </tr>
            <tr>
              <td className="py-1 pr-4">Signing</td>
              <td className="py-1 pr-4">{result.signing.avg_ms.toFixed(3)}</td>
              <td className="py-1 pr-4">{result.signing.samples}</td>
            </tr>
          </tbody>
        </table>
      )}
    </Card>
  );
}

function LiveComplianceCheckCard() {
  const [result, setResult] = useState<ComplianceCheckResult | null>(null);
  const [sections, setSections] = useState<GlbaSections | null>(null);
  const [matrix, setMatrix] = useState<{ controls: Record<string, { section: string; title: string; status: string }> } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.post<ComplianceCheckResult>("/compliance/check", {
        institution_name: "ComplyChain Institution",
      });
      setResult(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Compliance check failed"));
    } finally {
      setLoading(false);
    }
  }

  async function downloadText() {
    setError(null);
    try {
      const res = await api.post(
        "/compliance/check",
        { institution_name: "ComplyChain Institution", fmt: "text" },
        { responseType: "blob" }
      );
      const url = URL.createObjectURL(res.data as Blob);
      try {
        const a = document.createElement("a");
        a.href = url;
        a.download = "glba-compliance-report.txt";
        a.click();
      } finally {
        URL.revokeObjectURL(url);
      }
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not render the report as text"));
    }
  }

  async function loadSections() {
    setError(null);
    try {
      const res = await api.get<GlbaSections>("/compliance/glba/sections");
      setSections(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load the section map"));
    }
  }

  const tone = (status: string) =>
    status === "COMPLIANT"
      ? "bg-green-100 text-green-800"
      : status === "PARTIAL"
        ? "bg-amber-100 text-amber-800"
        : "bg-red-100 text-red-800";

  async function loadMatrix() {
    setError(null);
    try {
      const res = await api.get<{ controls: Record<string, { section: string; title: string; status: string }> }>(
        "/compliance/matrix"
      );
      setMatrix(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load the control matrix"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Live compliance check</h2>
      <p className="text-xs text-slate-500 mb-3">
        Assesses the 13 GLBA §314.4 controls against live environment and
        filesystem state. Distinct from the checklist below, which only reflects
        a local config.yaml.
      </p>
      <div className="flex flex-wrap gap-3">
        <Button onClick={run} disabled={loading}>
          {loading ? "Assessing…" : "Run compliance check"}
        </Button>
        <Button variant="secondary" onClick={loadMatrix}>
          Load control matrix
        </Button>
        <Button variant="secondary" onClick={downloadText}>
          Download as text
        </Button>
        <Button variant="secondary" onClick={loadSections}>
          §314.4 section map
        </Button>
      </div>
      {sections && (
        <div className="mt-3">
          {!sections.requirements_table_complete && (
            <p className="text-sm text-red-600 mb-2">
              This build's requirements table does not cover all thirteen §314.4
              sections — a defect in the software, not in your compliance posture.
            </p>
          )}
          <table className="min-w-full text-sm block overflow-x-auto sm:table">
            <thead>
              <tr className="border-b border-slate-200">
                <th className="text-left py-2 pr-4 font-medium text-slate-700">Control</th>
                <th className="text-left py-2 pr-4 font-medium text-slate-700">Section</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(sections.sections).map(([control, section]) => (
                <tr key={control} className="border-b border-slate-100">
                  <td className="py-2 pr-4 text-slate-700">{control}</td>
                  <td className="py-2 pr-4 text-slate-700">{section}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {matrix && (
        <pre className="bg-slate-50 p-3 rounded text-xs overflow-x-auto mt-3">
          {JSON.stringify(matrix.controls, null, 2)}
        </pre>
      )}
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {result && (
        <div className="mt-3">
          <p className="text-sm text-slate-700 mb-2">
            Overall:{" "}
            <span className={`text-xs font-semibold px-2 py-1 rounded ${tone(result.overall_status)}`}>
              {result.overall_status}
            </span>{" "}
            <span className="text-slate-500">
              · risk {result.risk_score.toFixed(2)} · assessed{" "}
              {result.report_date.slice(0, 10)}
            </span>
          </p>
          <table className="min-w-full text-sm block overflow-x-auto sm:table">
            <thead>
              <tr className="border-b border-slate-200">
                <th className="text-left py-2 pr-4 font-medium text-slate-700">Section</th>
                <th className="text-left py-2 pr-4 font-medium text-slate-700">Control</th>
                <th className="text-left py-2 pr-4 font-medium text-slate-700">Status</th>
                <th className="text-left py-2 pr-4 font-medium text-slate-700">Findings</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(result.controls).map(([id, c]) => (
                <tr key={id} className="border-b border-slate-100">
                  <td className="py-2 pr-4 text-slate-700">{c.section}</td>
                  <td className="py-2 pr-4 text-slate-700">{c.title}</td>
                  <td className="py-2 pr-4">
                    <span className={`text-xs font-semibold px-2 py-1 rounded ${tone(c.status)}`}>
                      {c.status}
                    </span>
                  </td>
                  <td className="py-2 pr-4 text-slate-600">
                    {c.findings.length > 0 ? c.findings.join("; ") : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {result.recommendations.length > 0 && (
            <ul className="mt-3 list-disc list-inside text-sm text-slate-600">
              {result.recommendations.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
}

function ComplianceChecklistCard() {
  const [rows, setRows] = useState<ComplianceRow[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .get<ComplianceRow[]>("/compliance/show")
      .then((res) => setRows(res.data))
      .catch((err) => setError(getApiErrorMessage(err, "Could not load compliance checklist")));
  }, []);

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-2">Compliance checklist</h2>
      <p className="text-xs text-slate-500 mb-3">
        Reflects a local config.yaml this deployment doesn't have — every row shows unconfigured
        until one exists.
      </p>
      {error && <p className="text-sm text-red-600">{error}</p>}
      {rows.length > 0 && (
        <table className="min-w-full text-sm block overflow-x-auto sm:table">
          <thead>
            <tr className="border-b border-slate-200">
              <th className="text-left py-2 pr-4 font-medium text-slate-700">Section</th>
              <th className="text-left py-2 pr-4 font-medium text-slate-700">Description</th>
              <th className="text-left py-2 pr-4 font-medium text-slate-700">Module</th>
              <th className="text-left py-2 pr-4 font-medium text-slate-700">Configured</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.section} className="border-b border-slate-100">
                <td className="py-2 pr-4 text-slate-700">{row.section}</td>
                <td className="py-2 pr-4 text-slate-700">{row.description}</td>
                <td className="py-2 pr-4 text-slate-700">{row.module}</td>
                <td className="py-2 pr-4">
                  <span
                    className={`text-xs font-semibold px-2 py-1 rounded ${
                      row.configured ? "bg-green-100 text-green-800" : "bg-amber-100 text-amber-800"
                    }`}
                  >
                    {row.configured ? "Yes" : "No"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function TrainModelCard() {
  const [trainingFile, setTrainingFile] = useState<File | null>(null);
  const [validationFile, setValidationFile] = useState<File | null>(null);
  const [result, setResult] = useState<TrainModelResult | null>(null);
  const [validation, setValidation] = useState<{ valid: boolean; samples: number; required_keys: string[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function validateSource() {
    if (!trainingFile) return;
    setError(null);
    setValidation(null);
    try {
      const form = new FormData();
      form.append("training_data", trainingFile);
      const res = await api.post<{ valid: boolean; samples: number; required_keys: string[] }>(
        "/train-model/validate-source",
        form
      );
      setValidation(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Validation failed"));
    }
  }

  async function train() {
    if (!trainingFile) return;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const form = new FormData();
      form.append("training_data", trainingFile);
      if (validationFile) form.append("validation_data", validationFile);
      const res = await api.post<TrainModelResult>("/train-model", form);
      setResult(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Training failed"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <Card>
      <h2 className="font-semibold text-slate-900 mb-3">Train model</h2>
      <p className="text-xs text-slate-500 mb-3">
        This does not affect live scanning — the model used by /scan is unchanged.
      </p>
      <div className="space-y-2">
        <label className="block text-sm text-slate-700 space-y-1">
          <span>Training data (JSON)</span>
          <input type="file" onChange={(e) => setTrainingFile(e.target.files?.[0] ?? null)} className="block text-sm" />
        </label>
        <label className="block text-sm text-slate-700 space-y-1">
          <span>Validation data (optional, JSON)</span>
          <input type="file" onChange={(e) => setValidationFile(e.target.files?.[0] ?? null)} className="block text-sm" />
        </label>
      </div>
      <div className="flex flex-wrap gap-3 mt-3">
        <Button onClick={train} disabled={!trainingFile || loading}>
          {loading ? "Training…" : "Train"}
        </Button>
        <Button variant="secondary" onClick={validateSource} disabled={!trainingFile}>
          Validate source first
        </Button>
      </div>
      {validation && (
        <p className={`text-sm mt-2 ${validation.valid ? "text-green-700" : "text-red-600"}`}>
          {validation.samples} sample(s) — {validation.valid ? "valid" : "invalid"}; required keys:{" "}
          {validation.required_keys.join(", ")}
        </p>
      )}
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {result && (
        <div className="mt-3 text-sm text-slate-700">
          <p className="mb-1">
            Saved to: <span className="font-mono text-xs">{result.model_path}</span>
          </p>
          <pre className="bg-slate-50 p-2 rounded text-xs overflow-x-auto">
            {JSON.stringify(result.metrics, null, 2)}
          </pre>
        </div>
      )}
    </Card>
  );
}

export function AdminPage() {
  return (
    <div className="p-4 sm:p-6 max-w-3xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">Admin</h1>
      <SanctionsStatusCard />
      <RuleValidatorCard />
      <BenchmarkCard />
      <LiveComplianceCheckCard />
      <ComplianceChecklistCard />
      <TrainModelCard />
    </div>
  );
}
