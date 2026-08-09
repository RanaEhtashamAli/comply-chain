import { useEffect, useState } from "react";
import { api, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input, Textarea } from "@/components/ui/Input";

interface VelocityInfo {
  entity_id: string;
  score: number;
  suspicious: boolean;
  summary: Record<string, number>;
}

interface DriftInfo {
  drift_detected: boolean;
  observations: number;
  summary: Record<string, unknown>;
}

function VelocityCard() {
  const [entityId, setEntityId] = useState("");
  const [info, setInfo] = useState<VelocityInfo | null>(null);
  const [amount, setAmount] = useState(5000);
  const [error, setError] = useState<string | null>(null);

  async function lookup() {
    setError(null);
    try {
      const res = await api.get<VelocityInfo>(
        `/detection/velocity/${encodeURIComponent(entityId)}`
      );
      setInfo(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not read velocity"));
    }
  }

  async function observe() {
    setError(null);
    try {
      const res = await api.post<VelocityInfo>("/detection/velocity/observe", {
        entity_id: entityId,
        amount,
      });
      setInfo({ ...res.data, summary: info?.summary ?? {} });
      await lookup();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not record observation"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Velocity</h2>
      <p className="text-xs text-slate-500 mb-3">
        Transaction rate and volume per entity over a rolling window. Fed
        automatically by every scan, and rebuilt from stored transactions after a
        restart.
      </p>
      <div className="flex flex-wrap gap-3 items-end">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Entity ID</span>
          <Input value={entityId} onChange={(e) => setEntityId(e.target.value)} />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Amount</span>
          <Input type="number" value={amount} onChange={(e) => setAmount(Number(e.target.value))} />
        </label>
        <Button variant="secondary" onClick={lookup} disabled={!entityId}>
          Look up
        </Button>
        <Button onClick={observe} disabled={!entityId}>
          Record observation
        </Button>
      </div>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {info && (
        <div className="mt-3 text-sm text-slate-700">
          <p>
            Score: <span className="font-semibold">{info.score.toFixed(2)}</span>{" "}
            <span
              className={`ml-2 text-xs font-semibold px-2 py-1 rounded ${
                info.suspicious ? "bg-red-100 text-red-800" : "bg-green-100 text-green-800"
              }`}
            >
              {info.suspicious ? "Suspicious" : "Within thresholds"}
            </span>
          </p>
          <pre className="bg-slate-50 p-2 rounded text-xs overflow-x-auto mt-2">
            {JSON.stringify(info.summary, null, 2)}
          </pre>
        </div>
      )}
    </Card>
  );
}

function DriftCard() {
  const [info, setInfo] = useState<DriftInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    setError(null);
    try {
      const res = await api.get<DriftInfo>("/detection/drift");
      setInfo(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not read drift status"));
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function reset() {
    if (!window.confirm("Clear the drift detector's observation history?")) return;
    await api.delete("/detection/drift").catch(() => {});
    await refresh();
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Model drift</h2>
      <p className="text-xs text-slate-500 mb-3">
        Page-Hinkley test over observed risk scores. Drift means the traffic no
        longer resembles what the model was trained on.
      </p>
      {error && <p className="text-sm text-red-600 mb-2">{error}</p>}
      {info && (
        <>
          <span
            className={`inline-block text-xs font-semibold px-2 py-1 rounded mb-2 ${
              info.drift_detected ? "bg-red-100 text-red-800" : "bg-green-100 text-green-800"
            }`}
          >
            {info.drift_detected ? "Drift detected" : "No drift"}
          </span>
          <p className="text-sm text-slate-700">{info.observations} observation(s)</p>
        </>
      )}
      <div className="flex flex-wrap gap-3 mt-3">
        <Button variant="secondary" onClick={refresh}>
          Refresh
        </Button>
        <Button variant="secondary" onClick={reset}>
          Reset
        </Button>
      </div>
    </Card>
  );
}

function EnsembleCard() {
  const [raw, setRaw] = useState("");
  const [fitted, setFitted] = useState<boolean | null>(null);
  const [prediction, setPrediction] = useState<{ anomalous: boolean; score: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .get<{ fitted: boolean }>("/detection/ensemble")
      .then((r) => setFitted(r.data.fitted))
      .catch(() => setFitted(null));
  }, []);

  async function fit() {
    setError(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      setError("Invalid JSON — expected an array of transactions.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<{ fitted: boolean }>("/detection/ensemble/fit", {
        transactions: parsed,
      });
      setFitted(res.data.fitted);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Fit failed"));
    } finally {
      setBusy(false);
    }
  }

  async function predict() {
    setError(null);
    try {
      const res = await api.post<{ anomalous: boolean; score: number }>(
        "/detection/ensemble/predict",
        { tx_data: { amount: 90000, is_high_value: true } }
      );
      setPrediction(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Prediction failed"));
    }
  }

  return (
    <Card>
      <h2 className="font-semibold text-slate-900 mb-1">Ensemble detector</h2>
      <p className="text-xs text-slate-500 mb-3">
        Isolation Forest, Local Outlier Factor and a z-score, combined. Fit it on
        a representative sample of normal traffic.
        {fitted !== null && (
          <span className={fitted ? " text-green-700" : " text-amber-700"}>
            {" "}
            Currently {fitted ? "fitted" : "not fitted"}.
          </span>
        )}
      </p>
      <Textarea
        rows={5}
        placeholder='[{"amount": 120, "timestamp": 1754400000}, ...]'
        value={raw}
        onChange={(e) => setRaw(e.target.value)}
      />
      <div className="flex flex-wrap gap-3 mt-3">
        <Button onClick={fit} disabled={busy || !raw}>
          {busy ? "Fitting…" : "Fit"}
        </Button>
        <Button variant="secondary" onClick={predict} disabled={!fitted}>
          Test a $90,000 transaction
        </Button>
      </div>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {prediction && (
        <p className="text-sm text-slate-700 mt-2">
          {prediction.anomalous ? "Anomalous" : "Normal"} — score{" "}
          {prediction.score.toFixed(3)}
        </p>
      )}
    </Card>
  );
}

function ModelInfoCard() {
  const [info, setInfo] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    api.get("/detection/model-info").then((r) => setInfo(r.data)).catch(() => setInfo(null));
  }, []);

  if (!info) return null;
  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-2">Anomaly model</h2>
      <pre className="bg-slate-50 p-2 rounded text-xs overflow-x-auto">
        {JSON.stringify(info, null, 2)}
      </pre>
    </Card>
  );
}

export function DetectionPage() {
  return (
    <div className="p-4 sm:p-6 max-w-4xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">Detection</h1>
      <ModelInfoCard />
      <VelocityCard />
      <DriftCard />
      <EnsembleCard />
    </div>
  );
}
