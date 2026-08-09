import { useEffect, useState } from "react";
import { api, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input, Textarea } from "@/components/ui/Input";

interface SubscriberState {
  webhook_urls: string[];
  webhook_secret_set: boolean;
  slack_webhook_configured: boolean;
  active_emitters: string[];
}

interface BusState {
  subscribers_by_event_type: Record<string, number>;
  total_subscribers: number;
  active_emitters: string[];
}

function SubscribersCard() {
  const [eventTypes, setEventTypes] = useState<string[]>([]);
  const [chosenType, setChosenType] = useState("threat_detected");
  const [state, setState] = useState<SubscriberState | null>(null);
  const [bus, setBus] = useState<BusState | null>(null);
  const [urls, setUrls] = useState("");
  const [secret, setSecret] = useState("");
  const [slack, setSlack] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState<string | null>(null);

  async function refresh() {
    const [s, b] = await Promise.allSettled([
      api.get<SubscriberState>("/events/subscribers"),
      api.get<BusState>("/events/bus"),
    ]);
    if (s.status === "fulfilled") {
      setState(s.value.data);
      setUrls(s.value.data.webhook_urls.join("\n"));
    }
    if (b.status === "fulfilled") setBus(b.value.data);
  }

  useEffect(() => {
    refresh();
    // Populate from the API rather than hardcoding the enum in two places.
    api
      .get<{ event_types: string[] }>("/events/types")
      .then((r) => setEventTypes(r.data.event_types))
      .catch(() => setEventTypes([]));
  }, []);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      await api.put("/events/subscribers", {
        webhook_urls: urls.split("\n").map((u) => u.trim()).filter(Boolean),
        webhook_secret: secret || null,
        slack_webhook_url: slack || null,
      });
      setSecret("");
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not save subscribers"));
    } finally {
      setBusy(false);
    }
  }

  async function sendTest() {
    setTestResult(null);
    setError(null);
    try {
      const res = await api.post<{ handlers_invoked: number }>("/events/test", {
        event_type: chosenType,
      });
      setTestResult(
        res.data.handlers_invoked > 0
          ? `Delivered to ${res.data.handlers_invoked} handler(s).`
          : "No handlers are subscribed — the event went nowhere."
      );
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Test event failed"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Event delivery</h2>
      <p className="text-xs text-slate-500 mb-3">
        Events fire from scanning, rules, key rotation, SAR generation, evidence
        export and monitoring. Without a subscriber registered here, every one of
        them is discarded.
      </p>

      <label className="text-sm text-slate-700 space-y-1 block mb-3">
        <span>Webhook URLs (one per line)</span>
        <Textarea rows={3} value={urls} onChange={(e) => setUrls(e.target.value)} />
      </label>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-3">
        <label className="text-sm text-slate-700 space-y-1">
          <span>Webhook signing secret (HMAC-SHA256)</span>
          <Input
            type="password"
            value={secret}
            placeholder={state?.webhook_secret_set ? "•••••• (set)" : "not set"}
            onChange={(e) => setSecret(e.target.value)}
          />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Slack webhook URL</span>
          <Input
            value={slack}
            placeholder={state?.slack_webhook_configured ? "configured" : "not configured"}
            onChange={(e) => setSlack(e.target.value)}
          />
        </label>
      </div>

      <div className="flex flex-wrap gap-3">
        <Button onClick={save} disabled={busy}>
          {busy ? "Saving…" : "Save subscribers"}
        </Button>
        {eventTypes.length > 0 && (
          <select
            className="px-3 py-2 bg-white text-slate-900 border border-slate-300 rounded-md text-sm"
            value={chosenType}
            onChange={(e) => setChosenType(e.target.value)}
          >
            {eventTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        )}
        <Button variant="secondary" onClick={sendTest}>
          Send test event
        </Button>
      </div>

      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {testResult && <p className="text-sm text-slate-700 mt-2">{testResult}</p>}

      {bus && (
        <p className="text-xs text-slate-500 mt-3">
          {bus.total_subscribers} subscriber(s) attached
          {bus.active_emitters.length > 0 && ` · active: ${bus.active_emitters.join(", ")}`}
        </p>
      )}
    </Card>
  );
}

function SiemCard() {
  const [fmt, setFmt] = useState("cef");
  const [formats, setFormats] = useState<string[]>(["cef", "leef", "json"]);
  const [scanRaw, setScanRaw] = useState('{"risk_score": 55, "threat_flags": ["HIGH_VALUE_TRANSACTION"]}');

  useEffect(() => {
    api
      .get<{ formats: string[] }>("/siem/formats")
      .then((r) => r.data.formats.length && setFormats(r.data.formats))
      .catch(() => {
        // Keep the fallback list; export still validates server-side.
      });
  }, []);
  const [output, setOutput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [syslogHost, setSyslogHost] = useState("");
  const [syslogPort, setSyslogPort] = useState(514);
  const [syslogResult, setSyslogResult] = useState<string | null>(null);

  async function exportAssessment() {
    setError(null);
    try {
      const res = await api.post("/siem/export/assessment", { regulation: "glba", fmt });
      setOutput(String(res.data));
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "SIEM export failed"));
    }
  }

  async function exportScan() {
    setError(null);
    let scan_result: unknown;
    try {
      scan_result = JSON.parse(scanRaw);
    } catch {
      setError("Invalid scan-result JSON.");
      return;
    }
    try {
      const res = await api.post("/siem/export/scan", { scan_result, fmt });
      setOutput(String(res.data));
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "SIEM export failed"));
    }
  }

  async function exportEvent() {
    setError(null);
    try {
      const res = await api.post("/siem/export/event", {
        event_type: "threat_detected",
        payload: { risk_score: 85, source: "ui" },
        fmt,
      });
      setOutput(String(res.data));
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "SIEM export failed"));
    }
  }

  async function attachSyslog() {
    setError(null);
    setSyslogResult(null);
    try {
      await api.post("/siem/syslog", { host: syslogHost, port: syslogPort, protocol: "udp" });
      setSyslogResult(`Streaming to ${syslogHost}:${syslogPort} over UDP.`);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not attach syslog handler"));
    }
  }

  return (
    <Card>
      <h2 className="font-semibold text-slate-900 mb-1">SIEM export</h2>
      <p className="text-xs text-slate-500 mb-3">
        CEF, LEEF or JSON/ELK output, plus syslog streaming to a collector.
      </p>
      <div className="flex flex-wrap gap-3 items-end mb-3">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Format</span>
          <select
            className="px-3 py-2 bg-white text-slate-900 border border-slate-300 rounded-md text-sm"
            value={fmt}
            onChange={(e) => setFmt(e.target.value)}
          >
            {formats.map((f) => (
              <option key={f} value={f}>
                {f.toUpperCase()}
              </option>
            ))}
          </select>
        </label>
        <Button variant="secondary" onClick={exportAssessment}>
          Export GLBA assessment
        </Button>
        <Button variant="secondary" onClick={exportScan}>
          Export scan result
        </Button>
        <Button variant="secondary" onClick={exportEvent}>
          Export sample event
        </Button>
      </div>

      <label className="text-sm text-slate-700 space-y-1 block mb-3">
        <span>Scan result to export</span>
        <Textarea rows={3} value={scanRaw} onChange={(e) => setScanRaw(e.target.value)} />
      </label>

      <div className="flex flex-wrap gap-3 items-end mb-3">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Syslog host</span>
          <Input value={syslogHost} onChange={(e) => setSyslogHost(e.target.value)} />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Port</span>
          <Input
            type="number"
            value={syslogPort}
            onChange={(e) => setSyslogPort(Number(e.target.value))}
          />
        </label>
        <Button variant="secondary" onClick={attachSyslog} disabled={!syslogHost}>
          Attach syslog
        </Button>
      </div>

      {error && <p className="text-sm text-red-600 mb-2">{error}</p>}
      {syslogResult && <p className="text-sm text-slate-700 mb-2">{syslogResult}</p>}
      {output && (
        <pre className="bg-slate-50 p-3 rounded text-xs overflow-x-auto">{output}</pre>
      )}
    </Card>
  );
}

export function IntegrationsPage() {
  return (
    <div className="p-4 sm:p-6 max-w-4xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">Integrations</h1>
      <SubscribersCard />
      <SiemCard />
    </div>
  );
}
