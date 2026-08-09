import { useEffect, useState } from "react";
import { api, getApiErrorMessage } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import type {
  ChangeRecord,
  EmployeeSummary,
  InventoryReport,
  ManagedListing,
  VendorRecord,
  VendorReport,
} from "@/types";

const TABLE = "min-w-full text-sm block overflow-x-auto sm:table";
const TH = "text-left py-2 pr-4 font-medium text-slate-700";
const TD = "py-2 pr-4 text-slate-700";

/* -------------------------------------------------------------- Vendors */

function VendorsCard() {
  const [vendors, setVendors] = useState<VendorRecord[]>([]);
  const [report, setReport] = useState<VendorReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({
    name: "",
    service_type: "",
    contact_email: "",
    risk_level: "medium",
  });

  async function refresh() {
    try {
      const [v, r] = await Promise.allSettled([
        api.get<VendorRecord[]>("/compliance/vendors"),
        api.get<VendorReport>("/compliance/vendors/report"),
      ]);
      if (v.status === "fulfilled") setVendors(v.value.data);
      if (r.status === "fulfilled") setReport(r.value.data);
      if (v.status === "rejected") setError(getApiErrorMessage(v.reason, "Could not load vendors"));
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load vendors"));
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function register(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/compliance/vendors", form);
      setForm({ name: "", service_type: "", contact_email: "", risk_level: "medium" });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not register vendor"));
    } finally {
      setBusy(false);
    }
  }

  async function recordContract(vendorId: string) {
    const expiry = window.prompt("Contract expiry date (YYYY-MM-DD):");
    if (!expiry) return;
    const reqs = window.prompt("Contract requirements (comma separated):", "breach notification within 24h");
    if (reqs === null) return;
    try {
      await api.post(`/compliance/vendors/${vendorId}/contract`, {
        requirements: reqs.split(",").map((r) => r.trim()).filter(Boolean),
        expiry_date: expiry,
      });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not record contract"));
    }
  }

  async function assess(vendorId: string) {
    const level = window.prompt("New risk level (high / medium / low):", "medium");
    if (!level) return;
    try {
      await api.post(`/compliance/vendors/${vendorId}/assess`, { risk_level: level });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Assessment failed"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Vendors — §314.4(f)</h2>
      {report && (
        <p className="text-xs text-slate-500 mb-3">
          {report.compliant_vendors} compliant · {report.compliance_pct}% ·{" "}
          {report.overdue_assessments.length} overdue assessment(s) ·{" "}
          {report.expired_contracts.length} expired contract(s)
        </p>
      )}

      <form onSubmit={register} className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-4">
        <label className="text-sm text-slate-700 space-y-1">
          <span>Name</span>
          <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Service type</span>
          <Input value={form.service_type} onChange={(e) => setForm({ ...form, service_type: e.target.value })} required />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Contact email</span>
          <Input type="email" value={form.contact_email} onChange={(e) => setForm({ ...form, contact_email: e.target.value })} required />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Risk level</span>
          <select
            className="w-full px-3 py-2 bg-white text-slate-900 border border-slate-300 rounded-md text-sm"
            value={form.risk_level}
            onChange={(e) => setForm({ ...form, risk_level: e.target.value })}
          >
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
        </label>
        <div className="sm:col-span-2">
          <Button type="submit" disabled={busy}>
            {busy ? "Registering…" : "Register vendor"}
          </Button>
        </div>
      </form>

      {error && <p className="text-sm text-red-600 mb-2">{error}</p>}

      {vendors.length === 0 ? (
        <p className="text-sm text-slate-500">No vendors registered.</p>
      ) : (
        <table className={TABLE}>
          <thead>
            <tr className="border-b border-slate-200">
              <th className={TH}>Name</th>
              <th className={TH}>Service</th>
              <th className={TH}>Risk</th>
              <th className={TH}>Status</th>
              <th className={TH}>Last assessed</th>
              <th className={TH}>Contract</th>
              <th className={TH}></th>
            </tr>
          </thead>
          <tbody>
            {vendors.map((v) => (
              <tr key={v.vendor_id} className="border-b border-slate-100">
                <td className={TD}>{v.name}</td>
                <td className={TD}>{v.service_type}</td>
                <td className={TD}>{v.risk_level}</td>
                <td className={TD}>{v.status}</td>
                <td className={TD}>{v.last_assessed_at?.slice(0, 10) ?? "never"}</td>
                {/*
                  A vendor with no contract requirements counts as
                  non-compliant under §314.4(f)(2), but the summary above only
                  reports overdue assessments and expired contracts — both of
                  which read zero in that case. Without this column an
                  approved, freshly-assessed vendor sits at 0% with nothing on
                  the page explaining why.
                */}
                <td className={TD}>
                  {v.contract_requirements && v.contract_requirements.length > 0 ? (
                    <span title={v.contract_requirements.join(", ")}>
                      {v.contract_requirements.length} requirement(s)
                      {v.contract_expiry ? ` · expires ${v.contract_expiry.slice(0, 10)}` : ""}
                    </span>
                  ) : (
                    <span className="text-amber-700">none recorded</span>
                  )}
                </td>
                <td className={TD}>
                  <div className="flex flex-wrap gap-2">
                    <Button variant="secondary" onClick={() => assess(v.vendor_id)}>
                      Assess
                    </Button>
                    <Button variant="secondary" onClick={() => recordContract(v.vendor_id)}>
                      Contract
                    </Button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

/* ------------------------------------------------------------- Training */

function TrainingCard() {
  const [employeeId, setEmployeeId] = useState("");
  const [summary, setSummary] = useState<EmployeeSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const [courses, setCourses] = useState<string[]>([]);

  useEffect(() => {
    api.get<{ required_courses: string[] }>("/compliance/training/courses")
      .then((r) => setCourses(r.data.required_courses))
      .catch(() => setCourses([]));
    api.get("/compliance/training/report")
      .then((r) => setReport(r.data))
      .catch(() => setReport(null));
  }, []);

  async function refreshOverdue() {
    setError(null);
    try {
      await api.post("/compliance/training/refresh-overdue");
      const r = await api.get("/compliance/training/report");
      setReport(r.data);
      if (employeeId) await load(employeeId);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not refresh overdue training"));
    }
  }

  // Assigning or completing changes the organisation-wide numbers as well as
  // the employee's. Refreshing only the employee left the programme line
  // reading its pre-change value until the next full page load.
  async function refreshReport() {
    try {
      const r = await api.get("/compliance/training/report");
      setReport(r.data);
    } catch {
      // Leave the previous figure rather than blanking it on a transient error.
    }
  }

  async function load(id: string) {
    if (!id) return;
    try {
      const res = await api.get<EmployeeSummary>(`/compliance/training/employees/${encodeURIComponent(id)}`);
      setSummary(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load training summary"));
    }
  }

  async function assignAll() {
    setBusy(true);
    setError(null);
    try {
      await api.post("/compliance/training/assign", { employee_id: employeeId });
      await Promise.all([load(employeeId), refreshReport()]);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not assign training"));
    } finally {
      setBusy(false);
    }
  }

  async function complete(courseId: string) {
    try {
      await api.post("/compliance/training/complete", {
        employee_id: employeeId,
        course_id: courseId,
      });
      await Promise.all([load(employeeId), refreshReport()]);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not record completion"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Employee training — §314.4(e)</h2>
      {report && (
        <p className="text-xs text-slate-500 mb-1">
          Programme: {String(report.compliance_pct ?? "—")}% compliant ·{" "}
          {String(report.overdue ?? 0)} overdue
        </p>
      )}
      {courses.length > 0 && (
        <p className="text-xs text-slate-500 mb-3">
          Required courses: {courses.join(", ")}
        </p>
      )}
      <div className="flex flex-wrap gap-3 items-end mb-3">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Employee ID</span>
          <Input value={employeeId} onChange={(e) => setEmployeeId(e.target.value)} />
        </label>
        <Button variant="secondary" onClick={() => load(employeeId)} disabled={!employeeId}>
          Load
        </Button>
        <Button onClick={assignAll} disabled={!employeeId || busy}>
          {busy ? "Assigning…" : "Assign required courses"}
        </Button>
        <Button variant="secondary" onClick={refreshOverdue}>
          Refresh overdue
        </Button>
      </div>

      {error && <p className="text-sm text-red-600 mb-2">{error}</p>}

      {summary && (
        <>
          {/*
            Two different numbers, deliberately shown together. compliance_pct
            is progress through assigned courses; someone assigned one course
            and completing it reads 100% while four required courses were never
            assigned. The verdict below is the one that decides the control.
          */}
          <p className="text-xs text-slate-500 mb-1">
            Assigned: {summary.completed}/{summary.total_assigned} complete ·{" "}
            {summary.compliance_pct}% · {summary.overdue} overdue
          </p>
          <p className="text-xs mb-2">
            <span className="text-slate-500">
              Required curriculum: {summary.required_completed}/{summary.required_total} ·{" "}
              {summary.required_pct}% ·{" "}
            </span>
            <span
              className={
                summary.is_compliant ? "text-green-700 font-medium" : "text-amber-700 font-medium"
              }
            >
              {summary.is_compliant ? "compliant" : "not compliant"}
            </span>
          </p>
          {summary.records.length === 0 ? (
            <p className="text-sm text-slate-500">Nothing assigned yet.</p>
          ) : (
            <table className={TABLE}>
              <thead>
                <tr className="border-b border-slate-200">
                  <th className={TH}>Course</th>
                  <th className={TH}>Status</th>
                  <th className={TH}>Due</th>
                  <th className={TH}>Score</th>
                  <th className={TH}></th>
                </tr>
              </thead>
              <tbody>
                {summary.records.map((r) => (
                  <tr key={r.course_id} className="border-b border-slate-100">
                    <td className={TD}>{r.course_id}</td>
                    <td className={TD}>{r.status}</td>
                    <td className={TD}>{r.due_date.slice(0, 10)}</td>
                    <td className={TD}>{r.score ?? "—"}</td>
                    <td className={TD}>
                      {r.status !== "completed" && (
                        <Button variant="secondary" onClick={() => complete(r.course_id)}>
                          Mark complete
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </Card>
  );
}

/* -------------------------------------------------------------- Changes */

function ChangesCard() {
  const [changes, setChanges] = useState<ChangeRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({
    change_type: "config",
    component: "",
    description: "",
    changed_by: "",
    ticket_id: "",
  });

  async function refresh() {
    try {
      const res = await api.get<ChangeRecord[]>("/compliance/changes");
      setChanges(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load change log"));
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function recordConfig() {
    const key = window.prompt("Config key:");
    if (!key) return;
    const before = window.prompt("Previous value:", "");
    const after = window.prompt("New value:", "");
    const by = window.prompt("Changed by:", form.changed_by || "");
    if (!by) return;
    try {
      await api.post("/compliance/changes/config", { key, before, after, changed_by: by });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not record config change"));
    }
  }

  async function recordKeyRotation() {
    const algorithm = window.prompt("Algorithm rotated to:", "ML-DSA-65");
    if (!algorithm) return;
    const by = window.prompt("Changed by:", form.changed_by || "");
    if (!by) return;
    try {
      await api.post("/compliance/changes/key-rotation", { algorithm, changed_by: by });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not record key rotation"));
    }
  }

  async function record(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.post("/compliance/changes", {
        ...form,
        ticket_id: form.ticket_id || null,
      });
      setForm({ ...form, component: "", description: "", ticket_id: "" });
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not record change"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-3">Change log — §314.4(c)(7)</h2>
      <form onSubmit={record} className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-4">
        <label className="text-sm text-slate-700 space-y-1">
          <span>Type</span>
          <select
            className="w-full px-3 py-2 bg-white text-slate-900 border border-slate-300 rounded-md text-sm"
            value={form.change_type}
            onChange={(e) => setForm({ ...form, change_type: e.target.value })}
          >
            <option value="config">config</option>
            <option value="deploy">deploy</option>
            <option value="key_rotation">key_rotation</option>
            <option value="policy">policy</option>
          </select>
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Component</span>
          <Input value={form.component} onChange={(e) => setForm({ ...form, component: e.target.value })} required />
        </label>
        <label className="text-sm text-slate-700 space-y-1 sm:col-span-2">
          <span>Description</span>
          <Input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} required />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Changed by</span>
          <Input value={form.changed_by} onChange={(e) => setForm({ ...form, changed_by: e.target.value })} required />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span>Ticket (optional)</span>
          <Input value={form.ticket_id} onChange={(e) => setForm({ ...form, ticket_id: e.target.value })} />
        </label>
        <div className="sm:col-span-2 flex flex-wrap gap-3">
          <Button type="submit">Record change</Button>
          <Button type="button" variant="secondary" onClick={recordConfig}>
            Record config change
          </Button>
          <Button type="button" variant="secondary" onClick={recordKeyRotation}>
            Record key rotation
          </Button>
        </div>
      </form>

      {error && <p className="text-sm text-red-600 mb-2">{error}</p>}

      {changes.length === 0 ? (
        <p className="text-sm text-slate-500">No changes recorded.</p>
      ) : (
        <table className={TABLE}>
          <thead>
            <tr className="border-b border-slate-200">
              <th className={TH}>When</th>
              <th className={TH}>Type</th>
              <th className={TH}>Component</th>
              <th className={TH}>Description</th>
              <th className={TH}>By</th>
            </tr>
          </thead>
          <tbody>
            {changes.map((c) => (
              <tr key={c.change_id} className="border-b border-slate-100">
                <td className={TD}>{c.timestamp?.slice(0, 19).replace("T", " ")}</td>
                <td className={TD}>{c.change_type}</td>
                <td className={TD}>{c.component}</td>
                <td className={TD}>{c.description}</td>
                <td className={TD}>{c.changed_by}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

/* --------------------------------------------------------- Managed data */

function ManagedDataCard() {
  const [listing, setListing] = useState<ManagedListing | null>(null);
  const [report, setReport] = useState<InventoryReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [retention, setRetention] = useState<{ dry_run: boolean; count: number; files: string[] } | null>(null);

  async function refresh() {
    try {
      const res = await api.get<ManagedListing>("/compliance/managed-data");
      setListing(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not list managed data"));
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function scan() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<InventoryReport>("/compliance/data-inventory/scan", {});
      setReport(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Scan failed"));
    } finally {
      setBusy(false);
    }
  }

  async function dispose(path: string) {
    if (
      !window.confirm(
        `Securely dispose of "${path}"? The file is overwritten three times and unlinked. This cannot be undone.`
      )
    )
      return;
    setError(null);
    try {
      await api.post("/compliance/data-disposal/dispose", {
        subpath: path,
        confirm: "DISPOSE",
      });
      setReport(null);
      // The retention preview names files that existed before this deletion,
      // so leaving it up claims a file is still there to dispose of after it
      // has gone.
      setRetention(null);
      await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Disposal failed"));
    }
  }

  async function saveReport() {
    setError(null);
    try {
      const res = await api.post<{ saved_to: string; total_files: number }>(
        "/compliance/data-inventory/save-report",
        {}
      );
      setError(null);
      await refresh();
      window.alert(`Report saved to ${res.data.saved_to} (${res.data.total_files} file(s) scanned).`);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not save the inventory report"));
    }
  }

  async function runRetention(live: boolean) {
    setError(null);
    setRetention(null);
    const days = window.prompt("Delete files older than how many days?", "90");
    if (days === null) return;
    if (live && !window.confirm(
      `Permanently shred every file in the managed directory older than ${days} days? This cannot be undone.`
    )) return;
    try {
      const res = await api.post<{ dry_run: boolean; count: number; files: string[] }>(
        "/compliance/data-disposal/enforce-retention",
        {
          max_age_days: Number(days),
          dry_run: !live,
          ...(live ? { confirm: "DISPOSE" } : {}),
        }
      );
      setRetention(res.data);
      if (live) await refresh();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Retention enforcement failed"));
    }
  }

  return (
    <Card>
      <h2 className="font-semibold text-slate-900 mb-1">
        Data inventory and disposal — §314.4(c)(2) and (c)(6)
      </h2>
      <p className="text-xs text-slate-500 mb-3">
        Confined to the managed data directory{listing ? ` (${listing.root})` : ""}. Paths
        outside it, and symbolic links, are refused — scanning reads file contents
        and disposal is irreversible.
      </p>

      <div className="flex flex-wrap gap-3 mb-3">
        <Button variant="secondary" onClick={refresh}>
          Refresh listing
        </Button>
        <Button onClick={scan} disabled={busy}>
          {busy ? "Scanning…" : "Scan for PII"}
        </Button>
        <Button variant="secondary" onClick={saveReport}>
          Save scan report
        </Button>
        <Button variant="secondary" onClick={() => runRetention(false)}>
          Retention preview
        </Button>
        <Button variant="secondary" onClick={() => runRetention(true)}>
          Enforce retention
        </Button>
      </div>
      {retention && (
        <p className="text-sm text-slate-700 mb-2">
          {retention.dry_run ? "Would dispose of" : "Disposed of"} {retention.count} file(s)
          {retention.files.length > 0 && `: ${retention.files.join(", ")}`}
        </p>
      )}

      {error && <p className="text-sm text-red-600 mb-2">{error}</p>}

      {listing && listing.entries.length === 0 && (
        <p className="text-sm text-slate-500">The managed data directory is empty.</p>
      )}

      {listing && listing.entries.length > 0 && (
        <table className={TABLE}>
          <thead>
            <tr className="border-b border-slate-200">
              <th className={TH}>Path</th>
              <th className={TH}>Type</th>
              <th className={TH}>Size</th>
              <th className={TH}></th>
            </tr>
          </thead>
          <tbody>
            {listing.entries.map((e) => (
              <tr key={e.path} className="border-b border-slate-100">
                <td className={TD}>{e.path}</td>
                <td className={TD}>
                  {e.type}
                  {e.type === "symlink" && (
                    <span className="ml-2 text-xs text-amber-700">refused by policy</span>
                  )}
                </td>
                <td className={TD}>{e.size_bytes ?? "—"}</td>
                <td className={TD}>
                  {e.type === "file" && (
                    <Button variant="secondary" onClick={() => dispose(e.path)}>
                      Dispose
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {report && (
        <div className="mt-4 text-sm text-slate-700">
          <p className="font-medium mb-1">
            Scan: {report.total_files} file(s) — {report.sensitive_files} sensitive,{" "}
            {report.restricted_files} restricted, {report.public_files} public
          </p>
          {report.records.length > 0 && (
            <ul className="list-disc list-inside text-slate-600">
              {report.records.map((r) => (
                <li key={r.path}>
                  {r.path} — {r.classification}
                  {r.pii_types_found.length > 0 && ` (${r.pii_types_found.join(", ")})`}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
}

function MfaCard() {
  const [userId, setUserId] = useState("");
  const [enrolment, setEnrolment] = useState<{ secret: string; provisioning_uri: string } | null>(null);
  const [status, setStatus] = useState<{ enrolled: boolean } | null>(null);
  const [code, setCode] = useState("");
  const [codeValid, setCodeValid] = useState<boolean | null>(null);
  const [programme, setProgramme] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function verify() {
    setError(null);
    setCodeValid(null);
    try {
      const res = await api.post<{ valid: boolean }>("/mfa/verify", { user_id: userId, code });
      setCodeValid(res.data.valid);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Verification failed"));
    }
  }

  async function loadVerification() {
    setError(null);
    try {
      const res = await api.get("/mfa/verification");
      setProgramme(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not load MFA programme status"));
    }
  }

  async function enroll() {
    setError(null); setStatus(null);
    try {
      const res = await api.post<{ secret: string; provisioning_uri: string }>(
        "/mfa/enroll", { user_id: userId }
      );
      setEnrolment(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Enrolment failed"));
    }
  }

  async function check() {
    setError(null); setEnrolment(null);
    try {
      const res = await api.get<{ enrolled: boolean }>(`/mfa/users/${encodeURIComponent(userId)}`);
      setStatus(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not read MFA status"));
    }
  }

  async function disable() {
    if (!window.confirm(`Disable MFA for ${userId}?`)) return;
    setError(null);
    try {
      await api.delete(`/mfa/users/${encodeURIComponent(userId)}`);
      await check();
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Could not disable MFA"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Multi-factor authentication — §314.4(c)(5)</h2>
      <p className="text-xs text-slate-500 mb-3">
        This is one of the controls the live compliance check assesses. Until now
        there was no way to enrol anyone, so the control could only ever fail.
      </p>
      <div className="flex flex-wrap gap-3 items-end mb-3">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">User ID</span>
          <Input value={userId} onChange={(e) => setUserId(e.target.value)} />
        </label>
        <Button onClick={enroll} disabled={!userId}>Enrol</Button>
        <Button variant="secondary" onClick={check} disabled={!userId}>Check status</Button>
        <Button variant="secondary" onClick={disable} disabled={!userId}>Disable</Button>
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">TOTP code</span>
          <Input value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
        <Button variant="secondary" onClick={verify} disabled={!userId || !code}>Verify code</Button>
        <Button variant="secondary" onClick={loadVerification}>Programme status</Button>
      </div>
      {error && <p className="text-sm text-red-600">{error}</p>}
      {status && (
        <p className="text-sm text-slate-700">
          {userId} is {status.enrolled ? "enrolled" : "not enrolled"}.
        </p>
      )}
      {codeValid !== null && (
        <p className={`text-sm ${codeValid ? "text-green-700" : "text-red-600"}`}>
          Code {codeValid ? "accepted" : "rejected"}.
        </p>
      )}
      {programme && (
        <pre className="bg-slate-50 p-2 rounded text-xs overflow-x-auto mt-2">
          {JSON.stringify(programme, null, 2)}
        </pre>
      )}
      {enrolment && (
        <div className="text-sm text-slate-700">
          <p className="text-amber-700 mb-1">
            Copy this now — the secret is not retrievable again.
          </p>
          <p className="font-mono text-xs break-all">{enrolment.secret}</p>
          <p className="font-mono text-xs break-all text-slate-500 mt-1">
            {enrolment.provisioning_uri}
          </p>
        </div>
      )}
    </Card>
  );
}

function TransactionCheckCard() {
  const [amount, setAmount] = useState(15000);
  const [txType, setTxType] = useState("wire");
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setError(null);
    try {
      const res = await api.post("/compliance/transaction-check", {
        amount,
        transaction_type: txType,
      });
      setResult(res.data);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Transaction check failed"));
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="font-semibold text-slate-900 mb-1">Transaction thresholds</h2>
      <p className="text-xs text-slate-500 mb-3">
        GLBA reporting thresholds for a single transaction, without running a full
        scan.
      </p>
      <div className="flex flex-wrap gap-3 items-end">
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Amount</span>
          <Input type="number" value={amount} onChange={(e) => setAmount(Number(e.target.value))} />
        </label>
        <label className="text-sm text-slate-700 space-y-1">
          <span className="block">Type</span>
          <Input value={txType} onChange={(e) => setTxType(e.target.value)} />
        </label>
        <Button onClick={run}>Check</Button>
      </div>
      {error && <p className="text-sm text-red-600 mt-2">{error}</p>}
      {result && (
        <pre className="bg-slate-50 p-3 rounded text-xs overflow-x-auto mt-3">
          {JSON.stringify(result, null, 2)}
        </pre>
      )}
    </Card>
  );
}

export function CompliancePage() {
  return (
    <div className="p-4 sm:p-6 max-w-5xl">
      <h1 className="text-2xl font-semibold text-slate-900 mb-4">Compliance programme</h1>
      <MfaCard />
      <VendorsCard />
      <TrainingCard />
      <TransactionCheckCard />
      <ChangesCard />
      <ManagedDataCard />
    </div>
  );
}
