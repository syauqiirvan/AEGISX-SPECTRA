import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Shield, Activity, FileText, Settings, RefreshCw,
  AlertTriangle, Monitor, ClipboardList, Plus, Pencil,
  Trash2, X, Save, Power, Search, Eye, Clock3, ShieldAlert, Send,
  CheckCircle2, XCircle, Server, ChevronRight, FileWarning
} from 'lucide-react';
import './style.css';
import logo from './aegisx.png';
import logoSpectra from './aegisx_spectra.png';
import { getLanguage, setLanguage, startTranslation } from './i18n.js';
import { LAND, POINTS } from './worldmap.js';

const API_NAMES = [
  'agents', 'events', 'detections', 'rules',
  'policies', 'cases', 'audit'
];

const FIELDS = {
  agents: ['hostname', 'endpoint_id', 'status', 'last_heartbeat'],
  events: ['event_type', 'endpoint_id', 'timestamp'],
  detections: ['detection_id', 'classification', 'severity', 'decision'],
  rules: ['rule_id', 'name', 'target_type', 'severity', 'enabled', 'version'],
  policies: ['policy_id', 'name', 'enabled', 'version'],
  cases: ['case_id', 'title', 'severity', 'status'],
  audit: ['actor', 'operation', 'object_type', 'object_id']
};

const NAV = [
  ['Overview', Monitor],
  ['Endpoint Activity', Activity],
  ['Threat Detection', AlertTriangle],
  ['Investigation Center', ClipboardList],
  ['Detection Rules', Settings],
  ['Incidents', Activity],
  ['Threat Response', AlertTriangle],
  ['Response Policies', Shield],
  ['Event Logs', FileText],
  ['Audit Logs', FileText]
];

const PAGE_KEY = {
  'Endpoint Activity': 'agents',
  'Threat Detection': 'detections',
  'Investigation Center': 'cases',
  'Detection Rules': 'rules',
  'Response Policies': 'policies',
  'Event Logs': 'events',
  'Audit Logs': 'audit'
};

const emptyRule = {
  rule_id: '',
  name: '',
  description: '',
  target_type: 'PROCESS',
  severity: 'MEDIUM',
  enabled: true,
  field: 'process_name',
  operator: 'contains',
  value: ''
};

const emptyPolicy = {
  policy_id: '',
  name: '',
  description: '',
  enabled: true,
  file_monitoring: true,
  process_monitoring: true,
  network_monitoring: true,
  auto_quarantine: false
};

function parseDefinition(value) {
  try {
    return typeof value === 'string'
      ? JSON.parse(value)
      : (value || {});
  } catch {
    return {};
  }
}

function App() {
  const [page, setPage] = useState('Overview');
  const [data, setData] = useState({});
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [form, setForm] = useState(emptyRule);
  const [editing, setEditing] = useState(false);
  const [formOpen, setFormOpen] = useState(false);

  const [policyForm, setPolicyForm] = useState(emptyPolicy);
  const [policyEditing, setPolicyEditing] = useState(false);
  const [policyFormOpen, setPolicyFormOpen] = useState(false);

  const [busy, setBusy] = useState(false);
  const [selectedCase, setSelectedCase] = useState(null);
  const [caseNote, setCaseNote] = useState('');
  const [caseFilter, setCaseFilter] = useState('ALL');

  const base = (
    import.meta.env.VITE_API_BASE || 'http://127.0.0.1:8000'
  ).replace(/\/$/, '');

  const token = sessionStorage.getItem('edr_token') || '';

  const api = async (path, options = {}) => {
    const response = await fetch(base + path, {
      ...options,
      headers: {
        Authorization: 'Bearer ' + token,
        ...(options.body
          ? { 'Content-Type': 'application/json' }
          : {}),
        ...options.headers
      }
    });

    if (response.status === 401) logout();

    if (!response.ok) {
      let message = `API ${response.status}`;

      try {
        const body = await response.json();
        message = body.detail || message;
      } catch {}

      throw new Error(message);
    }

    if (response.status === 204) return null;
    return response.json();
  };

  const load = async () => {
    setError('');

    try {
      const values = await Promise.all(
        API_NAMES.map(name => api('/api/' + name))
      );

      setData(
        Object.fromEntries(
          API_NAMES.map((name, index) => [
            name,
            values[index]
          ])
        )
      );
    } catch (e) {
      setError(String(e.message || e));
    }
  };

  useEffect(() => {
    load();
  }, []);


  const openCreate = () => {
    setForm({ ...emptyRule });
    setEditing(false);
    setFormOpen(true);
    setError('');
    setNotice('');
  };

  const openEdit = row => {
    const definition = parseDefinition(row.definition);
    const condition = definition.conditions?.[0] || {};

    setForm({
      rule_id: row.rule_id || '',
      name: row.name || '',
      description: definition.description || '',
      target_type: row.target_type || 'ANY',
      severity: row.severity || 'MEDIUM',
      enabled: Boolean(Number(row.enabled)),
      field: condition.field || 'process_name',
      operator: condition.operator || 'contains',
      value: condition.value == null
        ? ''
        : String(condition.value)
    });

    setEditing(true);
    setFormOpen(true);
    setError('');
    setNotice('');
  };

  const saveRule = async event => {
    event.preventDefault();

    if (
      !form.rule_id.trim() ||
      !form.name.trim() ||
      !form.field.trim() ||
      (
        form.operator !== 'exists' &&
        !form.value.trim()
      )
    ) {
      setError('Please complete all required rule fields.');
      return;
    }

    setBusy(true);
    setError('');
    setNotice('');

    const payload = {
      rule_id: form.rule_id.trim(),
      name: form.name.trim(),
      target_type: form.target_type,
      severity: form.severity,
      enabled: form.enabled,
      definition: {
        description: form.description.trim(),
        logic: 'AND',
        conditions: [{
          field: form.field.trim(),
          operator: form.operator,
          value: form.operator === 'exists'
            ? null
            : form.value
        }]
      }
    };

    try {
      const result = await api('/api/rules', {
        method: 'POST',
        body: JSON.stringify(payload)
      });

      setFormOpen(false);

      setNotice(
        `${editing ? 'Rule updated' : 'Rule created'} successfully. Version ${result.version}.`
      );

      await load();
    } catch (e) {
      setError(String(e.message || e));
    } finally {
      setBusy(false);
    }
  };

  const toggleRule = async row => {
    setError('');
    setNotice('');

    const definition = parseDefinition(row.definition);

    const payload = {
      rule_id: row.rule_id,
      name: row.name,
      target_type: row.target_type,
      severity: row.severity,
      enabled: !Boolean(Number(row.enabled)),
      definition
    };

    try {
      const result = await api('/api/rules', {
        method: 'POST',
        body: JSON.stringify(payload)
      });

      setNotice(
        `Rule status updated. Version ${result.version}.`
      );

      await load();
    } catch (e) {
      setError(String(e.message || e));
    }
  };

  const deleteRule = async row => {
    const confirmed = window.confirm(
      `Delete rule "${row.name}" (${row.rule_id})?`
    );

    if (!confirmed) return;

    setError('');
    setNotice('');

    try {
      await api(
        '/api/rules/' + encodeURIComponent(row.rule_id),
        { method: 'DELETE' }
      );

      setNotice(`Rule "${row.name}" deleted.`);
      await load();
    } catch (e) {
      setError(String(e.message || e));
    }
  };


  const openCreatePolicy = () => {
    setPolicyForm({ ...emptyPolicy });
    setPolicyEditing(false);
    setPolicyFormOpen(true);
    setError('');
    setNotice('');
  };

  const openEditPolicy = row => {
    const definition = parseDefinition(row.definition);

    setPolicyForm({
      policy_id: row.policy_id || '',
      name: row.name || '',
      description: definition.description || '',
      enabled: Boolean(Number(row.enabled)),
      file_monitoring: definition.file_monitoring ?? true,
      process_monitoring: definition.process_monitoring ?? true,
      network_monitoring: definition.network_monitoring ?? true,
      auto_quarantine: definition.auto_quarantine ?? false
    });

    setPolicyEditing(true);
    setPolicyFormOpen(true);
    setError('');
    setNotice('');
  };

  const savePolicy = async event => {
    event.preventDefault();

    if (
      !policyForm.policy_id.trim() ||
      !policyForm.name.trim()
    ) {
      setError('Please complete Policy ID and Policy Name.');
      return;
    }

    setBusy(true);
    setError('');
    setNotice('');

    const payload = {
      policy_id: policyForm.policy_id.trim(),
      name: policyForm.name.trim(),
      enabled: policyForm.enabled,
      definition: {
        description: policyForm.description.trim(),
        file_monitoring: policyForm.file_monitoring,
        process_monitoring: policyForm.process_monitoring,
        network_monitoring: policyForm.network_monitoring,
        auto_quarantine: policyForm.auto_quarantine
      }
    };

    try {
      const result = await api('/api/policies', {
        method: 'POST',
        body: JSON.stringify(payload)
      });

      setPolicyFormOpen(false);

      setNotice(
        `${policyEditing ? 'Policy updated' : 'Policy created'} successfully. Version ${result.version}.`
      );

      await load();
    } catch (e) {
      setError(String(e.message || e));
    } finally {
      setBusy(false);
    }
  };

  const togglePolicy = async row => {
    setError('');
    setNotice('');

    const definition = parseDefinition(row.definition);

    const payload = {
      policy_id: row.policy_id,
      name: row.name,
      enabled: !Boolean(Number(row.enabled)),
      definition
    };

    try {
      const result = await api('/api/policies', {
        method: 'POST',
        body: JSON.stringify(payload)
      });

      setNotice(
        `Policy status updated. Version ${result.version}.`
      );

      await load();
    } catch (e) {
      setError(String(e.message || e));
    }
  };

  const deletePolicy = async row => {
    const confirmed = window.confirm(
      `Delete policy "${row.name}" (${row.policy_id})?`
    );

    if (!confirmed) return;

    setError('');
    setNotice('');

    try {
      await api(
        '/api/policies/' + encodeURIComponent(row.policy_id),
        { method: 'DELETE' }
      );

      setNotice(`Policy "${row.name}" deleted.`);
      await load();
    } catch (e) {
      setError(String(e.message || e));
    }
  };


  const openCase = row => {
    setSelectedCase(row);
    setCaseNote('');
    setError('');
    setNotice('');
  };

  const saveCaseNote = async () => {
    if (!selectedCase || !caseNote.trim()) return;

    setBusy(true);
    setError('');
    setNotice('');

    try {
      await api(
        `/api/cases/${encodeURIComponent(selectedCase.case_id)}/notes`,
        {
          method: 'POST',
          body: JSON.stringify({ text: caseNote.trim() })
        }
      );

      setCaseNote('');
      setNotice('Investigation note saved.');
      await load();
    } catch (e) {
      setError(String(e.message || e));
    } finally {
      setBusy(false);
    }
  };

  const updateCaseStatus = async status => {
    if (!selectedCase) return;

    setBusy(true);
    setError('');
    setNotice('');

    try {
      await api(
        `/api/cases/${encodeURIComponent(selectedCase.case_id)}/status`,
        {
          method: 'PATCH',
          body: JSON.stringify({ status })
        }
      );

      setNotice(`Case status updated to ${status}.`);
      setSelectedCase({ ...selectedCase, status });
      await load();
    } catch (e) {
      setError(String(e.message || e));
    } finally {
      setBusy(false);
    }
  };


  const extractFileEvidence = node => {
    if (!node) return null;

    if (Array.isArray(node)) {
      for (const item of node) {
        const found = extractFileEvidence(item);
        if (found) return found;
      }

      return null;
    }

    if (typeof node !== 'object') return null;

    const payload = node.payload || node;

    const path = payload.path || payload.file_path;
    const sha256 = payload.sha256;

    if (path && sha256) {
      return {
        path: String(path).trim(),
        sha256: String(sha256).trim().toLowerCase()
      };
    }

    for (const value of Object.values(node)) {
      const found = extractFileEvidence(value);
      if (found) return found;
    }

    return null;
  };


  const requestQuarantine = async detection => {
    const evidence = parseDefinition(detection.evidence);
    const target = extractFileEvidence(evidence);

    if (!target) {
      setError(
        'Cannot quarantine: file path or SHA-256 is missing from detection evidence.'
      );
      return;
    }

    if (!target.path) {
      setError('File path is missing from detection evidence.');
      return;
    }

    if (!/^[a-f0-9]{64}$/.test(target.sha256)) {
      setError(
        `Invalid SHA-256 in detection evidence: ${target.sha256.length} characters. Expected exactly 64 hexadecimal characters.`
      );
      return;
    }

    const confirmed = window.confirm(
      `MANUAL QUARANTINE REQUEST\n\n` +
      `Endpoint: ${detection.endpoint_id}\n` +
      `File: ${target.path}\n` +
      `SHA-256: ${target.sha256}\n\n` +
      `The Agent will verify the file hash before moving it.\n\n` +
      `Do you want to continue?`
    );

    if (!confirmed) return;

    setBusy(true);
    setError('');
    setNotice('');

    try {
      const result = await api('/api/actions/quarantine', {
        method: 'POST',
        body: JSON.stringify({
          endpoint_id: detection.endpoint_id,
          path: target.path,
          sha256: target.sha256
        })
      });

      setNotice(
        `Quarantine request queued: ${result.action_id} (${result.status}).`
      );

      await load();
    } catch (e) {
      setError(String(e.message || e));
    } finally {
      setBusy(false);
    }
  };

  const investigationPage = () => {
    const cases = data.cases || [];

    const visibleCases = caseFilter === 'ALL'
      ? cases
      : cases.filter(
          c => String(c.status || '').toUpperCase() === caseFilter
        );

    const activeCase = selectedCase
      ? (cases.find(c => c.case_id === selectedCase.case_id) || selectedCase)
      : null;

    const ids = activeCase
      ? parseDefinition(activeCase.detection_ids)
      : [];

    const detections = (data.detections || []).filter(
      d => Array.isArray(ids) && ids.includes(d.detection_id)
    );

    const notes = activeCase
      ? parseDefinition(activeCase.notes)
      : [];

    return (
      <section className="investigation-page">
        <div className="investigation-toolbar">
          <div>
            <div className="eyebrow">
              SOC WORKSPACE / CASE MANAGEMENT
            </div>
            <h2>Investigation Center</h2>
            <p className="muted">
              Review suspicious activity, document findings, and initiate controlled response.
            </p>
          </div>

          <div className="case-filter">
            <span>Filter</span>
            <select
              value={caseFilter}
              onChange={e => setCaseFilter(e.target.value)}
            >
              <option value="ALL">All cases</option>
              <option value="NEW">New</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="CLOSED">Closed</option>
            </select>
          </div>
        </div>

        <div className="investigation-layout">
          <div className="case-list-panel">
            <div className="panel-heading">
              <div>
                <h3>Cases</h3>
                <small>{visibleCases.length} records</small>
              </div>
              <span className="live-dot">LIVE DATA</span>
            </div>

            {visibleCases.map(row => (
              <button
                className={`case-row ${
                  activeCase?.case_id === row.case_id ? 'selected' : ''
                }`}
                key={row.case_id}
                onClick={() => openCase(row)}
              >
                <div className="case-row-top">
                  <span className={`severity-dot ${String(row.severity).toLowerCase()}`}></span>
                  <strong>{row.title || row.case_id}</strong>
                  <ChevronRight size={16}/>
                </div>

                <div className="case-row-meta">
                  <span>{row.case_id}</span>
                  <span className={`status-pill ${String(row.status).toLowerCase()}`}>
                    {row.status}
                  </span>
                </div>

                <div className="case-row-meta">
                  <span>
                    <Server size={13}/> {row.endpoint_id || 'Unknown endpoint'}
                  </span>
                  <span>
                    {row.created_at
                      ? when(row.created_at)
                      : '—'}
                  </span>
                </div>
              </button>
            ))}

            {!visibleCases.length && (
              <div className="empty-state">
                <ShieldAlert size={28}/>
                <h3>No cases found</h3>
                <p>
                  New detections that match enabled rules will appear here.
                </p>
              </div>
            )}
          </div>

          <div className="case-detail-panel">
            {!activeCase ? (
              <div className="detail-empty">
                <ClipboardList size={42}/>
                <h3>Select a case to investigate</h3>
                <p>
                  Choose a case from the list to review its detections, evidence and analyst notes.
                </p>
              </div>
            ) : (
              <>
                <div className="detail-header">
                  <div>
                    <div className="eyebrow">
                      CASE ID · {activeCase.case_id}
                    </div>

                    <h2>{activeCase.title || 'Untitled case'}</h2>

                    <div className="detail-meta">
                      <span className={`status-pill ${String(activeCase.status).toLowerCase()}`}>
                        {activeCase.status}
                      </span>

                      <span className={`severity-text ${String(activeCase.severity).toLowerCase()}`}>
                        {activeCase.severity} severity
                      </span>

                      <span>
                        <Clock3 size={14}/>
                        {activeCase.created_at
                          ? when(activeCase.created_at)
                          : 'Time unavailable'}
                      </span>
                    </div>
                  </div>

                  <div className="case-detail-actions">
                    <select
                      aria-label="Case status"
                      value={activeCase.status || 'NEW'}
                      disabled={busy}
                      onChange={e => updateCaseStatus(e.target.value)}
                    >
                      <option value="NEW">New</option>
                      <option value="INVESTIGATING">Investigating</option>
                      <option value="CLOSED">Closed</option>
                    </select>

                    <button
                      className="secondary-btn"
                      onClick={() => setSelectedCase(null)}
                    >
                      <X size={15}/> Close
                    </button>
                  </div>
                </div>

                <div className="detail-section">
                  <div className="section-title">
                    <h3>Detection evidence</h3>
                    <span>{detections.length} linked detections</span>
                  </div>

                  {detections.map(d => {
                    const ev = parseDefinition(d.evidence);
                    const fileTarget = extractFileEvidence(ev);
                    const validHash = fileTarget &&
                      /^[a-f0-9]{64}$/.test(fileTarget.sha256);

                    return (
                      <article
                        className="detection-evidence"
                        key={d.detection_id}
                      >
                        <div className="evidence-top">
                          <div>
                            <span className="eyebrow">
                              {d.detection_id}
                            </span>
                            <h4>{d.classification || 'Detection'}</h4>
                          </div>

                          <span className={`severity-text ${String(d.severity).toLowerCase()}`}>
                            {d.severity}
                          </span>
                        </div>

                        <div className="evidence-grid">
                          <div>
                            <small>Rule ID</small>
                            <strong>{d.rule_id || '—'}</strong>
                          </div>
                          <div>
                            <small>Decision</small>
                            <strong>{d.decision || '—'}</strong>
                          </div>
                          <div>
                            <small>Endpoint</small>
                            <strong>{d.endpoint_id || '—'}</strong>
                          </div>
                          <div>
                            <small>Rule version</small>
                            <strong>{d.rule_version ?? '—'}</strong>
                          </div>
                        </div>

                        <pre className="evidence-json">
                          {JSON.stringify(ev, null, 2)}
                        </pre>

                        {fileTarget && (
                          <div className="evidence-file-target">
                            <small>Detected file</small>
                            <strong>{fileTarget.path}</strong>
                            <small>
                              SHA-256: {fileTarget.sha256}
                            </small>
                            <small>
                              {validHash
                                ? 'SHA-256 format valid'
                                : `Invalid SHA-256 length: ${fileTarget.sha256.length}`}
                            </small>
                          </div>
                        )}

                        <div className="evidence-actions">
                          <button
                            className="danger-btn"
                            disabled={busy || !validHash}
                            onClick={() => requestQuarantine(d)}
                          >
                            <ShieldAlert size={15}/>
                            Request quarantine
                          </button>

                          <small>
                            {validHash
                              ? 'Manual approval required · hash extracted automatically'
                              : 'Cannot quarantine · valid file path and SHA-256 required'}
                          </small>
                        </div>
                      </article>
                    );
                  })}

                  {!detections.length && (
                    <p className="muted">
                      No linked detection records were found for this case.
                    </p>
                  )}
                </div>

                <div className="detail-section">
                  <div className="section-title">
                    <h3>Investigation notes</h3>
                    <span>{Array.isArray(notes) ? notes.length : 0} notes</span>
                  </div>

                  <div className="notes-list">
                    {(Array.isArray(notes) ? notes : []).map((n, i) => (
                      <div className="note-item" key={i}>
                        <div className="note-avatar">AN</div>
                        <div>
                          <p>{n.text || '—'}</p>
                          <small>
                            {n.at
                              ? when(n.at)
                              : 'Timestamp unavailable'}
                          </small>
                        </div>
                      </div>
                    ))}

                    {!Array.isArray(notes) || !notes.length ? (
                      <p className="muted">
                        No analyst notes yet. Add the first investigation note below.
                      </p>
                    ) : null}
                  </div>

                  <div className="note-composer">
                    <textarea
                      value={caseNote}
                      onChange={e => setCaseNote(e.target.value)}
                      placeholder="Document investigation findings, validation steps, or next actions..."
                      rows="3"
                    />

                    <button
                      className="primary-btn"
                      disabled={busy || !caseNote.trim()}
                      onClick={saveCaseNote}
                    >
                      <Send size={15}/> Add note
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </section>
    );
  };


  const table = name => (
    <section>
      <h2>{pretty(name)}</h2>

      <div className="table">
        <div className="tr head">
          {(FIELDS[name] || []).map(field => (
            <span key={field}>{pretty(field)}</span>
          ))}
        </div>

        {(data[name] || []).slice(0, 40).map((row, index) => (
          <div
            className="tr"
            key={
              row.rule_id ||
              row.endpoint_id ||
              row.policy_id ||
              index
            }
          >
            {(FIELDS[name] || []).map(field => (
              <span key={field} title={String(when(row[field]))}>
                {String(when(row[field]) ?? '—').slice(0, 100)}
              </span>
            ))}
          </div>
        ))}

        {!(data[name] || []).length && (
          <p className="muted">No records yet.</p>
        )}
      </div>
    </section>
  );


  const rulesPage = () => (
    <section className="rules-page">
      <div className="rules-toolbar">
        <div>
          <h2>Detection Rules</h2>
          <p className="muted">
            Create, edit and manage endpoint detection rules.
          </p>
        </div>

        <button className="primary-btn" onClick={openCreate}>
          <Plus size={17}/> Create Rule
        </button>
      </div>

      <div className="rule-stats">
        <div className="card">
          <small>Total Rules</small>
          <strong>{(data.rules || []).length}</strong>
        </div>

        <div className="card">
          <small>Enabled</small>
          <strong>
            {(data.rules || []).filter(
              r => Boolean(Number(r.enabled))
            ).length}
          </strong>
        </div>

        <div className="card">
          <small>Disabled</small>
          <strong>
            {(data.rules || []).filter(
              r => !Number(r.enabled)
            ).length}
          </strong>
        </div>
      </div>

      <div className="rule-list">
        {(data.rules || []).map(row => {
          const definition = parseDefinition(row.definition);
          const condition = definition.conditions?.[0] || {};
          const enabled = Boolean(Number(row.enabled));

          return (
            <article className="rule-card" key={row.rule_id}>
              <div className="rule-main">
                <div className="rule-heading">
                  <h3>{row.name}</h3>

                  <span className={`status-pill ${enabled ? 'on' : 'off'}`}>
                    {enabled ? 'Enabled' : 'Disabled'}
                  </span>
                </div>

                <p className="muted">
                  {definition.description || 'No description provided.'}
                </p>

                <div className="rule-meta">
                  <span>ID: {row.rule_id}</span>
                  <span>Target: {row.target_type}</span>
                  <span>Severity: {row.severity}</span>
                  <span>Version: {row.version}</span>
                </div>

                <div className="condition-preview">
                  Condition: <code>
                    {condition.field || '—'} {condition.operator || ''}
                    {condition.operator === 'exists'
                      ? ''
                      : ` ${condition.value ?? ''}`}
                  </code>
                </div>
              </div>

              <div className="rule-actions">
                <button
                  className="secondary-btn"
                  onClick={() => toggleRule(row)}
                >
                  <Power size={16}/>
                  {enabled ? 'Disable' : 'Enable'}
                </button>

                <button
                  className="secondary-btn"
                  onClick={() => openEdit(row)}
                >
                  <Pencil size={16}/> Edit
                </button>

                <button
                  className="danger-btn"
                  onClick={() => deleteRule(row)}
                >
                  <Trash2 size={16}/> Delete
                </button>
              </div>
            </article>
          );
        })}

        {!(data.rules || []).length && (
          <div className="empty-state">
            <Settings size={30}/>
            <h3>No detection rules yet</h3>
            <p>
              Create your first rule to start detecting suspicious activity.
            </p>
            <button className="primary-btn" onClick={openCreate}>
              <Plus size={17}/> Create First Rule
            </button>
          </div>
        )}
      </div>

      {formOpen && (
        <div className="modal-backdrop">
          <form className="rule-modal" onSubmit={saveRule}>
            <div className="modal-heading">
              <div>
                <h2>
                  {editing ? 'Edit Detection Rule' : 'Create Detection Rule'}
                </h2>
                <p className="muted">
                  Configure the rule and its matching condition.
                </p>
              </div>

              <button
                type="button"
                className="icon-btn"
                onClick={() => setFormOpen(false)}
              >
                <X size={20}/>
              </button>
            </div>

            <label>Rule ID</label>
            <input
              required
              disabled={editing}
              value={form.rule_id}
              placeholder="e.g. suspicious-powershell"
              onChange={e => setForm({
                ...form,
                rule_id: e.target.value
              })}
            />

            <label>Rule Name</label>
            <input
              required
              value={form.name}
              placeholder="Suspicious PowerShell"
              onChange={e => setForm({
                ...form,
                name: e.target.value
              })}
            />

            <label>Description</label>
            <textarea
              rows="2"
              value={form.description}
              placeholder="Explain what this rule detects..."
              onChange={e => setForm({
                ...form,
                description: e.target.value
              })}
            />

            <div className="form-grid">
              <div>
                <label>Target Type</label>
                <select
                  value={form.target_type}
                  onChange={e => setForm({
                    ...form,
                    target_type: e.target.value
                  })}
                >
                  {['FILE', 'PROCESS', 'NETWORK', 'URL', 'ANY'].map(x => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </div>

              <div>
                <label>Severity</label>
                <select
                  value={form.severity}
                  onChange={e => setForm({
                    ...form,
                    severity: e.target.value
                  })}
                >
                  {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(x => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
              </div>
            </div>

            <h3 className="condition-title">Detection Condition</h3>

            <label>Payload Field</label>
            <input
              required
              value={form.field}
              placeholder="process_name"
              onChange={e => setForm({
                ...form,
                field: e.target.value
              })}
            />

            <label>Operator</label>
            <select
              value={form.operator}
              onChange={e => setForm({
                ...form,
                operator: e.target.value
              })}
            >
              <option value="contains">Contains</option>
              <option value="equals">Equals</option>
              <option value="exists">Exists</option>
            </select>

            {form.operator !== 'exists' && (
              <>
                <label>Expected Value</label>
                <input
                  required
                  value={form.value}
                  placeholder="powershell.exe"
                  onChange={e => setForm({
                    ...form,
                    value: e.target.value
                  })}
                />
              </>
            )}

            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={e => setForm({
                  ...form,
                  enabled: e.target.checked
                })}
              />
              Enable this rule immediately
            </label>

            <div className="modal-actions">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setFormOpen(false)}
              >
                Cancel
              </button>

              <button className="primary-btn" disabled={busy}>
                <Save size={16}/>
                {busy ? 'Saving...' : 'Save Rule'}
              </button>
            </div>
          </form>
        </div>
      )}
    </section>
  );


  const policiesPage = () => (
    <section className="rules-page">
      <div className="rules-toolbar">
        <div>
          <h2>Response Policies</h2>
          <p className="muted">
            Configure endpoint monitoring and response policies.
          </p>
        </div>

        <button
          className="primary-btn"
          onClick={openCreatePolicy}
        >
          <Plus size={17}/> Create Policy
        </button>
      </div>

      <div className="rule-stats">
        <div className="card">
          <small>Total Policies</small>
          <strong>{(data.policies || []).length}</strong>
        </div>

        <div className="card">
          <small>Enabled</small>
          <strong>
            {(data.policies || []).filter(
              p => Boolean(Number(p.enabled))
            ).length}
          </strong>
        </div>

        <div className="card">
          <small>Disabled</small>
          <strong>
            {(data.policies || []).filter(
              p => !Number(p.enabled)
            ).length}
          </strong>
        </div>
      </div>

      <div className="rule-list">
        {(data.policies || []).map(row => {
          const definition = parseDefinition(row.definition);
          const enabled = Boolean(Number(row.enabled));

          return (
            <article className="rule-card" key={row.policy_id}>
              <div className="rule-main">
                <div className="rule-heading">
                  <h3>{row.name}</h3>

                  <span className={`status-pill ${enabled ? 'on' : 'off'}`}>
                    {enabled ? 'Enabled' : 'Disabled'}
                  </span>
                </div>

                <p className="muted">
                  {definition.description || 'No description provided.'}
                </p>

                <div className="rule-meta">
                  <span>ID: {row.policy_id}</span>
                  <span>Version: {row.version}</span>
                </div>

                <div className="condition-preview">
                  <strong>Monitoring Configuration</strong>
                  <p>
                    File Monitoring: {definition.file_monitoring ? 'ON' : 'OFF'}
                  </p>
                  <p>
                    Process Monitoring: {definition.process_monitoring ? 'ON' : 'OFF'}
                  </p>
                  <p>
                    Network Monitoring: {definition.network_monitoring ? 'ON' : 'OFF'}
                  </p>
                  <p>
                    Auto Quarantine: {definition.auto_quarantine ? 'ON' : 'OFF'}
                  </p>
                </div>
              </div>

              <div className="rule-actions">
                <button
                  className="secondary-btn"
                  onClick={() => togglePolicy(row)}
                >
                  <Power size={16}/>
                  {enabled ? 'Disable' : 'Enable'}
                </button>

                <button
                  className="secondary-btn"
                  onClick={() => openEditPolicy(row)}
                >
                  <Pencil size={16}/> Edit
                </button>

                <button
                  className="danger-btn"
                  onClick={() => deletePolicy(row)}
                >
                  <Trash2 size={16}/> Delete
                </button>
              </div>
            </article>
          );
        })}

        {!(data.policies || []).length && (
          <div className="empty-state">
            <Shield size={30}/>
            <h3>No response policies yet</h3>
            <p>
              Create your first policy to configure endpoint protection.
            </p>
            <button
              className="primary-btn"
              onClick={openCreatePolicy}
            >
              <Plus size={17}/> Create First Policy
            </button>
          </div>
        )}
      </div>

      {policyFormOpen && (
        <div className="modal-backdrop">
          <form className="rule-modal" onSubmit={savePolicy}>
            <div className="modal-heading">
              <div>
                <h2>
                  {policyEditing
                    ? 'Edit Response Policy'
                    : 'Create Response Policy'}
                </h2>
                <p className="muted">
                  Configure endpoint monitoring and response behavior.
                </p>
              </div>

              <button
                type="button"
                className="icon-btn"
                onClick={() => setPolicyFormOpen(false)}
              >
                <X size={20}/>
              </button>
            </div>

            <label>Policy ID</label>
            <input
              required
              disabled={policyEditing}
              value={policyForm.policy_id}
              placeholder="e.g. endpoint-protection-001"
              onChange={e => setPolicyForm({
                ...policyForm,
                policy_id: e.target.value
              })}
            />

            <label>Policy Name</label>
            <input
              required
              value={policyForm.name}
              placeholder="Basic Endpoint Protection"
              onChange={e => setPolicyForm({
                ...policyForm,
                name: e.target.value
              })}
            />

            <label>Description</label>
            <textarea
              rows="2"
              value={policyForm.description}
              placeholder="Describe the purpose of this policy..."
              onChange={e => setPolicyForm({
                ...policyForm,
                description: e.target.value
              })}
            />

            <h3 className="condition-title">
              Monitoring Configuration
            </h3>

            {[
              ['file_monitoring', 'File Monitoring'],
              ['process_monitoring', 'Process Monitoring'],
              ['network_monitoring', 'Network Monitoring'],
              ['auto_quarantine', 'Auto Quarantine']
            ].map(([key, label]) => (
              <label className="checkbox-label" key={key}>
                <input
                  type="checkbox"
                  checked={policyForm[key]}
                  onChange={e => setPolicyForm({
                    ...policyForm,
                    [key]: e.target.checked
                  })}
                />
                {label}
              </label>
            ))}

            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={policyForm.enabled}
                onChange={e => setPolicyForm({
                  ...policyForm,
                  enabled: e.target.checked
                })}
              />
              Enable this policy immediately
            </label>

            <div className="modal-actions">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setPolicyFormOpen(false)}
              >
                Cancel
              </button>

              <button className="primary-btn" disabled={busy}>
                <Save size={16}/>
                {busy ? 'Saving...' : 'Save Policy'}
              </button>
            </div>
          </form>
        </div>
      )}
    </section>
  );


  const currentKey = PAGE_KEY[page];

  return (
    <div className="app">
      <aside>
        <img className="brand" src={logo} alt="AegisX"/>
        <small>MANAGEMENT CONSOLE</small>

        {NAV.map(([name, Icon]) => (
          <button
            key={name}
            className={page === name ? 'active' : ''}
            onClick={() => {
              setPage(name);
              setError('');
              setNotice('');
            }}
          >
            <Icon size={17}/> {name}
          </button>
        ))}
        <ThemePicker/>
        <label className="lang-pick">Bahasa
          <select value={getLanguage()} onChange={e => setLanguage(e.target.value)}>
            <option value="id">Indonesia</option><option value="en">English</option>
          </select>
        </label>
      </aside>

      <main>
        <header>
          <div>
            <h1>{page}</h1>
            <p>Endpoint security management</p>
          </div>

          <button onClick={load}>
            <RefreshCw size={16}/> Refresh
          </button>
        </header>

        {error && (
          <div className="error">{error}</div>
        )}

        {notice && (
          <div className="success-message">{notice}</div>
        )}

        {page === 'Endpoint Activity' && <ScanLog api={api}/>}
        {page === 'Detection Rules' && <Behavior api={api}/>}
        {page === 'Overview' && <Posture api={api}/>}
        {page === 'Overview' && <Analytics api={api} detections={data.detections || []}/>}
        {page === 'Overview' ? (
          <>
            <div className="cards">
              {[
                ['Endpoints', (data.agents || []).length],
                ['Events', (data.events || []).length],
                ['Detections', (data.detections || []).length],
                ['Cases', (data.cases || []).length]
              ].map(([name, value]) => (
                <div className="card" key={name}>
                  <small>{name}</small>
                  <strong>{value}</strong>
                </div>
              ))}
            </div>

            {table('agents')}
            {table('detections')}
          </>
        ) : page === 'Detection Rules' ? (
          rulesPage()
        ) : page === 'Response Policies' ? (
          policiesPage()
        ) : page === 'Incidents' ? (
          <Incidents api={api}/>
        ) : page === 'Threat Response' ? (
          <><ThreatSettings api={api}/><Quarantined api={api}/><Whitelist api={api}/><Whitelist api={api} list="blocklist" title="Blacklist"/></>
        ) : page === 'Investigation Center' ? (
          investigationPage()
        ) : (
          table(currentKey || 'events')
        )}

        <footer>
          Local MVP · Do not expose development server publicly.
        </footer>
      </main>
    </div>
  );
}

function SeverityBar({ detections }) {
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(name => ({
    name, key: name.toLowerCase(),
    count: detections.filter(d => String(d.severity).toUpperCase() === name).length
  }));
  return (
    <section className="threat">
      <h2>{detections.length ? `${detections.length} detections by severity` : 'No detections yet'}</h2>
      <div className="threat-bar">
        {levels.filter(l => l.count).map(l => (
          <span key={l.key} className={`${l.key}-bg`} style={{ flexGrow: l.count }}/>
        ))}
      </div>
      <div className="threat-legend">
        {levels.map(l => (
          <span key={l.key}><i className={`${l.key}-bg`}/><b>{l.count}</b>{l.key}</span>
        ))}
      </div>
    </section>
  );
}

const TI_FIELDS = [
  ['ip_alert', 'IP: alert mulai skor'], ['ip_review', 'IP: minta keputusan mulai skor'],
  ['web_alert', 'Domain/URL: alert mulai (engine)'], ['web_block', 'Domain/URL: blokir mulai (engine)'],
  ['file_quarantine', 'File: karantina mulai (engine VT)']
];

function ThreatSettings({ api }) {
  const [cfg, setCfg] = React.useState(null);
  const [rows, setRows] = React.useState([]);
  const [note, setNote] = React.useState('');
  const run = async fn => { try { await fn(); } catch (e) { setNote(e.message); } };
  const load = () => run(async () => setRows(await api('/api/intel/pending')));
  React.useEffect(() => { run(async () => setCfg(await api('/api/intel/settings'))); load(); }, []);
  const save = () => run(async () => {
    const body = Object.fromEntries(TI_FIELDS.map(([k]) => [k, Number(cfg[k])]));
    await api('/api/intel/settings', { method: 'PUT', body: JSON.stringify(body) });
    setNote('Tersimpan');
  });
  const decide = (id, decision) => run(async () => {
    await api('/api/intel/decide', { method: 'POST', body: JSON.stringify({ detection_id: id, decision }) });
    await load();
  });
  return (
    <section className="threat">
      <h2>Threat Intel Thresholds</h2>
      {cfg && <div className="ti-grid">{TI_FIELDS.map(([k, label]) => (
        <label key={k}>{label}
          <input type="number" min="1" value={cfg[k]} onChange={e => setCfg({ ...cfg, [k]: e.target.value })}/>
        </label>
      ))}</div>}
      <button className="primary-btn" onClick={save}>Save thresholds</button> <span>{note}</span>
      <h2 style={{ marginTop: 24 }}>Block or Allow</h2>
      {!rows.length && <p>Tidak ada yang menunggu.</p>}
      <div className="ti-scroll">
      {rows.map(r => (
        <div className="ti-row" key={r.detection_id}>
          <code>{r.indicator}</code><span>{r.status} · skor {r.score}</span>
          <button className="secondary-btn" onClick={() => decide(r.detection_id, 'BLOCK')}>Block</button>
          <button className="secondary-btn" onClick={() => decide(r.detection_id, 'ALLOW')}>Allow</button>
        </div>
      ))}
      </div>
    </section>
  );
}

function Whitelist({ api, list = 'allowlist', title = 'Whitelist' }) {
  const [items, setItems] = React.useState([]);
  const [value, setValue] = React.useState('');
  const [note, setNote] = React.useState('');
  const call = async (method, v) => {
    try {
      const options = method ? { method, body: JSON.stringify({ value: v }) } : {};
      setItems(await api(`/api/intel/${list}`, options));
      setNote('');
      if (method === 'POST') setValue('');
    } catch (e) { setNote(String(e.message)); }
  };
  React.useEffect(() => { call(); }, []);
  return (
    <section className="threat">
      <h2>{title}</h2>
      <div className="ti-row">
        <input className="ti-input" value={value} onChange={e => setValue(e.target.value)}
          placeholder="SHA256, IP, domain, atau URL"/>
        <button className="primary-btn" disabled={value.trim().length < 3} onClick={() => call('POST', value)}>Add</button>
        <button className="secondary-btn" onClick={() => call()}>Refresh</button>
      </div>
      {note && <p>{note}</p>}
      {!items.length && <p>{title} masih kosong.</p>}
      <div className="ti-scroll">
      {items.map(item => (
        <div className="ti-row" key={item}>
          <code>{item}</code>
          <button className="secondary-btn" onClick={() => call('DELETE', item)}>Remove</button>
        </div>
      ))}
      </div>
    </section>
  );
}

function Quarantined({ api }) {
  const [items, setItems] = React.useState([]);
  const [note, setNote] = React.useState('');
  const load = async () => {
    try { setItems(await api('/api/intel/quarantine')); }
    catch (e) { setNote(String(e.message)); }
  };
  React.useEffect(() => {
    load();
    const timer = setInterval(load, 10000);
    return () => clearInterval(timer);
  }, []);
  const restore = async item => {
    if (!window.confirm(`Restore ${item.path}? File juga masuk whitelist.`)) return;
    try {
      await api('/api/intel/restore', { method: 'POST', body: JSON.stringify({ endpoint_id: item.endpoint_id, id: item.id }) });
      setNote('Diminta. Agent memulihkan dalam beberapa detik.');
    } catch (e) { setNote(String(e.message)); }
  };
  return (
    <section className="threat">
      <h2>Quarantined Files</h2>
      {note && <p>{note}</p>}
      {!items.length && <p>Tidak ada file di karantina.</p>}
      <div className="ti-scroll">
      {items.map(item => (
        <div className="ti-row" key={item.id}>
          <code>{item.path}</code>
          <button className="secondary-btn" onClick={() => restore(item)}>Restore</button>
        </div>
      ))}
      </div>
    </section>
  );
}

function usePolled(api, path) {
  const [data, setData] = React.useState([]);
  const [error, setError] = React.useState('');
  const load = async () => {
    try { setData(await api(path)); setError(''); }
    catch (e) { setError(String(e.message)); }
  };
  React.useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, []);
  return [data, setData, error, setError];
}

function ScanLog({ api }) {
  const [rows, , error] = usePolled(api, '/api/intel/scanlog');
  return (
    <section className="threat">
      <h2>Scan Log</h2>
      {error && <p>{error}</p>}
      {!rows.length && <p>Belum ada scan.</p>}
      <div className="ti-scroll">{rows.map((r, i) => (
        <div className="ti-row" key={i}>
          <span>{when(r.time)}</span><span>{r.kind}</span>
          <code>{r.target}</code><span>{r.result} · {r.score}</span>
        </div>
      ))}</div>
    </section>
  );
}

const EMPTY_RULE = { name: '', policy: '', severity: 'HIGH', event_type: 'PROCESS', conditions: {} };

function Behavior({ api }) {
  const [rules, setRules, error, setError] = usePolled(api, '/api/behavior/rules');
  const [alerts] = usePolled(api, '/api/behavior/alerts');
  const [form, setForm] = React.useState(EMPTY_RULE);
  const call = async (path, method, body) => {
    try { setRules(await api(path, { method, body: body && JSON.stringify(body) })); setError(''); return true; }
    catch (e) { setError(String(e.message)); return false; }
  };
  const save = async () => { if (await call('/api/behavior/rules', 'POST', form)) setForm(EMPTY_RULE); };
  const field = (key, label) => (
    <label>{label}<input value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value })}/></label>
  );
  const select = (key, label, options) => (
    <label>{label}<select className="ti-input" value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value })}>
      {options.map(o => <option key={o}>{o}</option>)}
    </select></label>
  );
  const valid = form.name.length > 1 && form.policy.length > 1 && Object.values(form.conditions).some(Boolean);
  return (
    <section className="threat">
      <h2>Behavior Rules</h2>
      <div className="ti-grid">
        {field('name', 'Nama rule')}{field('policy', 'Nama policy')}
        {select('severity', 'Severity', ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])}
        {select('event_type', 'Jenis aktivitas', ['PROCESS', 'FILE', 'NETWORK', 'USB', 'YARA'])}
        {['process_name', 'parent_name', 'command_line', 'path', 'remote'].map(k => (
          <label key={k}>{k} mengandung<input value={form.conditions[k] || ''}
            onChange={e => setForm({ ...form, conditions: { ...form.conditions, [k]: e.target.value } })}/></label>
        ))}
      </div>
      <button className="primary-btn" disabled={!valid} onClick={save}>Add rule</button> <span>{error}</span>
      <div className="ti-scroll">
      {rules.map(r => (
        <div className="ti-row" key={r.id}>
          <code>{r.name} · {r.policy} · {r.event_type}: {Object.entries(r.conditions).filter(x => x[1]).map(x => x.join('~')).join(' AND ')}</code>
          <button className="secondary-btn" onClick={() => call(`/api/behavior/rules/${r.id}/toggle`, 'POST')}>{r.enabled ? 'Disable' : 'Enable'}</button>
          <button className="secondary-btn" onClick={() => call(`/api/behavior/rules/${r.id}`, 'DELETE')}>Delete</button>
        </div>
      ))}
      </div>
      <h2 style={{ marginTop: 24 }}>Triggered Alerts</h2>
      {!alerts.length && <p>Belum ada rule yang terpicu.</p>}
      <div className="ti-scroll">{alerts.map(a => (
        <details className="ti-row" key={a.id}>
          <summary>{when(a.at)} · {a.severity} · rule: {a.rule} · policy: {a.policy} · status: TERDETEKSI saja</summary>
          {a.payload.guid && <ProcessTree api={api} guid={a.payload.guid}/>}
          <pre className="evidence-json">{JSON.stringify(a.payload, null, 2)}</pre>
        </details>
      ))}</div>
    </section>
  );
}

function Bars({ title, hours, field }) {
  const max = Math.max(1, ...hours.map(h => h[field]));
  return (
    <div>
      <p>{title} · {hours.reduce((sum, h) => sum + h[field], 0)} (24 jam, puncak {max}/jam)</p>
      <div className="ti-bars">{hours.map(h => (
        <span key={h.hour} style={{ height: `${h[field] / max * 100}%` }}
          title={`${new Date(h.hour).getHours()}:00 · ${h[field]}`}/>
      ))}</div>
    </div>
  );
}

function Line({ title, values, unit, top }) {
  const max = top || Math.max(1, ...values);
  const points = values.map((v, i) => `${i / Math.max(1, values.length - 1) * 300},${80 - v / max * 76}`).join(' ');
  return (
    <div>
      <p>{title}: <b>{values.length ? values[values.length - 1] : '-'} {unit}</b></p>
      <svg viewBox="0 0 300 80" preserveAspectRatio="none" className="ti-line"><polyline points={points}/></svg>
    </div>
  );
}

function ActivityMonitor({ api }) {
  const [data, setData] = React.useState(null);
  const [error, setError] = React.useState('');
  React.useEffect(() => {
    const load = () => api('/api/intel/monitor').then(d => { setData(d); setError(''); }).catch(e => setError(String(e.message)));
    load();
    const timer = setInterval(load, 10000);
    return () => clearInterval(timer);
  }, []);
  const m = data ? data.metrics : [];
  return (
    <section className="threat">
      <h2>Activity and resources</h2>
      {error && <p>{error}</p>}
      {data && <div className="ti-charts">
        <Bars title="Events" hours={data.hours} field="events"/>
        <Bars title="Detections" hours={data.hours} field="detections"/>
        <Line title="CPU laptop" values={m.map(x => x.cpu)} unit="%" top={100}/>
        <Line title="RAM laptop" values={m.map(x => x.ram)} unit="%" top={100}/>
        <Line title="CPU dipakai EDR" values={m.map(x => x.edr_cpu)} unit="%"/>
        <Line title="RAM dipakai EDR" values={m.map(x => x.edr_ram_mb)} unit="MB"/>
      </div>}
    </section>
  );
}

function logout() {
  sessionStorage.removeItem('edr_token');
  window.location.reload();
}

function Root() {
  const [form, setForm] = React.useState({ username: '', password: '' });
  const [error, setError] = React.useState('');
  if (sessionStorage.getItem('edr_token')) {
    return <><App/><button className="secondary-btn logout-btn" onClick={logout}>Log out</button></>;
  }
  const submit = async e => {
    e.preventDefault();
    try {
      const base = import.meta.env.VITE_API_BASE || 'http://127.0.0.1:8000';
      const response = await fetch(base + '/api/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form)
      });
      const body = await response.json();
      if (!response.ok) return setError(typeof body.detail === 'string' ? body.detail : 'Login gagal');
      sessionStorage.setItem('edr_token', body.token);
      window.location.reload();
    } catch { setError('Backend tidak bisa dihubungi'); }
  };
  const field = (key, label, type) => (
    <label>{label}<input className="ti-input" type={type} value={form[key]} required
      onChange={e => setForm({ ...form, [key]: e.target.value })}/></label>
  );
  return (
    <form className="threat login" onSubmit={submit}>
      <img className="brand-login" src={logoSpectra} alt="AegisX Advanced Endpoint Defense, powered by Spectra Intelligence Engine"/>
      {field('username', 'Username', 'text')}
      {field('password', 'Password', 'password')}
      <button className="primary-btn" type="submit">Log in</button>
      {error && <p>{error}</p>}
    </form>
  );
}

function ProcessTree({ api, guid }) {
  const [rows, setRows] = React.useState(null);
  const load = async () => {
    try { setRows(await api(`/api/behavior/tree/${encodeURIComponent(guid)}`)); }
    catch { setRows([]); }
  };
  return (
    <div>
      <button className="secondary-btn" onClick={load}>Process tree</button>
      {rows && !rows.length && <p>Data proses tidak ditemukan.</p>}
      {rows && rows.map((p, i) => (
        <div className={p.target ? 'ti-node target' : 'ti-node'} key={i} style={{ paddingLeft: p.depth * 18 }}>
          <b>{p.depth ? '└ ' : ''}{p.process_name}</b> <span>PID {p.pid}</span>
          <code>{p.command_line}</code>
        </div>
      ))}
    </div>
  );
}

function Incidents({ api }) {
  const [list, , error] = usePolled(api, '/api/behavior/incidents');
  const [all, setAll] = React.useState(false);
  const shown = list.filter(i => all || i.alerts.length > 1);
  return (
    <section className="threat">
      <h2>Incident Timeline</h2>
      <label><input type="checkbox" checked={all} onChange={e => setAll(e.target.checked)}/> Tampilkan juga alert tunggal</label>
      {error && <p>{error}</p>}
      {!shown.length && <p>Belum ada insiden.</p>}
      <div className="ti-scroll">
      {shown.map(i => (
        <details className="ti-row" key={i.id}>
          <summary>
            <b className={`severity-text ${i.severity.toLowerCase()}`}>{i.severity}</b>{' '}
            {when(i.start)} · {i.alerts.length} alert · {i.alerts[0].title}
          </summary>
          <ol className="timeline">
            {i.alerts.map(a => (
              <li key={a.id} className={a.severity.toLowerCase()}>
                <span>{when(a.at)} · {a.severity} · {a.status}</span>
                <b>{a.title}</b>{a.who && <span> {a.who}</span>}
                <code>{a.what}</code>
                {a.guid && <ProcessTree api={api} guid={a.guid}/>}
              </li>
            ))}
          </ol>
        </details>
      ))}
      </div>
    </section>
  );
}

function Posture({ api }) {
  const [data, setData] = React.useState(null);
  React.useEffect(() => {
    const load = () => api('/api/intel/health').then(setData).catch(() => setData(null));
    load();
    const timer = setInterval(load, 15000);
    return () => clearInterval(timer);
  }, []);
  if (!data) return null;
  const problems = Object.values(data.problems);
  return (
    <section className={problems.length ? 'posture warn' : 'posture'}>
      {problems.length ? <AlertTriangle size={40}/> : <Shield size={40}/>}
      <div>
        <h2>{problems.length ? `${problems.length} hal perlu dicek` : 'Endpoint terlindungi'}</h2>
        {problems.map(p => <p key={p}>{p}</p>)}
        <pre>{data.summary}</pre>
      </div>
    </section>
  );
}

const THEMES = ['gelap', 'light', 'hitam', 'ungu', 'hijau'];

const THEME_NAMES = { gelap: 'Dark', light: 'Light', hitam: 'Black', ungu: 'Purple', hijau: 'Green' };

function savedTheme() {
  try { return localStorage.getItem('edr_theme') || 'gelap'; }
  catch { return 'gelap'; }
}
document.documentElement.dataset.theme = savedTheme();

function ThemePicker() {
  const [theme, setTheme] = React.useState(savedTheme);
  const change = e => {
    setTheme(e.target.value);
    document.documentElement.dataset.theme = e.target.value;
    try { localStorage.setItem('edr_theme', e.target.value); } catch { /* tetap jalan tanpa disimpan */ }
  };
  return (
    <label className="theme-pick">Tema
      <select value={theme} onChange={change}>{THEMES.map(t => <option key={t} value={t}>{THEME_NAMES[t]}</option>)}</select>
    </label>
  );
}

const COLORS = { CRITICAL: '#ff5d73', HIGH: '#ff9f43', MEDIUM: '#ffd166', LOW: '#3ecf8e' };
const countryName = code => {
  try { return new Intl.DisplayNames([getLanguage()], { type: 'region' }).of(code); }
  catch { return code; }
};

function Donut({ parts, label }) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  let offset = 25;
  return (
    <svg viewBox="0 0 42 42" className="donut">
      <circle cx="21" cy="21" r="15.9" className="track"/>
      {total > 0 && parts.map(p => {
        const size = p.value / total * 100;
        const el = <circle key={p.name} cx="21" cy="21" r="15.9" stroke={p.color} strokeDasharray={`${size} ${100 - size}`} strokeDashoffset={offset}/>;
        offset -= size;
        return el;
      })}
      <text x="21" y="22">{label}</text>
    </svg>
  );
}

function Gauge({ value }) {
  return (
    <svg viewBox="0 0 100 58" className="gauge">
      <defs><linearGradient id="g"><stop offset="0" stopColor="#ff5d73"/><stop offset=".5" stopColor="#ffd166"/><stop offset="1" stopColor="#3ecf8e"/></linearGradient></defs>
      <path d="M10 50 A40 40 0 0 1 90 50" className="track"/>
      {value > 0 && <path d="M10 50 A40 40 0 0 1 90 50" stroke="url(#g)" pathLength="100" strokeDasharray={`${value} 100`}/>}
      <text x="50" y="48">{value === null ? "–" : `${value}%`}</text>
    </svg>
  );
}

function Area({ values, color, top }) {
  const max = top || Math.max(1, ...values);
  const line = values.map((v, i) => `${i / Math.max(1, values.length - 1) * 300},${90 - v / max * 84}`).join(' ');
  return (
    <svg viewBox="0 0 300 90" preserveAspectRatio="none" className="area">
      {values.length > 1 && <polygon points={`0,90 ${line} 300,90`} fill={color} opacity=".18"/>}
      <polyline points={line} stroke={color}/>
    </svg>
  );
}

function WorldMap({ countries }) {
  return (
    <svg viewBox="0 30 1000 390" className="map">
      <path d={LAND} className="land"/>
      {countries.filter(c => POINTS[c.country]).map(c => (
        <g key={c.country} className={c.flagged ? 'pin bad' : 'pin'} transform={`translate(${POINTS[c.country]})`}>
          <circle r={5 + Math.min(14, Math.sqrt(c.ips) * 2)} className="halo"/>
          <circle r="4"/>
          <title>{`${countryName(c.country)}: ${c.ips} IP, ${c.flagged} dicurigai, skor tertinggi ${c.max_score}`}</title>
        </g>
      ))}
    </svg>
  );
}

function Analytics({ api, detections }) {
  const [monitor] = usePolled(api, '/api/intel/monitor');
  const [geo] = usePolled(api, '/api/intel/geo');
  const [health] = usePolled(api, '/api/intel/health');
  const hours = monitor.hours || [];
  const metrics = monitor.metrics || [];
  const countries = geo.countries || [];
  const last = key => metrics.length ? metrics[metrics.length - 1][key] : 0;
  const levels = Object.keys(COLORS).map(name => ({ name, color: COLORS[name], value: detections.filter(d => d.severity === name).length }));
  const found = /(\d+)\/(\d+)/.exec((health.summary || '').split('Belum lengkap')[1] || '');
  const complete = found && Number(found[2]) ? Math.round((1 - found[1] / found[2]) * 100) : null;
  const peak = Math.max(1, ...hours.map(h => h.events));
  const ips = countries.reduce((s, c) => s + c.ips, 0);
  const most = Math.max(1, ...countries.map(c => c.ips));
  return (
    <div className="dash">
      <section className="tile w8">
        <h2>Asal Negara IP <span>{ips} IP · {countries.length} negara</span></h2>
        <WorldMap countries={countries}/>
        <p>Titik merah: ada IP yang dicurigai. Negara tempat IP terdaftar, belum tentu lokasi penyerang.</p>
      </section>
      <section className="tile w4">
        <h2>Negara Teratas</h2>
        {!countries.length && <p>Terisi setelah ada IP yang dicek AbuseIPDB.</p>}
        {countries.slice(0, 6).map(c => (
          <div className="meter" key={c.country}>
            <span>{countryName(c.country)}<b>{c.ips}</b></span>
            <i><em className={c.flagged ? 'bad' : ''} style={{ width: `${c.ips / most * 100}%` }}/></i>
          </div>
        ))}
        {(geo.top || []).slice(0, 3).map(t => <div className="ipline" key={t.ip}><code>{t.ip}</code><span>{t.country} · {t.score}</span></div>)}
      </section>
      <section className="tile w4">
        <h2>Deteksi per Severity</h2>
        <div className="split">
          <Donut parts={levels} label={detections.length}/>
          <ul>{levels.map(l => <li key={l.name}><i style={{ background: l.color }}/>{l.name.toLowerCase()} <b>{l.value}</b></li>)}</ul>
        </div>
      </section>
      <section className="tile w4">
        <h2>Cakupan Scan <span>30 menit</span></h2>
        <Gauge value={complete}/>
        <p>Persentase pengecekan yang dijawab lengkap.</p>
      </section>
      <section className="tile w4">
        <h2>Resource</h2>
        {[['CPU laptop', 'cpu', '#4c9bff'], ['RAM laptop', 'ram', '#a971ff']].map(([name, key, color]) => (
          <div key={key}>
            <div className="ipline"><span>{name}</span><b>{last(key)}%</b></div>
            <Area values={metrics.map(m => m[key])} color={color} top={100}/>
          </div>
        ))}
        <p>EDR: {last('edr_cpu')}% CPU, {last('edr_ram_mb')} MB RAM</p>
      </section>
      <section className="tile w12">
        <h2>Aktivitas 24 Jam <span>event (ungu) dan deteksi (oranye)</span></h2>
        <div className="hours">{hours.map(h => (
          <div key={h.hour} title={`${new Date(h.hour).getHours()}:00 · ${h.events} event · ${h.detections} deteksi`}>
            <i style={{ height: `${h.events / peak * 100}%` }}/>
            <i className="det" style={{ height: `${h.detections / Math.max(1, ...hours.map(x => x.detections)) * 100}%` }}/>
            <small>{new Date(h.hour).getHours()}</small>
          </div>
        ))}</div>
      </section>
    </div>
  );
}

function pretty(key) {
  const text = key.replace(/_/g, ' ').replace(/\bid\b/, 'ID').replace(/\bos\b/, 'OS');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function when(value) {
  const parts = /^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d(?::\d\d(?:\.\d+)?)?)(Z|[+-]\d\d:?\d\d)?$/.exec(value || '');
  if (!parts) return value;
  const date = new Date(`${parts[1]}T${parts[2]}${parts[3] || 'Z'}`);
  return date.toLocaleString(getLanguage() === 'en' ? 'en-GB' : 'id-ID', {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit'
  });
}

startTranslation();

createRoot(document.getElementById('root')).render(<Root />);