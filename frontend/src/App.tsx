import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  ChevronRight,
  CircleDot,
  Clock3,
  Crosshair,
  Database,
  Fingerprint,
  Gauge,
  Globe2,
  LayoutDashboard,
  ListFilter,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldAlert,
  TerminalSquare,
  ThumbsDown,
  ThumbsUp,
  UserRound,
  X,
} from "lucide-react";

type Severity = "low" | "medium" | "high" | "critical";
type DetailTab = "overview" | "timeline" | "attack" | "response";

type Incident = {
  id: string;
  opened_at: string;
  updated_at: string;
  entity_key: string;
  alert_count: number;
  highest_severity: Severity;
  risk_score: number;
  risk_reasons: string[];
};

type Alert = {
  id: string;
  timestamp: string;
  source: string;
  host: string | null;
  user: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  raw_event: Record<string, unknown>;
};

type IncidentDetail = Incident & { alerts: Alert[] };

type Technique = {
  technique_id: string;
  technique_name: string;
  tactic: string;
  rationale: string;
  evidence_alert_ids: string[];
  reference_url: string;
};

type Enrichment = {
  assets: Array<{
    asset_id: string;
    host: string;
    criticality: string;
    owner: string;
    environment: string;
  }>;
  indicators: Array<{
    ip: string;
    classification: string;
    score: number;
    reason: string;
    source: string;
    address_scope: string;
  }>;
};

type ResponseSuggestion = {
  category: string;
  title: string;
  rationale: string;
  evidence_alert_ids: string[];
  requires_human_approval: boolean;
};

const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

function formatTime(value: string) {
  return new Intl.DateTimeFormat("en", {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

function shortTime(value: string) {
  return new Intl.DateTimeFormat("en", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(value));
}

function entityLabel(key: string) {
  const separator = key.indexOf(":");
  return separator >= 0 ? key.slice(separator + 1) : key;
}

export default function App() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [enrichment, setEnrichment] = useState<Enrichment | null>(null);
  const [suggestions, setSuggestions] = useState<ResponseSuggestion[]>([]);
  const [tab, setTab] = useState<DetailTab>("overview");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [feedback, setFeedback] = useState<"true" | "false" | null>(null);

  async function loadIncident(id: string) {
    setFeedback(null);
    try {
      const [detailResponse, mappingResponse, enrichmentResponse, suggestionResponse] =
        await Promise.all([
          fetch(`${API_URL}/api/incidents/${id}`),
          fetch(`${API_URL}/api/incidents/${id}/attack-mapping`),
          fetch(`${API_URL}/api/incidents/${id}/enrichment`),
          fetch(`${API_URL}/api/incidents/${id}/response-suggestions`),
        ]);

      if (!detailResponse.ok) throw new Error(`Incident request failed (${detailResponse.status})`);
      setSelected((await detailResponse.json()) as IncidentDetail);

      if (mappingResponse.ok) {
        const mapping = await mappingResponse.json();
        setTechniques(mapping.techniques ?? []);
      }
      if (enrichmentResponse.ok) setEnrichment((await enrichmentResponse.json()) as Enrichment);
      if (suggestionResponse.ok) {
        const response = await suggestionResponse.json();
        setSuggestions(response.suggestions ?? []);
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not load incident details");
    }
  }

  async function loadIncidents() {
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`${API_URL}/api/incidents`);
      if (!response.ok) throw new Error(`Incident request failed (${response.status})`);
      const result = (await response.json()) as Incident[];
      setIncidents(result);
      if (selected) {
        const stillExists = result.some((incident) => incident.id === selected.id);
        if (stillExists) await loadIncident(selected.id);
        else if (result[0]) await loadIncident(result[0].id);
        else setSelected(null);
      } else if (result[0]) {
        await loadIncident(result[0].id);
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not load incidents");
    } finally {
      setLoading(false);
    }
  }

  async function submitFeedback(isTruePositive: boolean) {
    if (!selected) return;
    try {
      const response = await fetch(`${API_URL}/api/incidents/${selected.id}/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          is_true_positive: isTruePositive,
          notes: isTruePositive ? "Confirmed by analyst" : "Dismissed by analyst",
        }),
      });
      if (!response.ok) throw new Error("Feedback could not be saved");
      setFeedback(isTruePositive ? "true" : "false");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Feedback could not be saved");
    }
  }

  useEffect(() => {
    void loadIncidents();
    const timer = window.setInterval(() => void loadIncidents(), 15000);
    return () => window.clearInterval(timer);
  }, []);

  const filteredIncidents = useMemo(() => {
    const term = search.toLowerCase().trim();
    if (!term) return incidents;
    return incidents.filter((incident) =>
      `${incident.entity_key} ${incident.highest_severity} ${incident.risk_score}`
        .toLowerCase()
        .includes(term),
    );
  }, [incidents, search]);

  const totalAlerts = incidents.reduce((sum, incident) => sum + incident.alert_count, 0);
  const reduction = totalAlerts
    ? Math.max(0, Math.round((1 - incidents.length / totalAlerts) * 100))
    : 0;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-mark" aria-label="AI SOC">
          <ShieldCheck size={22} strokeWidth={2.2} />
          <span>SOC</span>
        </div>
        <nav className="side-nav" aria-label="Primary">
          <button className="nav-item active" title="Incident console"><LayoutDashboard size={18} /><span>Console</span></button>
          <button className="nav-item" title="Investigations"><Crosshair size={18} /><span>Investigate</span></button>
          <button className="nav-item" title="Assets"><Fingerprint size={18} /><span>Assets</span></button>
          <button className="nav-item" title="Telemetry"><Database size={18} /><span>Telemetry</span></button>
        </nav>
        <div className="analyst-avatar" title="Analyst">AR</div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">Operations / Security Console</p>
            <h1>Incident Command</h1>
          </div>
          <div className="topbar-actions">
            <label className="global-search">
              <Search size={15} />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search incidents"
              />
              <span className="key-hint">⌘ K</span>
            </label>
            <button className="icon-button" title="Notifications"><Bell size={17} /><span className="notification-dot" /></button>
            <button className="refresh-button" onClick={() => void loadIncidents()} disabled={loading}>
              <RefreshCw size={15} className={loading ? "spinning" : ""} />
              Refresh
            </button>
          </div>
        </header>

        {error && (
          <div className="error-banner">
            <AlertTriangle size={16} />
            <span>{error}</span>
            <button onClick={() => setError("")}><X size={14} /></button>
          </div>
        )}

        <div className="metric-grid">
          <Metric icon={<ShieldAlert size={18} />} label="Open incidents" value={String(incidents.length)} trend="Live queue" tone="red" />
          <Metric icon={<Activity size={18} />} label="Alert intake" value={String(totalAlerts)} trend={`${incidents.length} correlated`} tone="blue" />
          <Metric icon={<Gauge size={18} />} label="Alert reduction" value={`${reduction}%`} trend="Noise removed" tone="green" />
          <Metric icon={<Clock3 size={18} />} label="Mean triage" value="< 2m" trend="This session" tone="amber" />
        </div>

        <div className="console-grid">
          <section className="incident-column">
            <div className="panel-header">
              <div>
                <div className="title-row">
                  <h2>Priority queue</h2>
                  <span className="live-pill"><span /> LIVE</span>
                </div>
                <p>{filteredIncidents.length} active incidents</p>
              </div>
              <button className="icon-button" title="Filter queue"><ListFilter size={16} /></button>
            </div>
            <div className="incident-list">
              {filteredIncidents.length === 0 ? (
                <div className="empty-state">
                  <Database size={28} />
                  <p>No incidents match this view</p>
                  <span>Replay the simulated scenario to populate the queue.</span>
                </div>
              ) : filteredIncidents.map((incident) => (
                <button
                  key={incident.id}
                  className={`incident-card ${selected?.id === incident.id ? "selected" : ""}`}
                  onClick={() => void loadIncident(incident.id)}
                >
                  <span className={`risk-rail severity-${incident.highest_severity}`} />
                  <div className="incident-card-main">
                    <div className="incident-card-top">
                      <span className={`severity-dot severity-${incident.highest_severity}`} />
                      <span className="severity-label">{incident.highest_severity}</span>
                      <span className="incident-age">Updated {formatTime(incident.updated_at)}</span>
                    </div>
                    <h3>{entityLabel(incident.entity_key)}</h3>
                    <p>{incident.alert_count} correlated alerts · host entity</p>
                  </div>
                  <div className="risk-value">
                    <strong>{incident.risk_score}</strong>
                    <span>RISK</span>
                  </div>
                  <ChevronRight className="card-chevron" size={16} />
                </button>
              ))}
            </div>
          </section>

          <section className="detail-column">
            {selected ? (
              <>
                <div className="detail-header">
                  <div className="detail-identity">
                    <div className={`entity-icon severity-${selected.highest_severity}`}>
                      <TerminalSquare size={19} />
                    </div>
                    <div>
                      <div className="detail-overline">
                        Incident <span>{selected.id.slice(0, 8).toUpperCase()}</span>
                      </div>
                      <h2>{entityLabel(selected.entity_key)}</h2>
                    </div>
                  </div>
                  <div className="detail-actions">
                    <button
                      className={feedback === "true" ? "feedback-button chosen" : "feedback-button"}
                      onClick={() => void submitFeedback(true)}
                      title="Mark true positive"
                    >
                      <ThumbsUp size={15} /> TP
                    </button>
                    <button
                      className={feedback === "false" ? "feedback-button chosen false" : "feedback-button"}
                      onClick={() => void submitFeedback(false)}
                      title="Mark false positive"
                    >
                      <ThumbsDown size={15} /> FP
                    </button>
                  </div>
                </div>

                <div className="detail-tabs" role="tablist">
                  {([
                    ["overview", "Overview"],
                    ["timeline", "Evidence"],
                    ["attack", "ATT&CK"],
                    ["response", "Response"],
                  ] as Array<[DetailTab, string]>).map(([value, label]) => (
                    <button
                      key={value}
                      className={tab === value ? "active" : ""}
                      onClick={() => setTab(value)}
                      role="tab"
                      aria-selected={tab === value}
                    >
                      {label}
                      {value === "timeline" && <span>{selected.alert_count}</span>}
                    </button>
                  ))}
                </div>

                <div className="detail-content">
                  {tab === "overview" && (
                    <OverviewTab incident={selected} enrichment={enrichment} techniques={techniques} />
                  )}
                  {tab === "timeline" && <TimelineTab alerts={selected.alerts} />}
                  {tab === "attack" && <AttackTab techniques={techniques} />}
                  {tab === "response" && <ResponseTab suggestions={suggestions} />}
                </div>
              </>
            ) : (
              <div className="detail-empty">
                <Crosshair size={30} />
                <h2>Select an incident</h2>
                <p>Choose a priority event to inspect evidence and response options.</p>
              </div>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}

function Metric({
  icon,
  label,
  value,
  trend,
  tone,
}: {
  icon: ReactNode;
  label: string;
  value: string;
  trend: string;
  tone: "red" | "blue" | "green" | "amber";
}) {
  return (
    <article className={`metric-card tone-${tone}`}>
      <div className="metric-icon">{icon}</div>
      <div>
        <p>{label}</p>
        <div className="metric-value-row">
          <strong>{value}</strong>
          <span>{trend}</span>
        </div>
      </div>
    </article>
  );
}

function OverviewTab({
  incident,
  enrichment,
  techniques,
}: {
  incident: IncidentDetail;
  enrichment: Enrichment | null;
  techniques: Technique[];
}) {
  return (
    <div className="overview-grid">
      <section className="analysis-card risk-card">
        <div className="card-title-row">
          <div>
            <p className="section-kicker">Risk assessment</p>
            <h3>Explainable priority score</h3>
          </div>
          <span className={`score-badge score-${incident.risk_score >= 80 ? "critical" : "high"}`}>
            {incident.risk_score}/100
          </span>
        </div>
        <div className="score-track"><span style={{ width: `${incident.risk_score}%` }} /></div>
        <ul className="reason-list">
          {incident.risk_reasons.map((reason) => (
            <li key={reason}><Check size={14} /><span>{reason}</span></li>
          ))}
        </ul>
      </section>

      <section className="analysis-card">
        <div className="card-title-row">
          <div>
            <p className="section-kicker">Context</p>
            <h3>Entity enrichment</h3>
          </div>
          <Globe2 size={17} />
        </div>
        <div className="context-grid">
          {enrichment?.assets.map((asset) => (
            <div className="context-row" key={asset.asset_id}>
              <span>Asset</span><strong>{asset.host}</strong>
              <em>{asset.criticality} criticality</em>
            </div>
          ))}
          {enrichment?.indicators.map((indicator) => (
            <div className="context-row" key={indicator.ip}>
              <span>Indicator</span><strong>{indicator.ip}</strong>
              <em>{indicator.classification}</em>
            </div>
          ))}
          {!enrichment && <p className="muted-copy">Enrichment context is loading.</p>}
        </div>
      </section>

      <section className="analysis-card full-width">
        <div className="card-title-row">
          <div>
            <p className="section-kicker">Mapped behavior</p>
            <h3>ATT&CK techniques</h3>
          </div>
          <span className="count-chip">{techniques.length}</span>
        </div>
        {techniques.length ? (
          <div className="technique-strip">
            {techniques.map((technique) => (
              <article key={technique.technique_id}>
                <span>{technique.technique_id}</span>
                <strong>{technique.technique_name}</strong>
                <p>{technique.tactic}</p>
              </article>
            ))}
          </div>
        ) : (
          <p className="muted-copy">No supported technique mapped with sufficient evidence.</p>
        )}
      </section>
    </div>
  );
}

function TimelineTab({ alerts }: { alerts: Alert[] }) {
  return (
    <section className="timeline-panel">
      {alerts.map((alert, index) => (
        <article className="timeline-event" key={alert.id}>
          <div className="timeline-marker">
            <span>{String(index + 1).padStart(2, "0")}</span>
            {index < alerts.length - 1 && <i />}
          </div>
          <div className="timeline-event-card">
            <div className="timeline-event-header">
              <div>
                <span className={`severity-text severity-${alert.severity}`}>{alert.severity}</span>
                <strong>{alert.rule_name}</strong>
              </div>
              <time>{shortTime(alert.timestamp)}</time>
            </div>
            <div className="event-meta">
              <span><Database size={12} /> {alert.source}</span>
              {alert.host && <span><TerminalSquare size={12} /> {alert.host}</span>}
              {alert.user && <span><UserRound size={12} /> {alert.user}</span>}
              {alert.src_ip && <span><Globe2 size={12} /> {alert.src_ip}</span>}
            </div>
            <code>{alert.rule_id}</code>
          </div>
        </article>
      ))}
    </section>
  );
}

function AttackTab({ techniques }: { techniques: Technique[] }) {
  const tactics = ["Initial Access", "Execution", "Persistence", "Credential Access", "Discovery", "Lateral Movement", "Impact"];
  return (
    <section className="attack-panel">
      <div className="attack-heading">
        <div>
          <p className="section-kicker">MITRE ATT&CK</p>
          <h3>Observed technique map</h3>
        </div>
        <span className="count-chip">{techniques.length} mapped</span>
      </div>
      <div className="matrix">
        {tactics.map((tactic) => {
          const matches = techniques.filter((technique) => technique.tactic === tactic);
          return (
            <div className="matrix-column" key={tactic}>
              <strong>{tactic}</strong>
              {matches.length ? matches.map((technique) => (
                <a href={technique.reference_url} target="_blank" rel="noreferrer" key={technique.technique_id}>
                  <span>{technique.technique_id}</span>
                  {technique.technique_name}
                </a>
              )) : <div className="matrix-empty">—</div>}
            </div>
          );
        })}
      </div>
      {techniques.length === 0 && (
        <p className="attack-empty">No mapped techniques. Preserve evidence and avoid unsupported attribution.</p>
      )}
    </section>
  );
}

function ResponseTab({ suggestions }: { suggestions: ResponseSuggestion[] }) {
  return (
    <section className="response-panel">
      <div className="approval-notice">
        <ShieldCheck size={17} />
        <div><strong>Human approval required</strong><p>All recommendations are advisory. No response action is executed.</p></div>
      </div>
      <div className="suggestion-list">
        {suggestions.map((suggestion) => (
          <article key={suggestion.title}>
            <div className={`suggestion-icon category-${suggestion.category}`}>
              {suggestion.category === "containment" ? <ShieldAlert size={16} /> : <CircleDot size={16} />}
            </div>
            <div>
              <span>{suggestion.category}</span>
              <h3>{suggestion.title}</h3>
              <p>{suggestion.rationale}</p>
              <small>{suggestion.evidence_alert_ids.length} evidence references</small>
            </div>
            <button disabled>Await approval</button>
          </article>
        ))}
        {suggestions.length === 0 && <p className="muted-copy">Response suggestions are loading or unavailable.</p>}
      </div>
    </section>
  );
}
