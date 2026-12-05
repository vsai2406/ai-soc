import { useEffect, useMemo, useRef, useState } from "react";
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
  FileSearch,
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
type WorkspaceView = "console" | "investigate" | "assets" | "telemetry";

type Asset = {
  asset_id: string;
  host: string;
  criticality: string;
  owner: string;
  environment: string;
};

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
  incident_id: string;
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

type Investigation = {
  summary: string;
  likely_attack_stage: string;
  technique_reasoning: Array<{
    technique_id: string;
    reasoning: string;
    evidence_alert_ids: string[];
  }>;
  response_steps: Array<{
    phase: string;
    recommendation: string;
    evidence_alert_ids: string[];
  }>;
  confidence: "low" | "medium" | "high";
  evidence_citations: Array<{
    alert_id: string;
    excerpt: string;
  }>;
};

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
  const [view, setView] = useState<WorkspaceView>("console");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [feedback, setFeedback] = useState<"true" | "false" | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [pageLoading, setPageLoading] = useState(false);
  const [pageError, setPageError] = useState("");
  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const [investigationLoading, setInvestigationLoading] = useState(false);
  const [investigationError, setInvestigationError] = useState("");
  const [filterOpen, setFilterOpen] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  async function loadIncident(id: string) {
    if (selected?.id !== id) {
      setFeedback(null);
      setInvestigation(null);
      setInvestigationError("");
    }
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
      } else {
        setTechniques([]);
      }
      if (enrichmentResponse.ok) {
        setEnrichment((await enrichmentResponse.json()) as Enrichment);
      } else {
        setEnrichment(null);
      }
      if (suggestionResponse.ok) {
        const response = await suggestionResponse.json();
        setSuggestions(response.suggestions ?? []);
      } else {
        setSuggestions([]);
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
        else {
          setSelected(null);
          setTechniques([]);
          setEnrichment(null);
          setSuggestions([]);
        }
      } else if (result[0]) {
        await loadIncident(result[0].id);
      }
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not load incidents");
    } finally {
      setLoading(false);
    }
  }

  async function loadAssets() {
    setPageLoading(true);
    setPageError("");
    try {
      const response = await fetch(`${API_URL}/api/assets`);
      if (!response.ok) throw new Error(`Asset request failed (${response.status})`);
      setAssets((await response.json()) as Asset[]);
    } catch (caught) {
      setPageError(caught instanceof Error ? caught.message : "Could not load assets");
    } finally {
      setPageLoading(false);
    }
  }

  async function loadTelemetry() {
    setPageLoading(true);
    setPageError("");
    try {
      const response = await fetch(`${API_URL}/api/alerts?limit=200`);
      if (!response.ok) throw new Error(`Telemetry request failed (${response.status})`);
      setAlerts((await response.json()) as Alert[]);
    } catch (caught) {
      setPageError(caught instanceof Error ? caught.message : "Could not load telemetry");
    } finally {
      setPageLoading(false);
    }
  }

  async function generateInvestigation() {
    if (!selected) return;
    setInvestigationLoading(true);
    setInvestigationError("");
    setInvestigation(null);
    try {
      const response = await fetch(
        `${API_URL}/api/incidents/${selected.id}/investigation`,
      );
      if (!response.ok) {
        let detail = `Investigation request failed (${response.status})`;
        try {
          const body = (await response.json()) as { detail?: unknown };
          if (typeof body.detail === "string") detail = body.detail;
        } catch {
          // Keep the HTTP status message when the server does not return JSON.
        }
        throw new Error(detail);
      }
      setInvestigation((await response.json()) as Investigation);
    } catch (caught) {
      setInvestigationError(
        caught instanceof Error ? caught.message : "Could not generate investigation",
      );
    } finally {
      setInvestigationLoading(false);
    }
  }

  function refreshCurrentView() {
    if (view === "assets") {
      void loadAssets();
    } else if (view === "telemetry") {
      void loadTelemetry();
    } else {
      void loadIncidents();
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

  useEffect(() => {
    if (view === "assets") void loadAssets();
    if (view === "telemetry") void loadTelemetry();
  }, [view]);

  useEffect(() => {
    function focusSearch(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        searchRef.current?.focus();
      }
    }
    window.addEventListener("keydown", focusSearch);
    return () => window.removeEventListener("keydown", focusSearch);
  }, []);

  const filteredIncidents = useMemo(() => {
    const term = search.toLowerCase().trim();
    return incidents.filter((incident) => {
      const matchesSeverity =
        severityFilter === "all" || incident.highest_severity === severityFilter;
      const matchesSearch =
        !term ||
        `${incident.entity_key} ${incident.highest_severity} ${incident.risk_score} ${incident.risk_reasons.join(" ")}`
          .toLowerCase()
          .includes(term);
      return matchesSeverity && matchesSearch;
    });
  }, [incidents, search, severityFilter]);

  const filteredAssets = useMemo(() => {
    const term = search.toLowerCase().trim();
    return assets.filter((asset) =>
      `${asset.host} ${asset.asset_id} ${asset.owner} ${asset.environment} ${asset.criticality}`
        .toLowerCase()
        .includes(term),
    );
  }, [assets, search]);

  const filteredAlerts = useMemo(() => {
    const term = search.toLowerCase().trim();
    return alerts.filter((alert) =>
      `${alert.rule_name} ${alert.rule_id} ${alert.source} ${alert.host ?? ""} ${alert.user ?? ""} ${alert.src_ip ?? ""} ${alert.dst_ip ?? ""} ${alert.severity}`
        .toLowerCase()
        .includes(term),
    );
  }, [alerts, search]);

  const totalAlerts = incidents.reduce((sum, incident) => sum + incident.alert_count, 0);
  const reduction = totalAlerts
    ? Math.max(0, Math.round((1 - incidents.length / totalAlerts) * 100))
    : 0;
  const highPriorityIncidents = incidents.filter(
    (incident) =>
      incident.highest_severity === "critical" || incident.highest_severity === "high",
  );
  const viewDetails: Record<WorkspaceView, { title: string; eyebrow: string }> = {
    console: { title: "Incident Command", eyebrow: "Operations / Security Console" },
    investigate: { title: "Investigation Workspace", eyebrow: "Operations / Evidence Review" },
    assets: { title: "Asset Inventory", eyebrow: "Operations / Environment Context" },
    telemetry: { title: "Telemetry Explorer", eyebrow: "Operations / Alert Evidence" },
  };
  const navigation: Array<{
    id: WorkspaceView;
    label: string;
    icon: ReactNode;
  }> = [
    { id: "console", label: "Incident console", icon: <LayoutDashboard size={18} /> },
    { id: "investigate", label: "Investigations", icon: <Crosshair size={18} /> },
    { id: "assets", label: "Assets", icon: <Fingerprint size={18} /> },
    { id: "telemetry", label: "Telemetry", icon: <Database size={18} /> },
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <button
          className="brand-mark"
          aria-label="Return to incident console"
          title="AI SOC"
          onClick={() => setView("console")}
        >
          <ShieldCheck size={22} strokeWidth={2.2} />
          <span>SOC</span>
        </button>
        <nav className="side-nav" aria-label="Primary">
          {navigation.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${view === item.id ? "active" : ""}`}
              title={item.label}
              aria-label={item.label}
              aria-current={view === item.id ? "page" : undefined}
              onClick={() => setView(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>
        <div className="analyst-avatar" title="Analyst">AR</div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">{viewDetails[view].eyebrow}</p>
            <h1>{viewDetails[view].title}</h1>
          </div>
          <div className="topbar-actions">
            <label className="global-search">
              <Search size={15} />
              <input
                ref={searchRef}
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder={
                  view === "assets"
                    ? "Search assets"
                    : view === "telemetry"
                      ? "Search alerts"
                      : "Search incidents"
                }
                aria-label="Search current view"
              />
              <span className="key-hint">Ctrl K</span>
            </label>
            <div className="notification-wrap">
              <button
                className="icon-button"
                title="Priority notifications"
                aria-label="Priority notifications"
                aria-expanded={notificationsOpen}
                onClick={() => setNotificationsOpen((open) => !open)}
              >
                <Bell size={17} />
                {highPriorityIncidents.length > 0 && <span className="notification-dot" />}
              </button>
              {notificationsOpen && (
                <div className="notification-popover" role="dialog" aria-label="Priority notifications">
                  <div className="popover-heading">
                    <strong>Priority notifications</strong>
                    <span>{highPriorityIncidents.length}</span>
                  </div>
                  {highPriorityIncidents.length ? highPriorityIncidents.map((incident) => (
                    <button
                      className="notification-item"
                      key={incident.id}
                      onClick={() => {
                        setNotificationsOpen(false);
                        setView("console");
                        void loadIncident(incident.id);
                      }}
                    >
                      <span className={`severity-dot severity-${incident.highest_severity}`} />
                      <span>
                        <strong>{entityLabel(incident.entity_key)}</strong>
                        <small>{incident.highest_severity} · risk {incident.risk_score}</small>
                      </span>
                      <ChevronRight size={14} />
                    </button>
                  )) : (
                    <p className="popover-empty">No high-priority incidents right now.</p>
                  )}
                </div>
              )}
            </div>
            <button
              className="refresh-button"
              onClick={refreshCurrentView}
              disabled={loading || pageLoading}
              aria-label={`Refresh ${viewDetails[view].title.toLowerCase()}`}
            >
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

        {view === "console" && (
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
                <div className="filter-control">
                  <button
                    className={`icon-button ${severityFilter !== "all" ? "filter-active" : ""}`}
                    title="Filter queue by severity"
                    aria-label="Filter queue by severity"
                    aria-expanded={filterOpen}
                    onClick={() => setFilterOpen((open) => !open)}
                  >
                    <ListFilter size={16} />
                  </button>
                  {filterOpen && (
                    <div className="filter-menu" role="group" aria-label="Filter by severity">
                      {(["all", "critical", "high", "medium", "low"] as Array<Severity | "all">).map((severity) => (
                        <button
                          key={severity}
                          className={severityFilter === severity ? "selected" : ""}
                          aria-pressed={severityFilter === severity}
                          onClick={() => {
                            setSeverityFilter(severity);
                            setFilterOpen(false);
                          }}
                        >
                          {severity === "all" ? "All severities" : severity}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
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
                    aria-label={`Open ${incident.highest_severity} incident for ${entityLabel(incident.entity_key)}, risk ${incident.risk_score}`}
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
                        aria-label="Mark true positive"
                      >
                        <ThumbsUp size={15} /> TP
                      </button>
                      <button
                        className={feedback === "false" ? "feedback-button chosen false" : "feedback-button"}
                        onClick={() => void submitFeedback(false)}
                        title="Mark false positive"
                        aria-label="Mark false positive"
                      >
                        <ThumbsDown size={15} /> FP
                      </button>
                    </div>
                  </div>

                  <div className="detail-tabs" role="tablist" aria-label="Incident detail sections">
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
        )}

        {view !== "console" && (
          <div className="workspace-page">
            {pageError && <p className="page-error" role="alert">{pageError}</p>}
            {view === "investigate" && (
              <InvestigationPanel
                incident={selected}
                result={investigation}
                loading={investigationLoading}
                error={investigationError}
                onGenerate={() => void generateInvestigation()}
                onReturn={() => setView("console")}
              />
            )}
            {view === "assets" && (
              <AssetsPanel assets={filteredAssets} loading={pageLoading} />
            )}
            {view === "telemetry" && (
              <TelemetryPanel
                alerts={filteredAlerts}
                loading={pageLoading}
                onOpenIncident={(id) => {
                  setView("console");
                  void loadIncident(id);
                }}
              />
            )}
          </div>
        )}
      </main>
    </div>
  );
}

function InvestigationPanel({
  incident,
  result,
  loading,
  error,
  onGenerate,
  onReturn,
}: {
  incident: IncidentDetail | null;
  result: Investigation | null;
  loading: boolean;
  error: string;
  onGenerate: () => void;
  onReturn: () => void;
}) {
  return (
    <section className="page-panel">
      <div className="page-panel-heading">
        <div>
          <p className="section-kicker">Evidence-grounded analysis</p>
          <h2>{incident ? entityLabel(incident.entity_key) : "No incident selected"}</h2>
          <p>
            {incident
              ? `${incident.alert_count} alerts · ${incident.highest_severity} · risk ${incident.risk_score}`
              : "Select an incident in the console before starting an investigation."}
          </p>
        </div>
        <button className="refresh-button" onClick={onGenerate} disabled={!incident || loading}>
          <FileSearch size={15} className={loading ? "spinning" : ""} />
          {loading ? "Investigating" : "Generate investigation"}
        </button>
      </div>

      {error && <p className="page-error" role="alert">{error}</p>}
      {!incident ? (
        <div className="page-empty">
          <Crosshair size={24} />
          <p>Choose an incident to inspect its evidence and investigation.</p>
          <button className="refresh-button" onClick={onReturn}>Open incident console</button>
        </div>
      ) : result ? (
        <div className="investigation-grid">
          <section className="analysis-card full-width">
            <div className="card-title-row">
              <div>
                <p className="section-kicker">Assessment</p>
                <h3>Incident summary</h3>
              </div>
              <span className={`confidence-badge confidence-${result.confidence}`}>
                {result.confidence} confidence
              </span>
            </div>
            <p className="investigation-copy">{result.summary}</p>
            <div className="context-row">
              <span>Stage</span>
              <strong>{result.likely_attack_stage}</strong>
            </div>
          </section>

          <section className="analysis-card">
            <p className="section-kicker">Technique reasoning</p>
            <h3>Mapped behavior</h3>
            {result.technique_reasoning.length ? (
              <ul className="investigation-list">
                {result.technique_reasoning.map((item) => (
                  <li key={`${item.technique_id}-${item.reasoning}`}>
                    <strong>{item.technique_id}</strong>
                    <span>{item.reasoning}</span>
                    <small>{item.evidence_alert_ids.length} alert references</small>
                  </li>
                ))}
              </ul>
            ) : <p className="muted-copy">No technique reasoning was supported by the evidence.</p>}
          </section>

          <section className="analysis-card">
            <p className="section-kicker">Recommended next steps</p>
            <h3>Human-reviewed actions</h3>
            {result.response_steps.length ? (
              <ul className="investigation-list">
                {result.response_steps.map((step, index) => (
                  <li key={`${step.phase}-${index}`}>
                    <strong>{step.phase}</strong>
                    <span>{step.recommendation}</span>
                    <small>{step.evidence_alert_ids.length} alert references · approval required</small>
                  </li>
                ))}
              </ul>
            ) : <p className="muted-copy">No response steps were returned.</p>}
          </section>

          <section className="analysis-card full-width">
            <p className="section-kicker">Verifiable evidence</p>
            <h3>Citations</h3>
            <ul className="investigation-list">
              {result.evidence_citations.map((citation) => (
                <li key={citation.alert_id}>
                  <strong>{citation.alert_id.slice(0, 8).toUpperCase()}</strong>
                  <span>{citation.excerpt}</span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      ) : (
        <div className="page-empty">
          <FileSearch size={24} />
          <p>Generate a structured investigation from this incident's evidence.</p>
          <span>The model must cite alert evidence; unavailable providers are reported explicitly.</span>
        </div>
      )}
    </section>
  );
}

function AssetsPanel({ assets, loading }: { assets: Asset[]; loading: boolean }) {
  return (
    <section className="page-panel">
      <div className="page-panel-heading">
        <div>
          <p className="section-kicker">Environment context</p>
          <h2>Known assets</h2>
          <p>Asset criticality and ownership from the configured inventory.</p>
        </div>
        <span className="count-chip">{assets.length} assets</span>
      </div>
      {loading ? (
        <div className="page-empty"><RefreshCw size={20} className="spinning" /><p>Loading asset inventory…</p></div>
      ) : assets.length ? (
        <div className="asset-grid">
          {assets.map((asset) => (
            <article className="asset-card" key={asset.asset_id}>
              <div className="asset-card-heading">
                <div className="suggestion-icon"><Fingerprint size={17} /></div>
                <span className={`criticality-badge criticality-${asset.criticality}`}>
                  {asset.criticality}
                </span>
              </div>
              <h3>{asset.host}</h3>
              <p>{asset.asset_id}</p>
              <dl>
                <div><dt>Owner</dt><dd>{asset.owner}</dd></div>
                <div><dt>Environment</dt><dd>{asset.environment}</dd></div>
              </dl>
            </article>
          ))}
        </div>
      ) : (
        <div className="page-empty">
          <Fingerprint size={24} />
          <p>No assets match this search or the configured inventory is empty.</p>
        </div>
      )}
    </section>
  );
}

function TelemetryPanel({
  alerts,
  loading,
  onOpenIncident,
}: {
  alerts: Alert[];
  loading: boolean;
  onOpenIncident: (incidentId: string) => void;
}) {
  return (
    <section className="page-panel">
      <div className="page-panel-heading">
        <div>
          <p className="section-kicker">Normalized security events</p>
          <h2>Recent telemetry</h2>
          <p>Showing up to 200 most recent alerts. Search filters this list.</p>
        </div>
        <span className="count-chip">{alerts.length} alerts</span>
      </div>
      {loading ? (
        <div className="page-empty"><RefreshCw size={20} className="spinning" /><p>Loading telemetry…</p></div>
      ) : alerts.length ? (
        <div className="telemetry-list">
          {alerts.map((alert) => (
            <article className="telemetry-card" key={alert.id}>
              <div className="telemetry-card-heading">
                <div>
                  <span className={`severity-text severity-${alert.severity}`}>{alert.severity}</span>
                  <h3>{alert.rule_name}</h3>
                </div>
                <time>{formatTime(alert.timestamp)}</time>
              </div>
              <div className="event-meta">
                <span><Database size={12} /> {alert.source}</span>
                {alert.host && <span><TerminalSquare size={12} /> {alert.host}</span>}
                {alert.user && <span><UserRound size={12} /> {alert.user}</span>}
                {alert.src_ip && <span><Globe2 size={12} /> {alert.src_ip}</span>}
                {alert.dst_ip && <span><Globe2 size={12} /> {alert.dst_ip}</span>}
                <span>Rule {alert.rule_id}</span>
              </div>
              <div className="telemetry-card-actions">
                <details>
                  <summary>View raw event</summary>
                  <pre>{JSON.stringify(alert.raw_event, null, 2)}</pre>
                </details>
                <button className="text-button" onClick={() => onOpenIncident(alert.incident_id)}>
                  Open incident <ChevronRight size={14} />
                </button>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <div className="page-empty">
          <Database size={24} />
          <p>No alerts match this search.</p>
        </div>
      )}
    </section>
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
