import { useEffect, useState } from "react";
import { API_BASE } from "./config";
import "./App.css";

async function getJson(path) {
  const res = await fetch(`${API_BASE}${path}`);
  const text = await res.text();
  if (!res.ok) throw new Error(`${path} failed: ${res.status} ${text}`);
  return JSON.parse(text);
}

async function postJson(path) {
  const res = await fetch(`${API_BASE}${path}`, { method: "POST" });
  const text = await res.text();
  if (!res.ok) throw new Error(`${path} failed: ${res.status} ${text}`);
  return JSON.parse(text);
}

export default function App() {
  const [loading, setLoading] = useState(false);
  const [scanResp, setScanResp] = useState(null);
  const [err, setErr] = useState("");

  const [findings, setFindings] = useState([]);
  const [paths, setPaths] = useState(null);
  const [report, setReport] = useState("");
  const [ai, setAi] = useState("");
  const [graph, setGraph] = useState(null);

  const [selectedId, setSelectedId] = useState(null);
  const [tab, setTab] = useState("details");
  const [narratives, setNarratives] = useState([]);

  async function refreshAll() {
    setErr("");
    try {
      const [f, p, r, a, g, n] = await Promise.all([
        getJson("/findings"),
        getJson("/paths"),
        getJson("/report"),
        getJson("/ai-explanations"),
        getJson("/graph"),
        getJson("/narratives"),
      ]);

      setFindings(f.findings || []);
      setPaths(p);
      setReport(r.report_md || "");
      setAi(a.ai_explanations_md || "");
      setGraph(g);
      setNarratives(n.narratives || []);

      if (!selectedId && (f.findings || []).length > 0) {
        setSelectedId(f.findings[0].finding_id);
      }
    } catch (e) {
      setErr(e.message || String(e));
    }
  }

  async function runScan() {
    setLoading(true);
    setErr("");
    try {
      const resp = await postJson("/scan");
      setScanResp(resp);
      await refreshAll();
    } catch (e) {
      setErr(e.message || String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refreshAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selected = findings.find((x) => x.finding_id === selectedId) || null;
  const selectedNarr = narratives.find((x) => x.finding_id === selectedId) || null;

  // ===== Recruiter "Wow" Feature: Live Risk Banner =====
  const riskBanner = (() => {
    if (!findings || findings.length === 0) {
      return { label: "No Risks Detected", className: "riskGreen" };
    }

    const maxScore = Math.max(...findings.map((f) => f.risk_score || 0));

    if (maxScore >= 80) return { label: "Critical IAM Risk Detected", className: "riskRed" };
    if (maxScore >= 60) return { label: "High Risk IAM Exposure", className: "riskOrange" };
    if (maxScore >= 40) return { label: "Medium Risk IAM Exposure", className: "riskYellow" };
    return { label: "Low Risk IAM Posture", className: "riskGreen" };
  })();

  const nodeCount = Array.isArray(graph?.nodes) ? graph.nodes.length : 0;
  const edgeCount = Array.isArray(graph?.edges) ? graph.edges.length : 0;

  return (
    <div className="page">
      <header className="header">
        <div>
          <h1>Cloud IAM Attack Graph</h1>
          <div className="sub">
            API: <code>{API_BASE}</code>
          </div>
        </div>

        <div className="actions">
          <button onClick={runScan} disabled={loading}>
            {loading ? "Running scan..." : "Run Scan"}
          </button>
          <button onClick={refreshAll} disabled={loading}>
            Refresh
          </button>
        </div>
      </header>

      {/* Risk Banner */}
      <div className={`riskBanner ${riskBanner.className}`}>{riskBanner.label}</div>

      {err ? <div className="error">{err}</div> : null}

      <div className="grid">
        <aside className="card">
          <div className="cardTitle">
            Findings <span className="pill">{findings.length}</span>
          </div>

          {findings.length === 0 ? (
            <div className="muted">No findings yet. Click Run Scan.</div>
          ) : (
            <div className="list">
              {findings.map((f) => (
                <button
                  key={f.finding_id}
                  className={`listItem ${selectedId === f.finding_id ? "active" : ""}`}
                  onClick={() => {
                    setSelectedId(f.finding_id);
                    setTab("details");
                  }}
                >
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <strong>{f.finding_id}</strong>
                    <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
                      <span className={`sev sev-${(f.severity || "").toLowerCase()}`}>
                        {f.severity}
                      </span>
                      <span className="score">Score {f.risk_score}</span>
                    </div>
                  </div>

                  <div className="small">{f.summary}</div>
                </button>
              ))}
            </div>
          )}

          <div className="cardTitle" style={{ marginTop: 14 }}>
            Last Scan Logs
          </div>
          {!scanResp ? (
            <div className="muted">No scan run in this session.</div>
          ) : (
            <pre className="pre">{JSON.stringify(scanResp, null, 2)}</pre>
          )}
        </aside>

        <main className="card cardRight">
          <div className="tabs tabsSticky">
            <button
              className={tab === "details" ? "tab active" : "tab"}
              onClick={() => setTab("details")}
            >
              Details
            </button>
            <button className={tab === "report" ? "tab active" : "tab"} onClick={() => setTab("report")}>
              Report
            </button>
            <button className={tab === "ai" ? "tab active" : "tab"} onClick={() => setTab("ai")}>
              AI
            </button>
            <button className={tab === "graph" ? "tab active" : "tab"} onClick={() => setTab("graph")}>
              Graph
            </button>
          </div>

          {tab === "details" && (
            <>
              <div className="cardTitle">Selected Finding</div>
              {!selected ? (
                <div className="muted">Select a finding.</div>
              ) : (
                <>
                  <div className="kv">
                    <div>
                      <span className="k">ID</span> {selected.finding_id}
                    </div>
                    <div>
                      <span className="k">Severity</span> {selected.severity}
                    </div>
                    <div>
                      <span className="k">Score</span> {selected.risk_score}
                    </div>
                  </div>

                  <div className="cardTitle" style={{ marginTop: 12 }}>
                    Best Path
                  </div>
                  {selected.best_path?.path_labels?.length ? (
                    <ol>
                      {selected.best_path.path_labels.map((n, i) => (
                        <li key={i}>
                          <code>{n}</code>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    <div className="muted">No path available.</div>
                  )}

                  <div className="cardTitle" style={{ marginTop: 12 }}>
                    Signals
                  </div>
                  <pre className="pre">{JSON.stringify(selected.signals, null, 2)}</pre>

                  <div className="cardTitle" style={{ marginTop: 12 }}>
                    Recommendations
                  </div>
                  <ul>
                    {(selected.recommendation || []).map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>

                  <div className="cardTitle" style={{ marginTop: 12 }}>
                    Ranked Paths (raw)
                  </div>
                  <pre className="pre">{JSON.stringify(paths, null, 2)}</pre>
                </>
              )}
            </>
          )}

          {tab === "report" && (
            <>
              <div className="cardTitle">Report (Markdown)</div>
              <pre className="pre">{report || "No report yet."}</pre>
            </>
          )}

          {tab === "ai" && (
            <>
              <div className="cardTitle">AI Explanations (Markdown)</div>
              <pre className="pre">{ai || "No explanations yet."}</pre>
            </>
          )}

          {tab === "graph" && (
            <>
              <div className="graphTopBar">
                <div className="cardTitle" style={{ margin: 0 }}>
                  Graph
                </div>

                <div className="graphTopActions">
                  <button
                    className="btnSecondary"
                    onClick={() => window.open("/graph-fullscreen", "_blank")}
                    disabled={!graph}
                  >
                    Open Attack Graph (Fullscreen){graph ? ` · ${nodeCount} nodes, ${edgeCount} edges` : ""}
                  </button>
                </div>
              </div>

              {selectedNarr ? (
                <div className="narrCard" style={{ marginTop: 12 }}>
                  <div className="narrTitle">AI Attack Narrative</div>
                  <div className="narrText">{selectedNarr.narrative}</div>

                  <div className="timeline">
                    {selectedNarr.timeline.map((t) => (
                      <div key={t.step} className="tlItem">
                        <div className="tlStep">{t.step}</div>
                        <div className="tlLabel">{t.label}</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="muted" style={{ marginTop: 12 }}>
                  No narrative available yet. Run a scan and select a finding.
                </div>
              )}

              <div className="rawCard" style={{ marginTop: 12 }}>
                <div className="cardTitle" style={{ marginTop: 0 }}>
                  Raw Graph
                </div>
                <pre className="pre preFill">{JSON.stringify(graph, null, 2)}</pre>
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
