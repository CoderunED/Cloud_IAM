import { useEffect, useState } from "react";
import { API_BASE } from "./config";
import GraphView from "./graphview";
import "./App.css";

async function getJson(path) {
  const res = await fetch(`${API_BASE}${path}`);
  const text = await res.text();
  if (!res.ok) throw new Error(`${path} failed: ${res.status} ${text}`);
  return JSON.parse(text);
}

export default function GraphFullscreen() {
  const [graph, setGraph] = useState(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    (async () => {
      try {
        const g = await getJson("/graph");
        setGraph(g);
      } catch (e) {
        setErr(e.message || String(e));
      }
    })();
  }, []);

  return (
    <div style={{ height: "100vh", width: "100vw", padding: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <h2 style={{ margin: 0 }}>Attack Graph (Fullscreen)</h2>
        <button className="btnSecondary" onClick={() => window.location.reload()}>Refresh</button>
      </div>

      {err ? <div className="error">{err}</div> : null}

      <div style={{ height: "calc(100vh - 70px)" }}>
        <GraphView graph={graph} />
      </div>
    </div>
  );
}
