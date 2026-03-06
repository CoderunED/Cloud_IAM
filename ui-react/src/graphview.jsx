import { useEffect, useMemo, useRef } from "react";
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  MarkerType,
  ReactFlowProvider,
  useReactFlow,
} from "reactflow";
import "reactflow/dist/style.css";

function isRiskyPolicy(nodeId, nodeName) {
  const s = `${nodeId} ${nodeName}`.toLowerCase();
  if (s.includes("labs3widepolicy")) return true;
  if (s.includes("administratoraccess")) return true;
  if (s.includes("poweruseraccess")) return true;
  return false;
}

function buildRiskSets(graph) {
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];

  const policyById = new Map(
    nodes.filter((n) => n.type === "Policy").map((n) => [n.id, n])
  );

  const riskyPolicyIds = new Set();
  const riskyRoleIds = new Set();
  const entryUserIds = new Set();

  for (const [id, n] of policyById.entries()) {
    if (isRiskyPolicy(id, n.name)) riskyPolicyIds.add(id);
  }

  for (const e of edges) {
    if (e.type === "HAS_POLICY" && riskyPolicyIds.has(e.target)) {
      riskyRoleIds.add(e.source);
    }
  }

  for (const e of edges) {
    if (e.type === "CAN_ASSUME") {
      entryUserIds.add(e.source);
    }
  }

  return { riskyPolicyIds, riskyRoleIds, entryUserIds };
}

function edgeStyle(t) {
  const base = { stroke: "rgba(255,255,255,0.55)", strokeWidth: 2 };
  if (t === "CAN_ASSUME") return { ...base, strokeWidth: 2.4 };
  if (t === "HAS_POLICY") return { ...base, strokeDasharray: "6 4", opacity: 0.9 };
  return base;
}

function nodeBorder(type) {
  if (type === "User") return "rgba(96,165,250,0.70)";
  if (type === "Role") return "rgba(167,139,250,0.70)";
  if (type === "Policy") return "rgba(251,113,133,0.70)";
  return "rgba(148,163,184,0.55)";
}

function riskAccent(type) {
  if (type === "User") return "rgba(96,165,250,0.90)";
  if (type === "Role") return "rgba(167,139,250,0.90)";
  if (type === "Policy") return "rgba(251,113,133,0.92)";
  return "rgba(148,163,184,0.85)";
}

/** Inner component so we can use useReactFlow safely (must be inside provider) */
function GraphInner({ nodes, edges }) {
  const wrapRef = useRef(null);
  const { fitView } = useReactFlow();

  // Refit after mount and whenever nodes/edges change
  useEffect(() => {
    const t = setTimeout(() => {
      try {
        fitView({ padding: 0.22, duration: 450 });
      } catch {}
    }, 60);
    return () => clearTimeout(t);
  }, [nodes.length, edges.length, fitView]);

  // Refit when container resizes (fixes “blank until fullscreen” on tab/layout changes)
  useEffect(() => {
    if (!wrapRef.current) return;
    const el = wrapRef.current;

    const ro = new ResizeObserver(() => {
      try {
        fitView({ padding: 0.22, duration: 0 });
      } catch {}
    });

    ro.observe(el);
    return () => ro.disconnect();
  }, [fitView]);

  return (
    <div
      ref={wrapRef}
      style={{
        width: "100%",
        height: "100%",
        minHeight: 0,
        position: "relative",
      }}
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        fitView
        defaultEdgeOptions={{
          style: { stroke: "rgba(255,255,255,0.55)" },
          markerEnd: { type: MarkerType.ArrowClosed, color: "rgba(255,255,255,0.65)" },
        }}
      >
        <MiniMap
          nodeColor={(n) => {
            const border = n?.style?.border || "";
            if (String(border).includes("96,165,250")) return "rgba(96,165,250,0.9)";
            if (String(border).includes("167,139,250")) return "rgba(167,139,250,0.9)";
            if (String(border).includes("251,113,133")) return "rgba(251,113,133,0.9)";
            return "rgba(148,163,184,0.8)";
          }}
          maskColor="rgba(0,0,0,0.25)"
        />
        <Controls />
        <Background color="rgba(255,255,255,0.08)" gap={18} />
      </ReactFlow>
    </div>
  );
}

export default function GraphView({ graph }) {
  const { nodes, edges } = useMemo(() => {
    const gNodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
    const gEdges = Array.isArray(graph?.edges) ? graph.edges : [];

    const { riskyPolicyIds, riskyRoleIds, entryUserIds } = buildRiskSets(graph);

    const users = gNodes.filter((n) => n.type === "User");
    const roles = gNodes.filter((n) => n.type === "Role");
    const policies = gNodes.filter((n) => n.type === "Policy");

    // simple 3-col layout
    const colX = { user: 60, role: 420, policy: 780 };
    const rowY = (i) => 40 + i * 95;

    const mkNode = (n, x, y) => {
      const isRisky =
        (n.type === "Policy" && riskyPolicyIds.has(n.id)) ||
        (n.type === "Role" && riskyRoleIds.has(n.id)) ||
        (n.type === "User" && entryUserIds.has(n.id));

      const accent = isRisky ? riskAccent(n.type) : nodeBorder(n.type);
      const glow = isRisky
        ? `0 0 0 1px ${accent}, 0 18px 45px rgba(0,0,0,0.50)`
        : "0 10px 24px rgba(0,0,0,0.28)";

      const label = isRisky ? `⚠ ${n.name} (${n.type})` : `${n.name} (${n.type})`;

      return {
        id: n.id,
        position: { x, y },
        data: { label },
        style: {
          borderRadius: 14,
          padding: 10,
          border: `1px solid ${accent}`,
          background: isRisky ? "rgba(255,255,255,0.09)" : "rgba(255,255,255,0.06)",
          color: "rgba(255,255,255,0.92)",
          minWidth: 240,
          boxShadow: glow,
          fontWeight: 750,
        },
      };
    };

    const rfNodes = [
      ...users.map((n, i) => mkNode(n, colX.user, rowY(i))),
      ...roles.map((n, i) => mkNode(n, colX.role, rowY(i))),
      ...policies.map((n, i) => mkNode(n, colX.policy, rowY(i))),
    ];

    const rfEdges = gEdges.map((e, idx) => {
      const edgeIsRisky =
        (e.type === "HAS_POLICY" && riskyPolicyIds.has(e.target)) ||
        (e.type === "CAN_ASSUME" && riskyRoleIds.has(e.target));

      const stroke = edgeIsRisky ? "rgba(251,113,133,0.85)" : "rgba(255,255,255,0.55)";
      const arrow = edgeIsRisky ? "rgba(251,113,133,0.90)" : "rgba(255,255,255,0.65)";

      return {
        id: `e-${idx}`,
        source: e.source,
        target: e.target,
        label: e.type,
        animated: e.type === "CAN_ASSUME",
        markerEnd: { type: MarkerType.ArrowClosed, color: arrow },
        style: { ...edgeStyle(e.type), stroke },
        labelStyle: { fill: "rgba(255,255,255,0.75)", fontSize: 12, fontWeight: 800 },
        labelBgStyle: { fill: "rgba(0,0,0,0.55)" },
        labelBgPadding: [6, 4],
        labelBgBorderRadius: 6,
      };
    });

    return { nodes: rfNodes, edges: rfEdges };
  }, [graph]);

  if (!nodes.length && !edges.length) {
    return <div style={{ color: "rgba(255,255,255,0.7)" }}>No graph data yet.</div>;
  }

  return (
    <div
      style={{
        width: "100%",
        height: "100%",
        minHeight: 0,
        position: "relative",
        borderRadius: 14,
        overflow: "hidden",
        background: "rgba(0,0,0,0.25)",
        border: "1px solid rgba(255,255,255,0.10)",
      }}
    >
      <ReactFlowProvider>
        <GraphInner nodes={nodes} edges={edges} />
      </ReactFlowProvider>
    </div>
  );
}
