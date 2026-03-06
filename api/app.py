from fastapi import FastAPI, HTTPException
from pathlib import Path
import json
import subprocess
app = FastAPI(title="Cloud IAM Attack Graph API", version="0.1")

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



BASE_DIR = Path(__file__).resolve().parents[1]
FINDINGS_FILE = BASE_DIR / "data" / "findings" / "findings_merged.json"
PATHS_FILE = BASE_DIR / "data" / "findings" / "paths.json"
REPORT_FILE = BASE_DIR / "data" / "findings" / "report.md"
AI_EXPL_FILE = BASE_DIR / "data" / "findings" / "ai_explanations.md"

PRINCIPALS_FILE = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_FILE = BASE_DIR / "data" / "normalized" / "edges.json"

def load_text(path: Path):
    if not path.exists():
        raise FileNotFoundError(str(path))
    return path.read_text(encoding="utf-8")



def load_json(path: Path):
    if not path.exists():
        raise FileNotFoundError(str(path))
    with open(path, "r") as f:
        return json.load(f)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/findings")
def get_findings():
    try:
        return load_json(FINDINGS_FILE)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Findings file not found: {FINDINGS_FILE}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail="Findings file is not valid JSON")


@app.get("/paths")
def get_paths():
    try:
        return load_json(PATHS_FILE)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Paths file not found: {PATHS_FILE}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail="Paths file is not valid JSON")
@app.post("/scan")
def run_scan():
    """
    Executes the full analysis pipeline.
    """
    try:
        steps = [
            ["python3", "collectors/aws_iam_collector.py"],
            ["python3", "normalizer/aws_normalizer.py"],
            ["python3", "graph_engine/build_graph.py"],
            ["python3", "analysis/scan_overpermissioned_policies.py"],
            ["python3", "analysis/score_findings.py"],
            ["python3", "analysis/paths_ranked.py"],
            ["python3", "analysis/merge_findings.py"],
        ]

        outputs = []

        for cmd in steps:
            result = subprocess.run(
                cmd,
                cwd=str(BASE_DIR),
                capture_output=True,
                text=True
            )

            outputs.append({
                "command": " ".join(cmd),
                "returncode": result.returncode,
                "stdout": result.stdout.strip(),
                "stderr": result.stderr.strip()
            })

            if result.returncode != 0:
                return {
                    "status": "error",
                    "failed_step": " ".join(cmd),
                    "logs": outputs
                }

        return {
            "status": "scan_completed",
            "steps_executed": len(steps),
            "logs": outputs
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/report")
def get_report():
    try:
        return {"report_md": load_text(REPORT_FILE)}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Report file not found: {REPORT_FILE}")


@app.get("/ai-explanations")
def get_ai_explanations():
    try:
        return {"ai_explanations_md": load_text(AI_EXPL_FILE)}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"AI explanations file not found: {AI_EXPL_FILE}")

@app.get("/graph")
def get_graph():
    """
    Returns a graph payload that is easy to visualize in a UI:
    nodes: [{id, type, name}]
    edges: [{source, target, type}]
    Also includes Policy nodes inferred from HAS_POLICY edges.
    """
    try:
        principals = load_json(PRINCIPALS_FILE)
        edges = load_json(EDGES_FILE)

        # 1) Start with principal nodes (Users/Roles/etc.)
        nodes = [
            {"id": p["id"], "type": p["type"], "name": p["name"]}
            for p in principals
        ]

        # Track which node ids we already have
        node_ids = {n["id"] for n in nodes}

        # 2) Convert edges into a simple UI-friendly format
        ui_edges = [
            {"source": e["source"], "target": e["target"], "type": e["type"]}
            for e in edges
        ]

        # 3) Add Policy nodes for any HAS_POLICY edges whose target is not already a node
        for e in ui_edges:
            if e["type"] == "HAS_POLICY" and e["target"] not in node_ids:
                # Name = last part after "/" (works for both AWS managed + customer policies)
                name = e["target"].split("/")[-1]
                nodes.append({"id": e["target"], "type": "Policy", "name": name})
                node_ids.add(e["target"])

        return {"nodes": nodes, "edges": ui_edges}

    except FileNotFoundError as ex:
        raise HTTPException(status_code=404, detail=f"Missing file: {str(ex)}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail="Graph JSON files are not valid JSON")


@app.get("/narratives")
def get_narratives():
    """
    Returns an AI-style narrative + timeline for each finding using existing data.
    No external LLM required. Deterministic and recruiter-friendly.
    """
    try:
        findings = load_json(FINDINGS_FILE)  # findings_merged.json
        paths = load_json(PATHS_FILE)        # paths.json

        findings_list = findings.get("findings", [])
        ranked_paths = paths.get("paths", [])

        # Map best ranked path by user_arn (simple; you can extend to finding_id later)
        best_path_by_user = {}
        for p in ranked_paths:
            best_path_by_user[p.get("user_arn")] = p

        out = []

        for f in findings_list:
            fid = f.get("finding_id")
            severity = f.get("severity")
            score = f.get("risk_score")
            summary = f.get("summary", "")

            best_path = f.get("best_path") or {}
            path_arns = best_path.get("path_arns", [])
            path_labels = best_path.get("path_labels", [])

            risk_category = None
            policy_arn = None

            # Try to infer policy + category from merged finding (if present)
            policy_arn = f.get("policy_arn") or best_path.get("policy_arn")
            risk_category = f.get("best_path_category") or best_path.get("risk_category")

            # Fallback: grab from ranked_paths map using first principal arn
            if not risk_category or not policy_arn:
                if path_arns:
                    p = best_path_by_user.get(path_arns[0])
                    if p:
                        risk_category = risk_category or p.get("risk_category")
                        policy_arn = policy_arn or p.get("policy_arn")
                        if not path_labels and p.get("path_labels"):
                            path_labels = p["path_labels"]
                        if not path_arns and p.get("path_arns"):
                            path_arns = p["path_arns"]

            # Human-friendly privilege phrase
            def privilege_phrase(cat):
                if cat == "S3_Wildcard":
                    return "broad S3 permissions (s3:* on *)"
                if cat == "IAM_Admin":
                    return "administrator-level IAM permissions"
                if cat == "KMS_Decrypt":
                    return "KMS decryption capabilities"
                return "elevated permissions"

            # Build the narrative sentence
            actor = path_labels[0] if len(path_labels) > 0 else "a compromised identity"
            hops = " → ".join(path_labels) if path_labels else "unknown path"
            priv = privilege_phrase(risk_category)

            if len(path_labels) >= 3:
                narrative = (
                    f"If an attacker compromises {actor}, they can laterally move by assuming "
                    f"{path_labels[1]} and chaining into {path_labels[2]}, ultimately gaining {priv}."
                )
            elif len(path_labels) == 2:
                narrative = (
                    f"If an attacker compromises {actor}, they can assume {path_labels[1]} "
                    f"and gain {priv}."
                )
            else:
                narrative = f"If an attacker compromises {actor}, they can potentially gain {priv}."

            # Timeline steps (for your UI)
            timeline = []
            for i, label in enumerate(path_labels):
                timeline.append({
                    "step": i + 1,
                    "label": label,
                    "arn": path_arns[i] if i < len(path_arns) else None
                })

            if policy_arn:
                timeline.append({
                    "step": len(timeline) + 1,
                    "label": f"Policy: {policy_arn.split('/')[-1]}",
                    "arn": policy_arn
                })

            out.append({
                "finding_id": fid,
                "severity": severity,
                "score": score,
                "risk_category": risk_category,
                "narrative": narrative,
                "path_compact": hops,
                "timeline": timeline,
                "summary": summary
            })

        return {"count": len(out), "narratives": out}

    except FileNotFoundError as ex:
        raise HTTPException(status_code=404, detail=f"Missing file: {str(ex)}")
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail="Required JSON files are not valid JSON")
