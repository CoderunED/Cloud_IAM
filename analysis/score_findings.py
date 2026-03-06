import json
from pathlib import Path
from datetime import datetime
import networkx as nx

BASE_DIR = Path(__file__).resolve().parents[1]

PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"
POLICIES_PATH = BASE_DIR / "data" / "normalized" / "policies.json"
OUT_DIR = BASE_DIR / "data" / "findings"
OUT_FILE = OUT_DIR / "findings.json"


def load_json(p: Path):
    with open(p, "r") as f:
        return json.load(f)


def to_list(x):
    if x is None:
        return []
    if isinstance(x, list):
        return x
    return [x]


def build_graph(principals, edges):
    G = nx.DiGraph()
    for p in principals:
        G.add_node(p["id"], node_type=p["type"], name=p["name"])
    for e in edges:
        G.add_edge(e["source"], e["target"], edge_type=e["type"])
    return G


def policy_signals(doc):
    """
    Return signals used for scoring.
    """
    signals = {
        "star_action": False,
        "star_resource": False,
        "s3_wild": False,
        "iam_sensitive": False,
        "kms_sensitive": False,
        "high_risk_actions": [],
    }

    if not doc:
        return signals

    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    HIGH_RISK = {
        "iam:PassRole",
        "iam:CreateAccessKey",
        "iam:AttachUserPolicy",
        "iam:AttachRolePolicy",
        "iam:PutUserPolicy",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "sts:AssumeRole",
        "kms:Decrypt",
    }

    for s in stmts:
        if s.get("Effect") != "Allow":
            continue

        actions = to_list(s.get("Action"))
        resources = to_list(s.get("Resource"))

        if "*" in actions:
            signals["star_action"] = True
        if "*" in resources:
            signals["star_resource"] = True

        if ("s3:*" in actions or "*" in actions) and "*" in resources:
            signals["s3_wild"] = True

        for a in actions:
            if isinstance(a, str):
                if a.startswith("iam:"):
                    signals["iam_sensitive"] = True
                if a.startswith("kms:"):
                    signals["kms_sensitive"] = True
                if a in HIGH_RISK:
                    signals["high_risk_actions"].append(a)

    signals["high_risk_actions"] = sorted(set(signals["high_risk_actions"]))
    return signals


def score(signals, has_assume_path: bool):
    """
    Simple risk score model (0-100).
    """
    score = 0

    # Exposure: if attacker can assume the role, increase severity
    if has_assume_path:
        score += 25

    # Permission breadth
    if signals["star_action"] and signals["star_resource"]:
        score += 50
    elif signals["s3_wild"]:
        score += 30
    elif signals["star_resource"]:
        score += 10

    # Sensitive services
    if signals["iam_sensitive"]:
        score += 20
    if signals["kms_sensitive"]:
        score += 15

    # High risk actions
    score += min(20, 5 * len(signals["high_risk_actions"]))

    score = max(0, min(100, score))

    if score >= 80:
        severity = "Critical"
    elif score >= 60:
        severity = "High"
    elif score >= 35:
        severity = "Medium"
    else:
        severity = "Low"

    return score, severity


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    principal_name = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    G = build_graph(principals, edges)

    findings = []

    # For each user -> role -> policy path
    for node, data in G.nodes(data=True):
        if data.get("node_type") != "User":
            continue

        for _, role, edata in G.out_edges(node, data=True):
            if edata.get("edge_type") != "CAN_ASSUME":
                continue

            for _, pol, pdata in G.out_edges(role, data=True):
                if pdata.get("edge_type") != "HAS_POLICY":
                    continue

                doc = policy_docs.get(pol)
                signals = policy_signals(doc)

                # Only create findings when we see meaningful signals
                if not (signals["star_action"] or signals["s3_wild"] or signals["iam_sensitive"] or signals["kms_sensitive"]):
                    continue

                risk_score, severity = score(signals, has_assume_path=True)

                findings.append({
                    "finding_id": f"F-{len(findings)+1:04d}",
                    "created_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
                    "severity": severity,
                    "risk_score": risk_score,
                    "path": {
                        "user": {"arn": node, "label": principal_name.get(node, node)},
                        "role": {"arn": role, "label": principal_name.get(role, role)},
                        "policy": {"arn": pol}
                    },
                    "signals": signals,
                    "summary": f"{principal_name.get(node, node)} can assume {principal_name.get(role, role)} which grants broad permissions via {pol}",
                    "recommendation": [
                        "Restrict the role trust policy to the minimum required principals and add conditions where possible.",
                        "Reduce policy scope using least privilege (limit actions and resources, avoid wildcards).",
                        "If broad access is required, add compensating controls: logging, alerts, and permission boundaries."
                    ]
                })

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(OUT_FILE, "w") as f:
        json.dump({"findings": findings}, f, indent=2)

    print("[+] Findings scored and saved")
    print(f"    Count: {len(findings)}")
    print(f"    File:  {OUT_FILE}")

    # Print a quick summary
    for fnd in findings:
        print(f"\n{fnd['finding_id']} | {fnd['severity']} | Score={fnd['risk_score']}")
        print(f"  {fnd['summary']}")


if __name__ == "__main__":
    main()
