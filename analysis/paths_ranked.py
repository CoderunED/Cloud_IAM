import json
from pathlib import Path
from datetime import datetime
import networkx as nx

BASE_DIR = Path(__file__).resolve().parents[1]

PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"
POLICIES_PATH = BASE_DIR / "data" / "normalized" / "policies.json"

OUT_DIR = BASE_DIR / "data" / "findings"
OUT_FILE = OUT_DIR / "paths.json"

MAX_HOPS = 5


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


def classify_policy(doc):
    if not doc:
        return []

    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    risks = set()
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue

        actions = to_list(s.get("Action"))
        resources = to_list(s.get("Resource"))

        if ("s3:*" in actions or "*" in actions) and "*" in resources:
            risks.add("S3_Wildcard")
        if "*" in actions and "*" in resources:
            risks.add("StarStar_AdminLike")

    return sorted(risks)


def base_risk_weight(risk_category: str) -> int:
    # You can extend this list over time.
    weights = {
        "StarStar_AdminLike": 90,
        "IAM_Sensitive": 80,
        "KMS_Sensitive": 75,
        "S3_Wildcard": 55,
    }
    return weights.get(risk_category, 40)


def score_path(risk_category: str, hops: int) -> dict:
    """
    Simple scoring:
    - Start from risk weight
    - Add small boost for multi-hop (lateral movement)
    - Add small penalty for length (harder to execute)
    """
    base = base_risk_weight(risk_category)
    lateral_boost = min(10, max(0, hops - 2) * 5)  # boost after 2 nodes
    length_penalty = min(15, max(0, hops - 2) * 3)

    score = base + lateral_boost - length_penalty
    score = max(0, min(100, score))

    if score >= 80:
        severity = "Critical"
    elif score >= 60:
        severity = "High"
    elif score >= 35:
        severity = "Medium"
    else:
        severity = "Low"

    return {"risk_score": score, "severity": severity}


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    label = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    G = build_graph(principals, edges)

    # Build all candidate paths, then keep the shortest per key
    best = {}  # key -> record

    for node, data in G.nodes(data=True):
        if data.get("node_type") != "User":
            continue

        queue = [(node, [node])]
        while queue:
            cur, path = queue.pop(0)

            # if role, evaluate its attached policies
            if G.nodes.get(cur, {}).get("node_type") == "Role":
                for _, pol, ed in G.out_edges(cur, data=True):
                    if ed.get("edge_type") != "HAS_POLICY":
                        continue

                    risks = classify_policy(policy_docs.get(pol))
                    for rc in risks:
                        key = (node, pol, rc)
                        hops = len(path)

                        # keep shortest path
                        if key not in best or hops < best[key]["hops"]:
                            scoring = score_path(rc, hops)
                            best[key] = {
                                "user_arn": node,
                                "user_label": label.get(node, node),
                                "policy_arn": pol,
                                "risk_category": rc,
                                "hops": hops,
                                "path_arns": path,
                                "path_labels": [label.get(n, n) for n in path],
                                **scoring
                            }

            # expand
            if len(path) >= MAX_HOPS:
                continue

            for _, nxt, ed in G.out_edges(cur, data=True):
                if ed.get("edge_type") != "CAN_ASSUME":
                    continue
                if nxt in path:  # prevent cycles
                    continue
                queue.append((nxt, path + [nxt]))

    results = sorted(best.values(), key=lambda x: (-x["risk_score"], x["hops"]))

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "count": len(results),
        "paths": results
    }
    with open(OUT_FILE, "w") as f:
        json.dump(payload, f, indent=2)

    print("[+] Ranked paths generated")
    print(f"    Count: {len(results)}")
    print(f"    File:  {OUT_FILE}")

    for p in results[:10]:
        print(f"\n{p['severity']} | Score={p['risk_score']} | {p['risk_category']}")
        print("  Path:")
        for i, lab in enumerate(p["path_labels"], start=1):
            print(f"    {i}. {lab}")
        print(f"  Policy: {p['policy_arn']}")


if __name__ == "__main__":
    main()
