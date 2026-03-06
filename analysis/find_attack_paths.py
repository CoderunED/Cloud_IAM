import json
from pathlib import Path
import networkx as nx

BASE_DIR = Path(__file__).resolve().parents[1]

PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"
POLICIES_PATH = BASE_DIR / "data" / "normalized" / "policies.json"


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


def policy_allows_s3_wild(doc) -> bool:
    if not doc:
        return False

    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    for s in stmts:
        if s.get("Effect") != "Allow":
            continue

        actions = to_list(s.get("Action"))
        resources = to_list(s.get("Resource"))

        if ("s3:*" in actions or "*" in actions) and "*" in resources:
            return True

    return False


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    principal_name = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    G = build_graph(principals, edges)

    print("[+] Attack Path Discovery Results")

    found = False

    # For each user, traverse: User --CAN_ASSUME--> Role --HAS_POLICY--> Policy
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
                if policy_allows_s3_wild(doc):
                    found = True
                    print("\n🚨 Attack Path Found")
                    print(f"User: {principal_name.get(node, node)}")
                    print(f"Assume Role: {principal_name.get(role, role)}")
                    print(f"Risky Policy: {pol}")
                    print("Risk: Role grants broad S3 permissions (s3:* on *)")

    if not found:
        print("No attack paths found (based on current rules).")


if __name__ == "__main__":
    main()
