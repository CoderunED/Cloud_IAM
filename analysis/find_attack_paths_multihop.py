import json
from pathlib import Path
import networkx as nx

BASE_DIR = Path(__file__).resolve().parents[1]

PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"
POLICIES_PATH = BASE_DIR / "data" / "normalized" / "policies.json"

MAX_HOPS = 4  # user -> role -> role -> ... limit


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

        if ("iam:*" in actions or any(isinstance(a, str) and a.startswith("iam:") for a in actions)) and "*" in resources:
            risks.add("IAM_Sensitive")

        if ("kms:*" in actions or any(isinstance(a, str) and a.startswith("kms:") for a in actions)) and "*" in resources:
            risks.add("KMS_Sensitive")

        if "*" in actions and "*" in resources:
            risks.add("StarStar_AdminLike")

    return sorted(risks)


def can_assume_successors(G, node):
    for _, nxt, data in G.out_edges(node, data=True):
        if data.get("edge_type") == "CAN_ASSUME":
            yield nxt


def attached_policies(G, role):
    for _, pol, data in G.out_edges(role, data=True):
        if data.get("edge_type") == "HAS_POLICY":
            yield pol


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    label = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    G = build_graph(principals, edges)

    print("[+] Multi-hop Attack Path Discovery")

    found = False

    # Start from each user
    for node, data in G.nodes(data=True):
        if data.get("node_type") != "User":
            continue

        # BFS over assume-role edges
        queue = [(node, [node])]  # (current_node, path_nodes)
        visited = set([node])

        while queue:
            cur, path = queue.pop(0)

            # If current node is a role, check its policies
            if G.nodes.get(cur, {}).get("node_type") == "Role":
                for pol in attached_policies(G, cur):
                    risks = classify_policy(policy_docs.get(pol))
                    if risks:
                        found = True
                        print("\n🚨 Attack Path Found")
                        print("Path:")
                        for i, n in enumerate(path):
                            print(f"  {i+1}. {label.get(n, n)}")
                        print(f"  -> Policy: {pol}")
                        print(f"  -> Risk Categories: {', '.join(risks)}")

            # Expand assume-role edges if we haven't exceeded hop limit
            if len(path) >= MAX_HOPS:
                continue

            for nxt in can_assume_successors(G, cur):
                # allow revisiting in different paths? for now simple cycle prevention
                if nxt in path:
                    continue
                queue.append((nxt, path + [nxt]))

    if not found:
        print("No multi-hop paths found under current rules.")


if __name__ == "__main__":
    main()
