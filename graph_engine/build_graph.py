import json
import networkx as nx
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]  # project root (IAM_Project)

PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"


def load_json(path: Path):
    with open(path, "r") as f:
        return json.load(f)
# ---------------------------
# GRAPH BUILD
# ---------------------------
def build_graph(principals, edges):
    G = nx.DiGraph()

    # Add nodes
    for p in principals:
        G.add_node(
            p["id"],
            node_type=p["type"],
            name=p["name"]
        )

    # Add edges
    for e in edges:
        src = e["source"]
        tgt = e["target"]
        etype = e["type"]

        # Normalize wildcard trust
        if src == "*":
            src = "ANY_PRINCIPAL"
            if not G.has_node(src):
                G.add_node(src, node_type="Wildcard", name="*")

        # Handle list principals (some trust policies)
        if isinstance(src, list):
            for s in src:
                s2 = "ANY_PRINCIPAL" if s == "*" else s

                if s2 == "ANY_PRINCIPAL" and not G.has_node(s2):
                    G.add_node(s2, node_type="Wildcard", name="*")

                G.add_edge(s2, tgt, edge_type=etype)
        else:
            G.add_edge(src, tgt, edge_type=etype)

    return G


# ---------------------------
# ANALYSIS PRINTS
# ---------------------------
def print_summary(G):
    print("[+] Graph built successfully")
    print(f"    Nodes: {G.number_of_nodes()}")
    print(f"    Edges: {G.number_of_edges()}")


def print_can_assume(G):
    print("\n=== CAN_ASSUME Relationships ===")

    found = False
    for u, v, data in G.edges(data=True):
        if data.get("edge_type") == "CAN_ASSUME":
            print(f"{u}  -->  {v}")
            found = True

    if not found:
        print("No assume-role relationships found.")


def print_risk_flags(G):
    print("\n=== Risk Flags ===")

    flagged = False
    for u, v, data in G.edges(data=True):
        if data.get("edge_type") == "CAN_ASSUME" and u == "ANY_PRINCIPAL":
            print(f"[!] Public assume-role trust detected: *  -->  {v}")
            flagged = True

    if not flagged:
        print("No obvious risky trust policies detected.")


# ---------------------------
# MAIN
# ---------------------------
def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)

    G = build_graph(principals, edges)

    print_summary(G)
    print_can_assume(G)
    print_risk_flags(G)


if __name__ == "__main__":
    main()
