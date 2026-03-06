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


def classify_policy(doc):
    """
    Return list of risk labels detected in this policy doc.
    """
    if not doc:
        return []

    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    risks = set()

    HIGH_RISK_ACTIONS = {
        "iam:PassRole": "IAM_PassRole",
        "iam:CreateAccessKey": "IAM_CreateAccessKey",
        "iam:AttachUserPolicy": "IAM_PolicyAttachment",
        "iam:AttachRolePolicy": "IAM_PolicyAttachment",
        "iam:PutUserPolicy": "IAM_InlinePolicy",
        "iam:PutRolePolicy": "IAM_InlinePolicy",
        "iam:UpdateAssumeRolePolicy": "IAM_TrustPolicyChange",
        "sts:AssumeRole": "STS_AssumeRole",
        "kms:Decrypt": "KMS_Decrypt",
    }

    for s in stmts:
        if s.get("Effect") != "Allow":
            continue

        actions = to_list(s.get("Action"))
        resources = to_list(s.get("Resource"))

        # Broad permissions
        if "*" in actions and "*" in resources:
            risks.add("StarStar_AdminLike")

        # Service wildcards
        if ("s3:*" in actions or "*" in actions) and "*" in resources:
            risks.add("S3_Wildcard")

        if ("iam:*" in actions or any(a.startswith("iam:") for a in actions)) and "*" in resources:
            risks.add("IAM_Sensitive")

        if ("kms:*" in actions or any(a.startswith("kms:") for a in actions)) and "*" in resources:
            risks.add("KMS_Sensitive")

        # Specific high-risk actions
        for a in actions:
            if a in HIGH_RISK_ACTIONS and "*" in resources:
                risks.add(HIGH_RISK_ACTIONS[a])

    return sorted(risks)


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    principal_label = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    G = build_graph(principals, edges)

    print("[+] Attack Path Discovery v2")

    found = False

    for node, data in G.nodes(data=True):
        if data.get("node_type") != "User":
            continue

        # User -> Role (CAN_ASSUME)
        for _, role, edata in G.out_edges(node, data=True):
            if edata.get("edge_type") != "CAN_ASSUME":
                continue

            # Role -> Policy (HAS_POLICY)
            for _, pol, pdata in G.out_edges(role, data=True):
                if pdata.get("edge_type") != "HAS_POLICY":
                    continue

                risks = classify_policy(policy_docs.get(pol))
                if not risks:
                    continue

                found = True
                print("\n🚨 Attack Path Found")
                print(f"User: {principal_label.get(node, node)}")
                print(f"Assume Role: {principal_label.get(role, role)}")
                print(f"Policy: {pol}")
                print(f"Risk Categories: {', '.join(risks)}")

    if not found:
        print("No paths found under current rules.")


if __name__ == "__main__":
    main()
