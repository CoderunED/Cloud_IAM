import json
import os

RAW_PATH = "data/raw/iam_snapshot.json"
OUT_DIR = "data/normalized"

def load_snapshot():
    with open(RAW_PATH, "r") as f:
        return json.load(f)

def normalize_principals(snapshot):
    principals = []

    # Users
    for u in snapshot["iam"]["users"]:
        user = u["User"]
        principals.append({
            "id": user["Arn"],
            "type": "User",
            "name": user["UserName"]
        })

    # Roles
    for r in snapshot["iam"]["roles"]:
        role = r["Role"]
        principals.append({
            "id": role["Arn"],
            "type": "Role",
            "name": role["RoleName"]
        })

    return principals

def normalize_policies(snapshot):
    policies = []

    for p in snapshot["iam"]["policies"]:
        pol = p["Policy"]
        doc = p["Document"]

        policies.append({
            "id": pol["Arn"],
            "name": pol["PolicyName"],
            "document": doc
        })

    return policies

def normalize_edges(snapshot):
    edges = []

    # Role Trust Relationships (AssumeRole)
    for r in snapshot["iam"]["roles"]:
        role = r["Role"]
        trust = r["TrustPolicy"]

        if not trust:
            continue

        statements = trust.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for stmt in statements:
            principal = stmt.get("Principal", {}).get("AWS")

            if principal:
                edges.append({
                    "type": "CAN_ASSUME",
                    "source": principal,
                    "target": role["Arn"]
                })

    # User attached policies
    for u in snapshot["iam"]["users"]:
        user_arn = u["User"]["Arn"]

        for pol in u["AttachedPolicies"]:
            edges.append({
                "type": "HAS_POLICY",
                "source": user_arn,
                "target": pol["PolicyArn"]
            })

    # Role attached policies
    for r in snapshot["iam"]["roles"]:
        role_arn = r["Role"]["Arn"]

        for pol in r["AttachedPolicies"]:
            edges.append({
                "type": "HAS_POLICY",
                "source": role_arn,
                "target": pol["PolicyArn"]
            })

    return edges

def main():
    print("[*] Starting normalization...")

    snapshot = load_snapshot()

    principals = normalize_principals(snapshot)
    policies = normalize_policies(snapshot)
    edges = normalize_edges(snapshot)

    os.makedirs(OUT_DIR, exist_ok=True)

    with open(f"{OUT_DIR}/principals.json", "w") as f:
        json.dump(principals, f, indent=2)

    with open(f"{OUT_DIR}/policies.json", "w") as f:
        json.dump(policies, f, indent=2)

    with open(f"{OUT_DIR}/edges.json", "w") as f:
        json.dump(edges, f, indent=2)

    print("[+] Normalization complete.")
    print(f"    Principals: {len(principals)}")
    print(f"    Policies: {len(policies)}")
    print(f"    Edges: {len(edges)}")

if __name__ == "__main__":
    main()
