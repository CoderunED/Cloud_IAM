import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"
POLICIES_PATH = BASE_DIR / "data" / "normalized" / "policies.json"


def load_json(p: Path):
    with open(p, "r") as f:
        return json.load(f)


def is_admin_policy_arn(policy_arn: str) -> bool:
    return policy_arn.endswith(":policy/AdministratorAccess")


def policy_allows_star_star(doc) -> bool:
    if not doc:
        return False

    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]

    for s in stmts:
        if s.get("Effect") != "Allow":
            continue

        action = s.get("Action")
        resource = s.get("Resource")

        action_star = action == "*" or (isinstance(action, list) and "*" in action)
        resource_star = resource == "*" or (isinstance(resource, list) and "*" in resource)

        if action_star and resource_star:
            return True

    return False


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    principal_name = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    findings = []

    for e in edges:
        if e.get("type") != "HAS_POLICY":
            continue

        src = e["source"]
        pol = e["target"]

        if is_admin_policy_arn(pol):
            findings.append((src, pol, "AWS AdministratorAccess attached"))
            continue

        doc = policy_docs.get(pol)
        if policy_allows_star_star(doc):
            findings.append((src, pol, "Policy allows Action:* on Resource:*"))

    print("[+] Admin-like attachment findings")
    if not findings:
        print("No admin-like policy attachments found.")
        return

    for src, pol, reason in findings:
        print(f"- {principal_name.get(src, src)}")
        print(f"  Policy: {pol}")
        print(f"  Reason: {reason}")


if __name__ == "__main__":
    main()
