import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
PRINCIPALS_PATH = BASE_DIR / "data" / "normalized" / "principals.json"
EDGES_PATH = BASE_DIR / "data" / "normalized" / "edges.json"
POLICIES_PATH = BASE_DIR / "data" / "normalized" / "policies.json"

SENSITIVE_PREFIXES = [
    "iam:",
    "sts:",
    "kms:",
    "s3:",
    "ec2:",
    "organizations:",
    "cloudtrail:",
]

HIGH_RISK_ACTIONS = {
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


def load_json(p: Path):
    with open(p, "r") as f:
        return json.load(f)


def to_list(x):
    if x is None:
        return []
    if isinstance(x, list):
        return x
    return [x]


def extract_allow_statements(doc):
    if not doc:
        return []
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    return [s for s in stmts if s.get("Effect") == "Allow"]


def action_is_wild(action: str) -> bool:
    return action == "*" or action.endswith(":*")


def resource_is_wild(res: str) -> bool:
    return res == "*"


def main():
    principals = load_json(PRINCIPALS_PATH)
    edges = load_json(EDGES_PATH)
    policies = load_json(POLICIES_PATH)

    principal_name = {p["id"]: f'{p["type"]}:{p["name"]}' for p in principals}
    policy_docs = {p["id"]: p.get("document") for p in policies}

    # Map principal -> attached policy arns
    attached = {}
    for e in edges:
        if e.get("type") == "HAS_POLICY":
            attached.setdefault(e["source"], []).append(e["target"])

    findings = []

    for principal_id, pol_arns in attached.items():
        for arn in pol_arns:
            doc = policy_docs.get(arn)
            if not doc:
                continue

            for s in extract_allow_statements(doc):
                actions = to_list(s.get("Action"))
                resources = to_list(s.get("Resource"))

                # Star-star (very risky)
                if any(a == "*" for a in actions) and any(r == "*" for r in resources):
                    findings.append((principal_id, arn, "Allows Action:* on Resource:*"))
                    continue

                # Sensitive wildcards (like iam:* on *)
                for a in actions:
                    if any(a.startswith(pref) for pref in SENSITIVE_PREFIXES) and action_is_wild(a):
                        if any(resource_is_wild(r) for r in resources):
                            findings.append((principal_id, arn, f"Allows {a} on *"))
                            break

                # Specific high-risk actions
                for a in actions:
                    if a in HIGH_RISK_ACTIONS and any(resource_is_wild(r) for r in resources):
                        findings.append((principal_id, arn, f"Allows high-risk action {a} on *"))
                        break

    print("[+] Over-permission Scan Results")
    if not findings:
        print("No over-permission findings based on current attachment edges.")
        print("If your account is very small, we can create a safe lab policy to demonstrate detection.")
        return

    # De-dupe
    seen = set()
    for pid, arn, reason in findings:
        key = (pid, arn, reason)
        if key in seen:
            continue
        seen.add(key)

        print(f"\n- {principal_name.get(pid, pid)}")
        print(f"  Policy: {arn}")
        print(f"  Finding: {reason}")


if __name__ == "__main__":
    main()
