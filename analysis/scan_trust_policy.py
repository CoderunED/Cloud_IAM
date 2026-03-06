import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
RAW_SNAPSHOT = BASE_DIR / "raw" / "iam_snapshot.json"


def load_json(p: Path):
    with open(p, "r") as f:
        return json.load(f)


def as_list(x):
    if x is None:
        return []
    if isinstance(x, list):
        return x
    return [x]


def extract_principals(principal_block):
    """
    principal_block can include keys like:
      - "AWS": "arn:aws:iam::123:root" or ["...", "..."] or "*"
      - "Service": "ec2.amazonaws.com" or list
      - "Federated": "arn:aws:iam::123:oidc-provider/..."
    Return list of tuples: (ptype, value)
    """
    if not isinstance(principal_block, dict):
        return []

    out = []
    for k, v in principal_block.items():
        for item in as_list(v):
            out.append((k, item))
    return out


def is_wildcard(principal_value):
    return principal_value == "*" or principal_value == ["*"]


def looks_like_external_account(principal_value, account_id):
    """
    Very basic check: flags an AWS principal that references a different account.
    Works for forms like:
      arn:aws:iam::123456789012:root
      arn:aws:iam::123456789012:role/...
    """
    if not isinstance(principal_value, str):
        return False
    if "::" not in principal_value:
        return False
    # try to pull 12-digit acct id from ARN
    parts = principal_value.split(":")
    if len(parts) < 5:
        return False
    arn_acct = parts[4]
    return arn_acct.isdigit() and len(arn_acct) == 12 and arn_acct != account_id


def main():
    snap = load_json(RAW_SNAPSHOT)
    account_id = snap["meta"]["account"].get("Account")

    roles = snap["iam"]["roles"]

    findings = []

    for r in roles:
        role = r["Role"]
        role_name = role["RoleName"]
        role_arn = role["Arn"]
        trust = r.get("TrustPolicy") or {}

        stmts = trust.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]

        for s in stmts:
            effect = s.get("Effect")
            action = s.get("Action")
            principal_block = s.get("Principal", {})
            condition = s.get("Condition")

            # only care about Allow AssumeRole
            if effect != "Allow":
                continue

            actions = as_list(action)
            if not any(a in ["sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"] for a in actions):
                continue

            principals = extract_principals(principal_block)

            # If no principals, skip
            if not principals:
                continue

            for ptype, pval in principals:
                # Risk 1: wildcard principal
                if pval == "*":
                    findings.append({
                        "role": role_name,
                        "role_arn": role_arn,
                        "risk": "Wildcard trust",
                        "detail": f"Principal {ptype}: * allows anyone to attempt assume-role",
                        "condition": condition
                    })

                # Risk 2: external account principal (AWS type)
                if ptype == "AWS" and account_id and looks_like_external_account(pval, account_id):
                    findings.append({
                        "role": role_name,
                        "role_arn": role_arn,
                        "risk": "External account trust",
                        "detail": f"Trusted AWS principal from different account: {pval}",
                        "condition": condition
                    })

                # Risk 3: federated trust without conditions (often too open)
                if ptype == "Federated" and not condition:
                    findings.append({
                        "role": role_name,
                        "role_arn": role_arn,
                        "risk": "Federated trust without conditions",
                        "detail": f"Federated principal {pval} has no Condition block",
                        "condition": condition
                    })

    print("[+] Trust Policy Risk Scan Results")
    if not findings:
        print("No obvious trust policy risks found (wildcard/external/federated-without-conditions).")
        print("This is common in small accounts. Next step is to broaden detection rules.")
        return

    for f in findings:
        print(f"\nRole: {f['role']}")
        print(f"ARN:  {f['role_arn']}")
        print(f"Risk: {f['risk']}")
        print(f"Detail: {f['detail']}")
        if f["condition"]:
            print(f"Condition: {json.dumps(f['condition'], indent=2)}")


if __name__ == "__main__":
    main()
