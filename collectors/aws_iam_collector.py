import boto3
import json
import os
from datetime import datetime

# ---------------------------
# CONFIG
# ---------------------------
OUTPUT_PATH = "data/raw/iam_snapshot.json"
REGION = "us-east-1"

# ---------------------------
# INIT AWS CLIENT
# ---------------------------
session = boto3.Session(region_name=REGION)
iam = session.client("iam")
sts = session.client("sts")

# ---------------------------
# HELPERS
# ---------------------------
def get_account_identity():
    return sts.get_caller_identity()

def paginate(method, key, **kwargs):
    """Generic paginator helper"""
    items = []
    paginator = iam.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(key, []))
    return items

# ---------------------------
# COLLECT USERS
# ---------------------------
def collect_users():
    users = paginate("list_users", "Users")
    results = []

    for user in users:
        username = user["UserName"]

        attached_policies = paginate(
            "list_attached_user_policies",
            "AttachedPolicies",
            UserName=username
        )

        results.append({
            "User": user,
            "AttachedPolicies": attached_policies
        })

    return results

# ---------------------------
# COLLECT ROLES
# ---------------------------
def collect_roles():
    roles = paginate("list_roles", "Roles")
    results = []

    for role in roles:
        role_name = role["RoleName"]

        attached_policies = paginate(
            "list_attached_role_policies",
            "AttachedPolicies",
            RoleName=role_name
        )

        trust_policy = role.get("AssumeRolePolicyDocument")

        results.append({
            "Role": role,
            "TrustPolicy": trust_policy,
            "AttachedPolicies": attached_policies
        })

    return results

# ---------------------------
# COLLECT MANAGED POLICIES
# ---------------------------
def collect_policies():
    policies = paginate("list_policies", "Policies", Scope="All")
    results = []

    for policy in policies:
        arn = policy["Arn"]
        version = policy.get("DefaultVersionId")

        if version:
            policy_doc = iam.get_policy_version(
                PolicyArn=arn,
                VersionId=version
            )["PolicyVersion"]["Document"]
        else:
            policy_doc = None

        results.append({
            "Policy": policy,
            "Document": policy_doc
        })

    return results

# ---------------------------
# MAIN EXECUTION
# ---------------------------
def main():
    print("[*] Starting IAM data collection...")

    snapshot = {
        "meta": {
            "collected_at": datetime.utcnow().isoformat(),
            "account": get_account_identity()
        },
        "iam": {}
    }

    print("[*] Collecting Users...")
    snapshot["iam"]["users"] = collect_users()

    print("[*] Collecting Roles...")
    snapshot["iam"]["roles"] = collect_roles()

    print("[*] Collecting Policies...")
    snapshot["iam"]["policies"] = collect_policies()

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)

    with open(OUTPUT_PATH, "w") as f:
        json.dump(snapshot, f, indent=2, default=str)

    print(f"[+] Snapshot saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
