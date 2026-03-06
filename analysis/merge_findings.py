import json
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parents[1]

FINDINGS_FILE = BASE_DIR / "data" / "findings" / "findings.json"
PATHS_FILE = BASE_DIR / "data" / "findings" / "paths.json"
OUT_FILE = BASE_DIR / "data" / "findings" / "findings_merged.json"


def load_json(p: Path):
    with open(p, "r") as f:
        return json.load(f)


def main():
    findings_payload = load_json(FINDINGS_FILE)
    paths_payload = load_json(PATHS_FILE)

    findings = findings_payload.get("findings", [])
    paths = paths_payload.get("paths", [])

    # Index paths by (user_arn, policy_arn)
    path_index = {}
    for p in paths:
        key = (p["user_arn"], p["policy_arn"])
        # already deduped, but keep first just in case
        path_index.setdefault(key, p)

    merged = []

    for f in findings:
        user_arn = f["path"]["user"]["arn"]
        policy_arn = f["path"]["policy"]["arn"]
        key = (user_arn, policy_arn)

        p = path_index.get(key)

        merged_item = {
            "finding_id": f["finding_id"],
            "created_at": f["created_at"],
            "severity": f["severity"],
            "risk_score": f["risk_score"],
            "summary": f["summary"],
            "recommendation": f["recommendation"],
            "signals": f.get("signals", {}),
            "best_path": None
        }

        if p:
            merged_item["best_path"] = {
                "risk_category": p["risk_category"],
                "hops": p["hops"],
                "path_arns": p["path_arns"],
                "path_labels": p["path_labels"],
                "policy_arn": p["policy_arn"]
            }

        merged.append(merged_item)

    out = {
        "generated_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "count": len(merged),
        "findings": merged
    }

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_FILE, "w") as f:
        json.dump(out, f, indent=2)

    print("[+] Findings merged successfully")
    print(f"    Count: {len(merged)}")
    print(f"    File:  {OUT_FILE}")

    # quick preview
    if merged:
        top = merged[0]
        print("\nPreview:")
        print(f"- {top['finding_id']} | {top['severity']} | Score={top['risk_score']}")
        if top["best_path"]:
            print(f"  Best Path Category: {top['best_path']['risk_category']}")
            print(f"  Path: {' -> '.join(top['best_path']['path_labels'])}")


if __name__ == "__main__":
    main()
