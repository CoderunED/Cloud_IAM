import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

FINDINGS_FILE = BASE_DIR / "data" / "findings" / "findings.json"
OUT_FILE = BASE_DIR / "data" / "findings" / "ai_explanations.md"


def load_json(p):
    with open(p, "r") as f:
        return json.load(f)


def build_explanation(finding):
    user = finding["path"]["user"]["label"]
    role = finding["path"]["role"]["label"]
    policy = finding["path"]["policy"]["arn"]
    severity = finding["severity"]
    score = finding["risk_score"]
    signals = finding["signals"]

    explanation = []
    explanation.append(f"### {finding['finding_id']} | {severity} (Score {score})\n")

    explanation.append("#### Analyst Explanation\n")
    explanation.append(
        f"The identity **{user}** can assume the role **{role}**, which grants permissions defined in "
        f"**{policy}**. Because the policy allows broad access patterns, an attacker who compromises the user "
        "could leverage role assumption to gain elevated privileges.\n"
    )

    explanation.append("\n#### Why This Matters\n")

    if signals.get("s3_wild"):
        explanation.append(
            "- The role grants broad S3 permissions across all resources. This increases the blast radius "
            "because data exfiltration, modification, or destructive actions could affect many buckets.\n"
        )

    if signals.get("star_action"):
        explanation.append(
            "- Wildcard actions increase uncertainty about what the role can do, making monitoring and least-privilege enforcement difficult.\n"
        )

    explanation.append("\n#### Recommended Remediation\n")
    for r in finding["recommendation"]:
        explanation.append(f"- {r}\n")

    explanation.append("\n---\n")

    return "".join(explanation)


def main():
    data = load_json(FINDINGS_FILE)
    findings = data.get("findings", [])

    lines = []
    lines.append("# AI Security Explanations\n\n")

    if not findings:
        lines.append("No findings available.\n")
    else:
        for f in findings:
            lines.append(build_explanation(f))

    OUT_FILE.write_text("".join(lines), encoding="utf-8")

    print("[+] AI explanations generated")
    print(f"    File: {OUT_FILE}")


if __name__ == "__main__":
    main()
