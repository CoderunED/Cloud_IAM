import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
FINDINGS_FILE = BASE_DIR / "data" / "findings" / "findings.json"
OUT_FILE = BASE_DIR / "data" / "findings" / "report.md"


def load_json(p: Path):
    with open(p, "r") as f:
        return json.load(f)


def main():
    data = load_json(FINDINGS_FILE)
    findings = data.get("findings", [])

    lines = []
    lines.append("# IAM Risk Analyzer Report\n")
    lines.append(f"Total findings: **{len(findings)}**\n")

    if not findings:
        lines.append("No findings detected.\n")
    else:
        for f in findings:
            lines.append(f"## {f['finding_id']} | {f['severity']} | Score {f['risk_score']}\n")
            lines.append(f"**Summary:** {f['summary']}\n")

            path = f.get("path", {})
            user = path.get("user", {})
            role = path.get("role", {})
            policy = path.get("policy", {})

            lines.append("### Attack Path\n")
            lines.append(f"- User: `{user.get('label')}`\n")
            lines.append(f"- Assumes Role: `{role.get('label')}`\n")
            lines.append(f"- Policy: `{policy.get('arn')}`\n")

            signals = f.get("signals", {})
            lines.append("\n### Signals\n")
            for k, v in signals.items():
                lines.append(f"- {k}: `{v}`\n")

            lines.append("\n### Recommendations\n")
            consider = f.get("recommendation", [])
            for r in consider:
                lines.append(f"- {r}\n")

            lines.append("\n---\n")

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FILE.write_text("".join(lines), encoding="utf-8")

    print("[+] Report generated")
    print(f"    File: {OUT_FILE}")


if __name__ == "__main__":
    main()
