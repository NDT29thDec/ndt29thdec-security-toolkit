import json
from datetime import datetime, timezone

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
def to_json(report):
    return json.dumps({
        "tool": "NDT29thDec Security Toolkit", "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": report["root"], "files_scanned": report["files_scanned"],
        "files_skipped": report["files_skipped"],
        "summary": {s: sum(f.severity == s for f in report["findings"])
                    for s in ("critical", "high", "medium", "low")},
        "findings": [f.to_dict() for f in report["findings"]],
    }, indent=2, ensure_ascii=False)

def to_text(report):
    out = ["NDT29thDec Security Toolkit — scan summary", f"Target: {report['root']}",
           f"Files scanned: {report['files_scanned']} | skipped: {report['files_skipped']}",
           f"Findings: {len(report['findings'])}"]
    for f in report["findings"]:
        out += [f"[{f.severity.upper()}] {f.rule_id} {f.path}:{f.line} — {f.title}",
                f"  {f.description}", f"  Fix: {f.remediation}"]
    if not report["findings"]:
        out.append("No matching findings. This is not proof of security.")
    return "\n".join(out)

def to_sarif(report):
    rules, results = {}, []
    for f in report["findings"]:
        rules.setdefault(f.rule_id, {"id": f.rule_id, "name": f.title,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.description},
            "help": {"text": f.remediation},
            "defaultConfiguration": {"level": LEVEL[f.severity]}})
        results.append({"ruleId": f.rule_id, "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.description}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                 "region": {"startLine": f.line}}}],
            "partialFingerprints": {"ndt29thdec/v1": f.fingerprint}})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0", "runs": [{"tool": {"driver": {
            "name": "NDT29thDec Security Toolkit", "version": "0.1.0",
            "rules": list(rules.values())}}, "results": results}]}, indent=2, ensure_ascii=False)
