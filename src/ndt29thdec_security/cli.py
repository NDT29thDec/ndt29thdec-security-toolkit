import argparse, sys
from pathlib import Path
from .scanner import scan_path
from .report import to_json, to_sarif, to_text

RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
def build_parser():
    p = argparse.ArgumentParser(prog="ndt29thdec-scan",
        description="Local heuristic scanner for source code and configuration.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="Scan a project directory.")
    s.add_argument("path")
    s.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    s.add_argument("--output")
    s.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none")
    s.add_argument("--exclude", action="append", default=[])
    s.add_argument("--max-file-size", type=int, default=1_000_000)
    return p

def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        report = scan_path(args.path, args.exclude, args.max_file_size)
        rendered = {"text": to_text, "json": to_json, "sarif": to_sarif}[args.format](report)
        if args.output:
            dest = Path(args.output)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        if args.fail_on != "none":
            threshold = RANK[args.fail_on]
            if any(RANK[f.severity] <= threshold for f in report["findings"]):
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"ndt29thdec-scan: error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
