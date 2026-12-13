import argparse
import json
import sys
from .core import scan_path, severity_at_least


def main(argv=None):
    parser = argparse.ArgumentParser(prog="prompt-guard")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("path")
    scan.add_argument("--json", dest="json_out")
    scan.add_argument("--fail-on", choices=["low", "medium", "high"])
    args = parser.parse_args(argv)
    findings = scan_path(args.path)
    if args.json_out:
        open(args.json_out, "w", encoding="utf-8").write(json.dumps(findings, indent=2) + "\n")
    for item in findings:
        print("{}:{}: {} [{}] {}".format(item["path"], item["line"], item["rule"], item["severity"], item["message"]))
    print("findings: {}".format(len(findings)))
    if args.fail_on and any(severity_at_least(x["severity"], args.fail_on) for x in findings):
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
