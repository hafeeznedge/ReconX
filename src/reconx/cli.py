import argparse
import platform
import shutil
import http.client

from reconx.inventory import (
    parse_inventory,
    display_inventory,
    save_inventory
)

from reconx.cve_engine import (
    lookup_cves,
    review_inventory,
    display_cves
)

from reconx.http_audit import (
    audit_service,
    display_audit
)

from reconx.linux_audit import (
    audit_linux,
    display_linux
)

from reconx.risk_engine import (
    build_assessment,
    display_risk
)

from reconx.pdf_report import generate_pdf

import sqlite3

from reconx.history import (
    add_assessment,
    display_history,
    compare_assessments,
    display_comparison
)

VERSION = "0.1.0"


def banner():
    print(r"""
 ____  _____ ____ ___  _   ___  __
|  _ \| ____/ ___/ _ \| \ | \ \/ /
| |_) |  _|| |  | | | |  \| |\  /
|  _ <| |__| |__| |_| | |\  |/  \
|_| \_\_____\____\___/|_| \_/_/\_\

   Security Assessment Framework
    """)

    print(f"Version: {VERSION}")
    print("For authorized security assessments only.")
    print("-" * 45)


def doctor():
    banner()

    print("[*] Checking system environment...\n")
    print(f"Operating System: {platform.system()}")
    print(f"Python Version: {platform.python_version()}")

    print("\n[*] Checking security tools...\n")

    for tool in ["git", "nmap", "openssl"]:
        if shutil.which(tool):
            print(f"[+] {tool}: Installed")
        else:
            print(f"[-] {tool}: Not installed")

    print("\n[+] Environment check completed.")


def main():
    parser = argparse.ArgumentParser(
        prog="reconx",
        description="ReconX Security Assessment Framework"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"ReconX {VERSION}"
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "doctor",
        help="Check system and security tools"
    )

    subparsers.add_parser(
        "banner",
        help="Display ReconX banner"
    )

    inventory_parser = subparsers.add_parser(
        "inventory",
        help="Analyze Nmap XML reports"
    )

    inventory_parser.add_argument("file")
    inventory_parser.add_argument("--json", dest="json_file")

    cve_parser = subparsers.add_parser(
        "cve",
        help="Analyze vulnerability intelligence"
    )

    inputs = cve_parser.add_mutually_exclusive_group(
        required=True
    )

    inputs.add_argument("--cpe")
    inputs.add_argument("--inventory")
    cve_parser.add_argument("--json", dest="json_file")

    audit_parser = subparsers.add_parser(
        "audit",
        help="Audit local HTTP and TLS security"
    )

    audit_parser.add_argument("--port", type=int, required=True)
    audit_parser.add_argument("--tls", action="store_true")
    audit_parser.add_argument("--ca")
    audit_parser.add_argument("--json", dest="json_file")

    linux_parser = subparsers.add_parser(
        "linux",
        help="Perform local Linux security audit"
    )

    linux_parser.add_argument("--json", dest="json_file")

    risk_parser = subparsers.add_parser(
        "risk",
        help="Build a unified security assessment"
    )

    risk_parser.add_argument(
        "files",
        nargs="+",
        help="Input JSON assessment reports"
    )

    risk_parser.add_argument("--json", dest="json_file")

    pdf_parser = subparsers.add_parser(
        "report",
        help="Generate professional PDF assessment report"
    )

    pdf_parser.add_argument("file")
    pdf_parser.add_argument("--output", required=True)
    pdf_parser.add_argument(
        "--author",
        default="ReconX Analyst"
    )

    history_parser = subparsers.add_parser(
        "history",
        help="Store and view assessment history"
    )

    history_commands = history_parser.add_subparsers(
        dest="history_action",
        required=True
    )

    add_parser = history_commands.add_parser("add")
    add_parser.add_argument("file")
    add_parser.add_argument("--label", required=True)

    history_commands.add_parser("list")

    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare baseline and retest assessments"
    )

    compare_parser.add_argument("before", type=int)
    compare_parser.add_argument("after", type=int)
    compare_parser.add_argument("--json", dest="json_file")

    args = parser.parse_args()

    try:
        if args.command == "doctor":
            doctor()

        elif args.command == "banner":
            banner()

        elif args.command == "inventory":
            report = parse_inventory(args.file)
            display_inventory(report)

            if args.json_file:
                save_inventory(report, args.json_file)

        elif args.command == "cve":
            if args.inventory:
                report = review_inventory(args.inventory)
            else:
                report = lookup_cves(args.cpe)

            display_cves(report)

            if args.json_file:
                save_inventory(report, args.json_file)

        elif args.command == "audit":
            report = audit_service(
                args.port,
                args.tls,
                args.ca
            )

            display_audit(report)

            if args.json_file:
                save_inventory(report, args.json_file)

        elif args.command == "linux":
            report = audit_linux()
            display_linux(report)

            if args.json_file:
                save_inventory(report, args.json_file)

        elif args.command == "risk":
            report = build_assessment(args.files)
            display_risk(report)

            if args.json_file:
                save_inventory(report, args.json_file)

        elif args.command == "report":
            generate_pdf(
                args.file,
                args.output,
                args.author
            )

        elif args.command == "history":
            if args.history_action == "add":
                assessment_id = add_assessment(
                    args.file,
                    args.label
                )
                print(f"[+] Assessment ID: {assessment_id}")
            else:
                display_history()

        elif args.command == "compare":
            report = compare_assessments(
                args.before,
                args.after
            )

            display_comparison(report)

            if args.json_file:
                save_inventory(report, args.json_file)

        else:
            parser.print_help()

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        http.client.HTTPException,
        sqlite3.Error
    ) as error:
        parser.exit(1, f"[!] Error: {error}\n")


if __name__ == "__main__":
    main()
