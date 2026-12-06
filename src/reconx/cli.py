import argparse
import http.client
import json
import platform
import shutil
import sqlite3
import sys

from reconx.inventory import parse_inventory, display_inventory, save_inventory
from reconx.cve_engine import lookup_cves, review_inventory, display_cves
from reconx.http_audit import audit_service, display_audit
from reconx.linux_audit import audit_linux, display_linux
from reconx.risk_engine import build_assessment, display_risk

VERSION = '0.1.0'
BANNER = r'''
 ____  _____ ____ ___  _   ___  __
|  _ \| ____/ ___/ _ \| \ | \ \/ /
| |_) |  _|| |  | | | |  \| |\  /
|  _ <| |__| |__| |_| | |\  |/  \
|_| \_\_____\____\___/|_| \_/_/\_\
'''


def banner():
    print(BANNER)
    print('Security Assessment Framework')
    print(f'Version: {VERSION}')
    print('For authorized security assessments only.')
    print('-' * 45)


def doctor():
    banner()
    print('[*] Checking system environment...\n')
    print(f'Operating System: {platform.system()}')
    print(f'Python Version: {platform.python_version()}')
    print('\n[*] Checking security tools...\n')
    for tool in ('git', 'nmap', 'openssl'):
        state = 'Installed' if shutil.which(tool) else 'Not installed'
        print(f'{tool}: {state}')
    print('\n[+] Environment check completed.')


def main():
    parser = argparse.ArgumentParser(prog='reconx', description='ReconX Security Assessment Framework')
    parser.add_argument('--version', action='version', version=f'ReconX {VERSION}')
    sub = parser.add_subparsers(dest='command')
    sub.add_parser('doctor', help='Check system and security tools')
    sub.add_parser('banner', help='Display ReconX banner')
    p = sub.add_parser('inventory', help='Analyze Nmap XML reports')
    p.add_argument('file')
    p.add_argument('--json', dest='json_file')
    p = sub.add_parser('cve', help='Analyze vulnerability intelligence')
    inputs = p.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--cpe')
    inputs.add_argument('--inventory')
    p.add_argument('--json', dest='json_file')
    p = sub.add_parser('audit', help='Audit local HTTP and TLS security')
    p.add_argument('--port', type=int, required=True)
    p.add_argument('--tls', action='store_true')
    p.add_argument('--ca')
    p.add_argument('--json', dest='json_file')
    p = sub.add_parser('linux', help='Perform local Linux security audit')
    p.add_argument('--json', dest='json_file')
    p = sub.add_parser('risk', help='Build a unified security assessment')
    p.add_argument('files', nargs='+')
    p.add_argument('--json', dest='json_file')
    p = sub.add_parser('report', help='Generate a PDF security assessment')
    p.add_argument('file')
    p.add_argument('--output', default='reports/reconx-security-report.pdf')
    p = sub.add_parser('history', help='Save and view local assessment history')
    actions = p.add_subparsers(dest='history_action', required=True)
    action = actions.add_parser('save', help='Save a JSON snapshot')
    action.add_argument('file')
    actions.add_parser('list', help='List saved snapshots')
    action = actions.add_parser('show', help='Display a saved snapshot')
    action.add_argument('id', type=int)
    action.add_argument('--json', dest='json_file')
    p = sub.add_parser('compare', help='Compare before and after control audits')
    p.add_argument('before')
    p.add_argument('after')
    p.add_argument('--json', dest='json_file')
    sub.add_parser('menu', help='Open interactive menu')
    args = parser.parse_args(['menu'] if len(sys.argv) == 1 and sys.stdin.isatty() else None)
    try:
        if args.command == 'menu':
            from reconx.menu import run_menu
            run_menu(VERSION)
        elif args.command == 'doctor':
            doctor()
        elif args.command == 'banner':
            banner()
        elif args.command == 'inventory':
            report = parse_inventory(args.file)
            display_inventory(report)
            if args.json_file:
                save_inventory(report, args.json_file)
        elif args.command == 'cve':
            report = review_inventory(args.inventory) if args.inventory else lookup_cves(args.cpe)
            display_cves(report)
            if args.json_file:
                save_inventory(report, args.json_file)
        elif args.command == 'audit':
            report = audit_service(args.port, args.tls, args.ca)
            display_audit(report)
            if args.json_file:
                save_inventory(report, args.json_file)
        elif args.command == 'linux':
            report = audit_linux()
            display_linux(report)
            if args.json_file:
                save_inventory(report, args.json_file)
        elif args.command == 'risk':
            report = build_assessment(args.files)
            display_risk(report)
            if args.json_file:
                save_inventory(report, args.json_file)
        elif args.command == 'report':
            from reconx.pdf_report import generate_pdf
            generate_pdf(args.file, args.output)
        elif args.command == 'history':
            from reconx.history import save_snapshot, list_snapshots, get_snapshot, display_history, export_json
            if args.history_action == 'save':
                snapshot_id, created = save_snapshot(args.file)
                print(f'[+] Assessment ID: {snapshot_id} | ' + ('Saved' if created else 'Already saved'))
            elif args.history_action == 'list':
                display_history(list_snapshots())
            elif args.history_action == 'show':
                metadata, report = get_snapshot(args.id)
                print(json.dumps(metadata, indent=2))
                if args.json_file:
                    export_json(report, args.json_file)
                else:
                    print(json.dumps(report, indent=2))
        elif args.command == 'compare':
            from reconx.history import compare_files, display_comparison, export_json
            report = compare_files(args.before, args.after)
            display_comparison(report)
            if args.json_file:
                export_json(report, args.json_file)
        else:
            parser.print_help()
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException, sqlite3.Error) as error:
        parser.exit(1, f'[!] Error: {error}\n')


if __name__ == '__main__':
    main()
