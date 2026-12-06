import sys
import subprocess
from datetime import datetime
from pathlib import Path
from rich.console import Console

console = Console(color_system='truecolor')
GREEN = '#4ade80'
CYAN = '#67e8f9'
GREY = '#94a3b8'
RED = '#f87171'
BANNER = r'''
 ____  _____ ____ ___  _   ___  __
|  _ \| ____/ ___/ _ \| \ | \ \/ /
| |_) |  _|| |  | | | |  \| |\  /
|  _ <| |__| |__| |_| | |\  |/  \
|_| \_\_____\____\___/|_| \_/_/\_\
'''


def show_menu(version):
    console.clear()
    console.print(BANNER, style=GREEN, markup=False)
    console.print(f'Security Assessment Framework v{version}', style=GREY)
    console.print('For authorized security assessments only.', style=GREY)
    console.rule(style='#334155')
    options = [
        ('01', 'Network Inventory', CYAN),
        ('02', 'CVE Intelligence', CYAN),
        ('03', 'HTTP Security Audit', CYAN),
        ('04', 'SSL/TLS Security Audit', CYAN),
        ('05', 'Linux Security Audit', CYAN),
        ('06', 'Risk Analysis', CYAN),
        ('07', 'Generate Security Report', CYAN),
        ('08', 'Assessment History', CYAN),
        ('09', 'System Diagnostics', CYAN),
        ('00', 'Exit ReconX', RED),
    ]
    for number, label, color in options:
        console.print(f'[{number}] {label}', style=color, markup=False)
    console.rule(style='#334155')


def ask(message, default=''):
    suffix = f' [{default}]' if default else ''
    console.print(f'{message}{suffix}: ', style=GREEN, end='', markup=False)
    return input().strip() or default


def run_cli(*arguments):
    console.print()
    result = subprocess.run([sys.executable, '-m', 'reconx.cli', *arguments])
    if result.returncode:
        console.print('Command did not complete successfully.', style=RED)


def existing(preferred, fallback):
    return preferred if Path(preferred).is_file() else fallback


def history_menu():
    console.print('\nASSESSMENT HISTORY / RETEST', style=GREEN)
    for label in ('[1] Save assessment', '[2] List assessments', '[3] View or export assessment', '[4] Compare before and after', '[0] Return'):
        console.print(label, style=CYAN, markup=False)
    action = ask('Select an option')
    if action == '1':
        filename = ask('Report to save', 'reports/final-assessment.json')
        run_cli('history', 'save', filename)
    elif action == '2':
        run_cli('history', 'list')
    elif action == '3':
        snapshot_id = ask('Assessment ID')
        output = ask('New JSON filename (optional)')
        if output:
            run_cli('history', 'show', snapshot_id, '--json', output)
        else:
            run_cli('history', 'show', snapshot_id)
    elif action == '4':
        before = ask('Before report', 'reports/https-before.json')
        after = ask('After report', 'reports/https-after.json')
        default = 'reports/retest-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.json'
        output = ask('New comparison JSON', default)
        run_cli('compare', before, after, '--json', output)
    elif action == '0':
        return False
    else:
        console.print('Invalid history option.', style=RED)
    return True


def run_menu(version):
    try:
        while True:
            show_menu(version)
            choice = ask('Select an option')
            if choice.isdigit():
                choice = choice.lstrip('0') or '0'
            if choice == '1':
                filename = ask('Nmap XML file', 'evidence/local-scan.xml')
                run_cli('inventory', filename, '--json', 'reports/network-menu.json')
            elif choice == '2':
                cpe = ask('Enter CPE or leave blank for inventory review')
                if cpe:
                    run_cli('cve', '--cpe', cpe, '--json', 'reports/cve-menu.json')
                else:
                    filename = ask('Inventory file', 'reports/network-inventory.json')
                    run_cli('cve', '--inventory', filename, '--json', 'reports/identity-review.json')
            elif choice == '3':
                port = ask('Local HTTP port', '8765')
                run_cli('audit', '--port', port, '--json', 'reports/http-menu.json')
            elif choice == '4':
                port = ask('Local HTTPS port', '8443')
                certificate = ask('Trusted lab certificate', 'evidence/lab/cert.pem')
                run_cli('audit', '--port', port, '--tls', '--ca', certificate, '--json', 'reports/https-menu.json')
            elif choice == '5':
                run_cli('linux', '--json', 'reports/linux-menu.json')
            elif choice == '6':
                inventory = ask('Network report', existing('reports/network-menu.json', 'reports/network-inventory.json'))
                cve = ask('CVE report', existing('reports/cve-menu.json', 'reports/cve-report.json'))
                https = ask('HTTPS report', existing('reports/https-menu.json', 'reports/https-after.json'))
                linux = ask('Linux report', existing('reports/linux-menu.json', 'reports/linux-audit.json'))
                run_cli('risk', inventory, cve, https, linux, '--json', 'reports/menu-assessment.json')
            elif choice == '7':
                filename = ask('Unified assessment file', existing('reports/menu-assessment.json', 'reports/final-assessment.json'))
                output = ask('PDF output file', 'reports/reconx-security-report.pdf')
                run_cli('report', filename, '--output', output)
            elif choice == '8':
                if not history_menu():
                    continue
            elif choice == '9':
                run_cli('doctor')
            elif choice == '0':
                console.print('Thank you for using ReconX.', style=GREEN)
                break
            else:
                console.print('Invalid option. Please try again.', style=RED)
            console.print('\nPress Enter to return to the menu...', style=GREY)
            input()
    except (KeyboardInterrupt, EOFError):
        console.print('\nExiting ReconX...', style=GREEN)
