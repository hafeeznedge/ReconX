import os
import stat
import shutil
import platform
import subprocess
from pathlib import Path
from datetime import datetime, timezone


def add_check(report, check_id, status, evidence, recommendation):
    report["checks"].append({
        "id": check_id,
        "status": status,
        "evidence": evidence,
        "recommendation": recommendation
    })


def file_status(mode, uid, restricted=False):
    forbidden = 0o037 if restricted else 0o022

    if uid != 0 or mode & forbidden:
        return "REVIEW"

    return "PASS"


def check_permissions(report):
    files = [
        ("LINUX-001", "/etc/passwd", False),
        ("LINUX-002", "/etc/group", False),
        ("LINUX-003", "/etc/shadow", True)
    ]

    for check_id, filename, restricted in files:
        try:
            metadata = Path(filename).stat()
            mode = stat.S_IMODE(metadata.st_mode)

            status = file_status(
                mode, metadata.st_uid, restricted
            )

            add_check(
                report,
                check_id,
                status,
                f"{filename}: mode={mode:04o}, "
                f"owner UID={metadata.st_uid}",
                "Review ownership and permissions "
                "against the distribution baseline."
            )

        except OSError:
            add_check(
                report,
                check_id,
                "UNKNOWN",
                f"Unable to inspect {filename}",
                "Verify file metadata manually."
            )


def check_kernel(report):
    settings = [
        (
            "KERNEL-001",
            "/proc/sys/kernel/randomize_va_space",
            "2",
            "Full ASLR"
        ),
        (
            "KERNEL-002",
            "/proc/sys/fs/protected_symlinks",
            "1",
            "Symbolic link protection"
        ),
        (
            "KERNEL-003",
            "/proc/sys/fs/protected_hardlinks",
            "1",
            "Hard link protection"
        )
    ]

    for check_id, filename, expected, name in settings:
        try:
            value = Path(filename).read_text().strip()

            add_check(
                report,
                check_id,
                "PASS" if value == expected else "REVIEW",
                f"{name}: current={value}, expected={expected}",
                "Review kernel security configuration."
            )

        except OSError:
            add_check(
                report,
                check_id,
                "UNKNOWN",
                f"{name}: unavailable",
                "Verify kernel support and configuration."
            )


def run_command(program, arguments):
    executable = shutil.which(program)

    if not executable:
        return None

    try:
        result = subprocess.run(
            [executable, *arguments],
            capture_output=True,
            text=True,
            timeout=5,
            env={**os.environ, "LC_ALL": "C"}
        )

        if result.returncode == 0:
            return result.stdout

    except (OSError, subprocess.TimeoutExpired):
        pass

    return None


def check_ssh(report):
    output = run_command("sshd", ["-T"])

    if output is None:
        add_check(
            report,
            "SSH-000",
            "UNKNOWN",
            "SSH configuration unavailable to current user",
            "Check SSH installation and effective "
            "configuration manually."
        )
        return

    config = {}

    for line in output.splitlines():
        parts = line.split(None, 1)

        if len(parts) == 2:
            config[parts[0].lower()] = parts[1]

    settings = [
        ("SSH-001", "permitrootlogin", "no"),
        ("SSH-002", "passwordauthentication", "no"),
        ("SSH-003", "kbdinteractiveauthentication", "no")
    ]

    for check_id, key, expected in settings:
        value = config.get(key)

        if value is None:
            status = "UNKNOWN"
        elif value == expected:
            status = "PASS"
        else:
            status = "REVIEW"

        add_check(
            report,
            check_id,
            status,
            f"{key}: {value or 'unavailable'}",
            "Review authentication requirements "
            "before making configuration changes."
        )


def check_firewall(report):
    output = run_command("ufw", ["status"])

    if output is not None:
        active = "status: active" in output.lower()

        add_check(
            report,
            "FW-001",
            "INFO" if active else "REVIEW",
            "UFW active" if active else "UFW not active",
            "Review firewall rules and other firewall services."
        )
        return

    output = run_command("nft", ["list", "ruleset"])

    if output is not None:
        add_check(
            report,
            "FW-001",
            "INFO" if output.strip() else "REVIEW",
            "nftables rules present" if output.strip()
            else "No nftables rules visible",
            "Review effective inbound and outbound policies."
        )
        return

    add_check(
        report,
        "FW-001",
        "UNKNOWN",
        "Firewall status unavailable to current user",
        "Verify firewall configuration manually."
    )


def check_password_policy(report):
    try:
        defaults = {}

        for line in Path("/etc/login.defs").read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            parts = line.split()

            if len(parts) >= 2 and parts[0] in (
                "PASS_MAX_DAYS",
                "PASS_MIN_DAYS",
                "PASS_WARN_AGE"
            ):
                defaults[parts[0]] = parts[1]

        evidence = ", ".join(
            f"{key}={value}"
            for key, value in defaults.items()
        )

        add_check(
            report,
            "AUTH-001",
            "INFO",
            evidence or "No password aging defaults observed",
            "Review account creation defaults "
            "against organizational policy."
        )

    except OSError:
        add_check(
            report,
            "AUTH-001",
            "UNKNOWN",
            "Password policy defaults unavailable",
            "Verify login.defs manually."
        )

    try:
        lines = Path(
            "/etc/pam.d/common-password"
        ).read_text().splitlines()

        active = [
            line.split("#", 1)[0].strip()
            for line in lines
        ]

        quality_module = any(
            module in line.split()
            for line in active
            for module in (
                "pam_pwquality.so",
                "pam_passwdqc.so"
            )
        )

        add_check(
            report,
            "AUTH-002",
            "INFO" if quality_module else "REVIEW",
            "Password quality module observed"
            if quality_module
            else "Password quality module not observed",
            "Review effective PAM password controls."
        )

    except OSError:
        add_check(
            report,
            "AUTH-002",
            "UNKNOWN",
            "PAM configuration unavailable",
            "Verify password quality controls manually."
        )


def audit_linux():
    if platform.system() != "Linux":
        raise ValueError("Linux auditing requires Linux.")

    report = {
        "target": "local-linux-host",
        "scope": "Local read-only security audit",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": []
    }

    check_permissions(report)
    check_kernel(report)
    check_ssh(report)
    check_firewall(report)
    check_password_policy(report)

    return report


def display_linux(report):
    print("\n======= LINUX SECURITY AUDIT =======")
    print("Target:", report["target"])

    for check in report["checks"]:
        print(f'\n[{check["status"]}] {check["id"]}')
        print("Evidence:", check["evidence"])
        print("Recommendation:", check["recommendation"])

    print("\n======= AUDIT SUMMARY =======")

    for status in ["PASS", "REVIEW", "INFO", "UNKNOWN"]:
        count = sum(
            check["status"] == status
            for check in report["checks"]
        )

        print(f"{status}: {count}")

    print("\n[+] Linux security audit completed.")
