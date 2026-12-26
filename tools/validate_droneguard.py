
import ast
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "droneguard.db"

REQUIRED_FILES = [
    "main.py",
    "app/database.py",
    "app/ui/main_window.py",
    "app/ui/network_security_page.py",
    "app/ui/threat_intelligence_page.py",
    "app/ui/firmware_security_page.py",
    "app/ui/advanced_forensics_page.py",
    "app/ui/security_operations_dashboard.py",
]

REQUIRED_TABLES = [
    "cases",
    "evidence_items",
    "analysis_runs",
    "findings",
    "audit_events",
    "flight_logs",
    "flight_telemetry",
    "chain_of_custody",
    "threat_indicators",
    "security_incidents",
    "incident_timeline",
    "incident_indicators",
    "threat_correlations",
    "threat_detection_events",
    "incident_evidence_links",
]

passed = 0
warnings = 0
failed = 0


def report(status, message):
    global passed, warnings, failed

    if status == "PASS":
        passed += 1
        symbol = "[PASS]"
    elif status == "WARN":
        warnings += 1
        symbol = "[WARN]"
    else:
        failed += 1
        symbol = "[FAIL]"

    print(f"{symbol} {message}")


def check_project_files():
    print("\n1. PROJECT FILE CHECK")

    for relative in REQUIRED_FILES:
        path = ROOT / relative

        if path.is_file():
            report("PASS", f"Found {relative}")
        else:
            report("FAIL", f"Missing {relative}")


def check_python_syntax():
    print("\n2. PYTHON SYNTAX CHECK")

    excluded = {"venv", ".venv", "__pycache__", ".git"}

    files = [
        path for path in ROOT.rglob("*.py")
        if not any(part in excluded for part in path.parts)
    ]

    if not files:
        report("FAIL", "No Python files found")
        return

    for path in files:
        try:
            source = path.read_text(encoding="utf-8-sig")
            ast.parse(source, filename=str(path))
            report("PASS", f"Syntax OK: {path.relative_to(ROOT)}")
        except Exception as error:
            report(
                "FAIL",
                f"Syntax error in {path.relative_to(ROOT)}: {error}"
            )


def check_database():
    print("\n3. DATABASE VALIDATION")

    if not DB_PATH.is_file():
        report("FAIL", f"Database not found: {DB_PATH}")
        return

    try:
        connection = sqlite3.connect(
            f"file:{DB_PATH.as_posix()}?mode=ro",
            uri=True,
            timeout=10
        )

        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        if integrity == "ok":
            report("PASS", "SQLite integrity check passed")
        else:
            report("FAIL", f"Database integrity: {integrity}")

        tables = {
            row[0] for row in connection.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type='table'
                """
            )
        }

        for table in REQUIRED_TABLES:
            if table in tables:
                report("PASS", f"Database table found: {table}")
            else:
                report("WARN", f"Table not found: {table}")

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if foreign_key_errors:
            report(
                "FAIL",
                f"Foreign key violations: {len(foreign_key_errors)}"
            )
            for error in foreign_key_errors[:5]:
                print("       ", error)
        else:
            report("PASS", "Foreign key check passed")

        for table in [
            "flight_logs",
            "flight_telemetry",
            "evidence_items",
            "security_incidents",
        ]:
            if table in tables:
                count = connection.execute(
                    f'SELECT COUNT(*) FROM "{table}"'
                ).fetchone()[0]

                report("PASS", f"{table}: {count} records")

        connection.close()

    except Exception as error:
        report("FAIL", f"Database validation error: {error}")


def check_dependencies():
    print("\n4. DEPENDENCY CHECK")

    packages = [
        ("PySide6", "PySide6"),
        ("SQLite", "sqlite3"),
        ("CSV", "csv"),
        ("JSON", "json"),
    ]

    for label, module in packages:
        try:
            __import__(module)
            report("PASS", f"{label} available")
        except ImportError:
            report("FAIL", f"{label} unavailable")

    optional = [
        ("pymavlink", "pymavlink"),
        ("scapy", "scapy"),
    ]

    for label, module in optional:
        try:
            __import__(module)
            report("PASS", f"Optional dependency available: {label}")
        except ImportError:
            report("WARN", f"Optional dependency not installed: {label}")


def check_project_directories():
    print("\n5. PROJECT DIRECTORY CHECK")

    directories = [
        "app",
        "app/ui",
        "data",
        "evidence",
        "reports",
    ]

    for relative in directories:
        path = ROOT / relative

        if path.is_dir():
            report("PASS", f"Directory available: {relative}")
        else:
            report("WARN", f"Directory missing: {relative}")


def main():
    print("=" * 60)
    print("       DRONEGUARD X - SYSTEM VALIDATION")
    print("=" * 60)
    print(f"Project: {ROOT}")

    check_project_files()
    check_python_syntax()
    check_database()
    check_dependencies()
    check_project_directories()

    print("\n" + "=" * 60)
    print("                 VALIDATION SUMMARY")
    print("=" * 60)
    print(f"Passed   : {passed}")
    print(f"Warnings : {warnings}")
    print(f"Failed   : {failed}")

    if failed == 0:
        print("\nRESULT: BASIC VALIDATION PASSED")
        print("Continue with manual application and feature testing.")
    else:
        print("\nRESULT: ISSUES FOUND - REVIEW FAILED CHECKS")

    print("=" * 60)


if __name__ == "__main__":
    main()
