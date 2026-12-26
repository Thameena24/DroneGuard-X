
import sys
import sqlite3
import math
import hashlib
from pathlib import Path


# ==========================================================
# PORTABLE APPLICATION PATHS
# ==========================================================

if getattr(sys, "frozen", False):
    # Running as a packaged Windows application.
    PROJECT_ROOT = Path(sys.executable).resolve().parent
else:
    # Running from the Python source project.
    PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = PROJECT_ROOT / "data"
EVIDENCE_DIR = PROJECT_ROOT / "evidence"
REPORTS_DIR = PROJECT_ROOT / "reports"

DB_PATH = DATA_DIR / "droneguard.db"


class DatabaseManager:

    def __init__(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self):
        connection = sqlite3.connect(DB_PATH, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def initialize(self):

        with self.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS cases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_name TEXT NOT NULL,
                    description TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    status TEXT DEFAULT 'Open'
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS evidence_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    file_size INTEGER,
                    evidence_type TEXT,
                    acquired_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(case_id) REFERENCES cases(id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS analysis_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER,
                    analysis_type TEXT,
                    status TEXT DEFAULT 'Pending',
                    findings_count INTEGER DEFAULT 0,
                    started_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    completed_at TEXT,
                    FOREIGN KEY(case_id) REFERENCES cases(id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id INTEGER,
                    analysis_id INTEGER,
                    category TEXT,
                    severity TEXT,
                    confidence TEXT,
                    description TEXT,
                    evidence_reference TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(case_id) REFERENCES cases(id),
                    FOREIGN KEY(analysis_id) REFERENCES analysis_runs(id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    details TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS flight_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    file_size INTEGER,
                    source_format TEXT,
                    record_count INTEGER DEFAULT 0,
                    distance_m REAL DEFAULT 0,
                    duration_s REAL DEFAULT 0,
                    max_altitude_m REAL,
                    max_speed_m_s REAL,
                    gps_records INTEGER DEFAULT 0,
                    imported_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS flight_telemetry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    flight_id INTEGER NOT NULL,
                    timestamp_s REAL,
                    latitude REAL,
                    longitude REAL,
                    altitude_m REAL,
                    speed_m_s REAL,
                    battery_voltage_v REAL,
                    FOREIGN KEY(flight_id)
                        REFERENCES flight_logs(id)
                        ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS chain_of_custody (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT,
                    previous_hash TEXT,
                    event_hash TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(evidence_id)
                        REFERENCES evidence_items(id)
                        ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_custody_evidence
                ON chain_of_custody(evidence_id, id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_evidence_hash
                ON evidence_items(file_hash)
            """)

            conn.commit()

    @staticmethod
    def clean_number(value):

        if value is None:
            return None

        try:
            number = float(value)
            return number if math.isfinite(number) else None
        except (TypeError, ValueError):
            return None

    # ==================================================
    # HASHING
    # ==================================================

    @staticmethod
    def calculate_file_hash(file_path):

        path = Path(file_path)

        if not path.is_file():
            raise FileNotFoundError(
                f"Evidence file not found: {path}"
            )

        digest = hashlib.sha256()

        with path.open("rb") as file:
            for chunk in iter(
                lambda: file.read(1024 * 1024), b""
            ):
                digest.update(chunk)

        return digest.hexdigest()

    # ==================================================
    # FLIGHT DATA
    # ==================================================

    def save_flight(
        self,
        file_name,
        file_path,
        file_hash,
        file_size,
        source_format,
        statistics,
        telemetry
    ):

        with self.connect() as conn:

            cursor = conn.execute("""
                INSERT INTO flight_logs (
                    file_name, file_path, file_hash, file_size,
                    source_format, record_count, distance_m,
                    duration_s, max_altitude_m, max_speed_m_s,
                    gps_records
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                file_name,
                file_path,
                file_hash,
                file_size,
                source_format,
                statistics["records"],
                statistics["distance_m"],
                statistics["duration_s"],
                self.clean_number(statistics["max_altitude_m"]),
                self.clean_number(statistics["max_speed_m_s"]),
                statistics["gps_records"]
            ))

            flight_id = cursor.lastrowid

            columns = [
                "timestamp_s",
                "latitude",
                "longitude",
                "altitude_m",
                "speed_m_s",
                "battery_voltage_v"
            ]

            records = []

            for _, row in telemetry.iterrows():
                records.append((
                    flight_id,
                    *[
                        self.clean_number(row[column])
                        for column in columns
                    ]
                ))

            if records:
                conn.executemany("""
                    INSERT INTO flight_telemetry (
                        flight_id, timestamp_s, latitude,
                        longitude, altitude_m, speed_m_s,
                        battery_voltage_v
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, records)

            conn.execute("""
                INSERT INTO audit_events (action, details)
                VALUES (?, ?)
            """, (
                "FLIGHT_IMPORTED",
                f"Flight ID: {flight_id} | "
                f"File: {file_name} | SHA-256: {file_hash}"
            ))

            return flight_id

    def get_flights(self):

        with self.connect() as conn:
            rows = conn.execute("""
                SELECT * FROM flight_logs
                ORDER BY id DESC
            """).fetchall()

            return [dict(row) for row in rows]

    def get_flight_telemetry(self, flight_id):

        with self.connect() as conn:
            rows = conn.execute("""
                SELECT * FROM flight_telemetry
                WHERE flight_id = ?
                ORDER BY timestamp_s ASC
            """, (flight_id,)).fetchall()

            return [dict(row) for row in rows]

    # ==================================================
    # EVIDENCE REGISTRATION
    # ==================================================

    def register_evidence(
        self,
        file_name,
        file_path,
        file_hash,
        file_size,
        evidence_type="FILE"
    ):

        with self.connect() as conn:

            existing = conn.execute("""
                SELECT id FROM evidence_items
                WHERE file_hash = ?
            """, (file_hash,)).fetchone()

            if existing:

                evidence_id = existing["id"]

                self._append_custody(
                    conn,
                    evidence_id,
                    "DUPLICATE_DETECTED",
                    f"Matching SHA-256 already registered: {file_name}"
                )

                return evidence_id

            cursor = conn.execute("""
                INSERT INTO evidence_items (
                    file_name,
                    file_path,
                    file_hash,
                    file_size,
                    evidence_type
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                file_name,
                file_path,
                file_hash,
                file_size,
                evidence_type
            ))

            evidence_id = cursor.lastrowid

            self._append_custody(
                conn,
                evidence_id,
                "EVIDENCE_ACQUIRED",
                f"Evidence registered: {file_name}"
            )

            conn.execute("""
                INSERT INTO audit_events (action, details)
                VALUES (?, ?)
            """, (
                "EVIDENCE_REGISTERED",
                f"Evidence ID: {evidence_id} | {file_name}"
            ))

            return evidence_id

    def get_evidence(self, evidence_id=None):

        with self.connect() as conn:

            if evidence_id is not None:

                row = conn.execute("""
                    SELECT * FROM evidence_items
                    WHERE id = ?
                """, (evidence_id,)).fetchone()

                return dict(row) if row else None

            rows = conn.execute("""
                SELECT * FROM evidence_items
                ORDER BY id DESC
            """).fetchall()

            return [dict(row) for row in rows]

    # ==================================================
    # CHAIN OF CUSTODY
    # ==================================================

    @staticmethod
    def _append_custody(
        conn,
        evidence_id,
        action,
        details=""
    ):

        previous = conn.execute("""
            SELECT event_hash
            FROM chain_of_custody
            WHERE evidence_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (evidence_id,)).fetchone()

        previous_hash = (
            previous["event_hash"] if previous else "GENESIS"
        )

        timestamp = conn.execute(
            "SELECT CURRENT_TIMESTAMP"
        ).fetchone()[0]

        payload = (
            f"{evidence_id}|{action}|{details}|"
            f"{timestamp}|{previous_hash}"
        )

        event_hash = hashlib.sha256(
            payload.encode("utf-8")
        ).hexdigest()

        conn.execute("""
            INSERT INTO chain_of_custody (
                evidence_id,
                action,
                details,
                previous_hash,
                event_hash,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            evidence_id,
            action,
            details,
            previous_hash,
            event_hash,
            timestamp
        ))

    def record_custody_event(
        self,
        evidence_id,
        action,
        details=""
    ):

        with self.connect() as conn:

            exists = conn.execute("""
                SELECT id FROM evidence_items WHERE id = ?
            """, (evidence_id,)).fetchone()

            if not exists:
                raise ValueError("Evidence record does not exist.")

            self._append_custody(
                conn,
                evidence_id,
                action,
                details
            )

            conn.execute("""
                INSERT INTO audit_events (action, details)
                VALUES (?, ?)
            """, (
                action,
                f"Evidence ID: {evidence_id} | {details}"
            ))

    def get_custody_events(self, evidence_id):

        with self.connect() as conn:
            rows = conn.execute("""
                SELECT * FROM chain_of_custody
                WHERE evidence_id = ?
                ORDER BY id DESC
            """, (evidence_id,)).fetchall()

            return [dict(row) for row in rows]

    # ==================================================
    # FILE INTEGRITY VERIFICATION
    # ==================================================

    def verify_evidence(self, evidence_id):

        evidence = self.get_evidence(evidence_id)

        if not evidence:
            raise ValueError(
                f"Evidence ID {evidence_id} was not found."
            )

        stored_hash = evidence["file_hash"]
        file_path = evidence["file_path"]

        try:
            current_hash = self.calculate_file_hash(file_path)
            valid = current_hash.lower() == stored_hash.lower()

            if valid:
                message = (
                    "Evidence integrity verified. "
                    "The current SHA-256 matches the registered hash."
                )
                action = "INTEGRITY_VERIFIED"
            else:
                message = (
                    "Integrity check failed. The file may have "
                    "been modified since registration."
                )
                action = "INTEGRITY_CHECK_FAILED"

        except Exception as error:
            current_hash = None
            valid = False
            message = f"Unable to verify evidence file: {error}"
            action = "INTEGRITY_CHECK_FAILED"

        details = (
            f"{message} | "
            f"Registered SHA-256: {stored_hash} | "
            f"Current SHA-256: {current_hash or 'Unavailable'}"
        )

        self.record_custody_event(
            evidence_id,
            action,
            details
        )

        return {
            "valid": valid,
            "message": message,
            "stored_hash": stored_hash,
            "current_hash": current_hash
        }

    # ==================================================
    # CUSTODY CHAIN VERIFICATION
    # ==================================================

    def verify_custody_chain(self, evidence_id):

        evidence = self.get_evidence(evidence_id)

        if not evidence:
            raise ValueError(
                f"Evidence ID {evidence_id} was not found."
            )

        with self.connect() as conn:

            rows = conn.execute("""
                SELECT *
                FROM chain_of_custody
                WHERE evidence_id = ?
                ORDER BY id ASC
            """, (evidence_id,)).fetchall()

            events = [dict(row) for row in rows]

        if not events:
            return {
                "valid": False,
                "event_count": 0,
                "message": "No custody events exist for this evidence."
            }

        expected_previous_hash = "GENESIS"

        for event in events:

            actual_previous_hash = (
                event["previous_hash"] or "GENESIS"
            )

            if actual_previous_hash != expected_previous_hash:
                return {
                    "valid": False,
                    "event_count": len(events),
                    "failed_event_id": event["id"],
                    "message": (
                        f"Custody chain link mismatch at event "
                        f"#{event['id']}."
                    )
                }

            payload = (
                f"{event['evidence_id']}|"
                f"{event['action']}|"
                f"{event['details'] or ''}|"
                f"{event['created_at']}|"
                f"{actual_previous_hash}"
            )

            calculated_hash = hashlib.sha256(
                payload.encode("utf-8")
            ).hexdigest()

            if calculated_hash != event["event_hash"]:
                return {
                    "valid": False,
                    "event_count": len(events),
                    "failed_event_id": event["id"],
                    "message": (
                        f"Event hash verification failed at "
                        f"event #{event['id']}. "
                        f"The event data may have been modified."
                    )
                }

            expected_previous_hash = event["event_hash"]

        return {
            "valid": True,
            "event_count": len(events),
            "message": (
                "All custody events passed hash and link verification."
            )
        }

    # ==================================================
    # DASHBOARD
    # ==================================================

    def get_dashboard_stats(self):

        with self.connect() as conn:

            cases = conn.execute(
                "SELECT COUNT(*) FROM cases"
            ).fetchone()[0]

            evidence = conn.execute(
                "SELECT COUNT(*) FROM evidence_items"
            ).fetchone()[0]

            findings = conn.execute(
                "SELECT COUNT(*) FROM findings"
            ).fetchone()[0]

            analyses = conn.execute(
                "SELECT COUNT(*) FROM analysis_runs"
            ).fetchone()[0]

            flights = conn.execute(
                "SELECT COUNT(*) FROM flight_logs"
            ).fetchone()[0]

        return {
            "cases": cases,
            "evidence": evidence,
            "findings": findings,
            "analyses": analyses,
            "flights": flights
        }

    def log_event(self, action, details=""):

        with self.connect() as conn:
            conn.execute("""
                INSERT INTO audit_events (action, details)
                VALUES (?, ?)
            """, (action, details))

    def get_audit_events(self):

        with self.connect() as conn:
            rows = conn.execute("""
                SELECT * FROM audit_events
                ORDER BY id DESC
            """).fetchall()

            return [dict(row) for row in rows]
