
import csv
import hashlib
import json
import math
import re

from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QFrame, QFileDialog,
    QMessageBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QTabWidget, QTextEdit
)


MAX_FILE_SIZE = 128 * 1024 * 1024
PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = PROJECT_ROOT / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


class FirmwareSecurityPage(QWidget):

    def __init__(self, db):
        super().__init__()

        self.db = db
        self.selected_scan_id = None
        self.current_findings = []
        self.current_metadata = {}

        self.initialize_tables()
        self.build_ui()
        self.refresh()

    # --------------------------------------------------
    # DATABASE
    # --------------------------------------------------

    def initialize_tables(self):

        connection = self.db.connect()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS firmware_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    file_type TEXT,
                    entropy REAL,
                    risk_score INTEGER DEFAULT 0,
                    risk_level TEXT DEFAULT 'LOW',
                    finding_count INTEGER DEFAULT 0,
                    scanned_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS firmware_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    evidence TEXT,
                    FOREIGN KEY(scan_id)
                        REFERENCES firmware_scans(id)
                        ON DELETE CASCADE
                )
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_firmware_scan_id
                ON firmware_findings(scan_id)
            """)

            connection.commit()

        finally:
            connection.close()

    def query(self, sql, params=(), fetch=False):

        connection = self.db.connect()

        try:
            cursor = connection.cursor()
            cursor.execute(sql, params)

            if fetch:
                return cursor.fetchall()

            connection.commit()
            return cursor.lastrowid

        finally:
            connection.close()

    # --------------------------------------------------
    # UI
    # --------------------------------------------------

    def build_ui(self):

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 26, 28, 28)
        root.setSpacing(16)

        header = QHBoxLayout()

        title_box = QVBoxLayout()

        title = QLabel("Firmware Security Intelligence")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Offline firmware inspection, static security analysis "
            "and vulnerability indicators."
        )
        subtitle.setObjectName("Subtitle")

        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        header.addLayout(title_box)
        header.addStretch()

        self.scan_button = QPushButton("SCAN FIRMWARE")
        self.scan_button.setObjectName("PrimaryButton")
        self.scan_button.clicked.connect(self.scan_firmware)

        refresh_button = QPushButton("REFRESH")
        refresh_button.setObjectName("SecondaryButton")
        refresh_button.clicked.connect(self.refresh)

        header.addWidget(self.scan_button)
        header.addWidget(refresh_button)

        root.addLayout(header)

        metrics = QGridLayout()
        metrics.setSpacing(12)

        self.metric_labels = {}

        for index, (key, label) in enumerate([
            ("scans", "Total Scans"),
            ("findings", "Total Findings"),
            ("high", "High / Critical"),
            ("latest", "Latest Risk")
        ]):

            card = QFrame()
            card.setObjectName("MetricCard")

            card_layout = QVBoxLayout(card)

            heading = QLabel(label.upper())
            heading.setObjectName("MetricTitle")

            value = QLabel("0")
            value.setObjectName("MetricValue")

            card_layout.addWidget(heading)
            card_layout.addWidget(value)

            self.metric_labels[key] = value
            metrics.addWidget(card, 0, index)

        root.addLayout(metrics)

        self.status_label = QLabel(
            "Ready for offline firmware analysis."
        )
        self.status_label.setObjectName("Subtitle")
        root.addWidget(self.status_label)

        self.tabs = QTabWidget()

        # Overview tab
        overview_tab = QWidget()
        overview_layout = QVBoxLayout(overview_tab)

        self.metadata_text = QTextEdit()
        self.metadata_text.setReadOnly(True)
        self.metadata_text.setPlaceholderText(
            "Select a firmware scan to inspect its metadata."
        )
        self.metadata_text.setMinimumHeight(190)

        overview_layout.addWidget(
            QLabel("FIRMWARE SCAN METADATA")
        )
        overview_layout.addWidget(self.metadata_text)

        self.tabs.addTab(overview_tab, "Scan Overview")

        # Findings tab
        findings_tab = QWidget()
        findings_layout = QVBoxLayout(findings_tab)

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels([
            "ID", "Severity", "Category",
            "Finding", "Description", "Evidence"
        ])

        self.configure_table(self.findings_table)
        findings_layout.addWidget(self.findings_table)

        self.tabs.addTab(findings_tab, "Security Findings")

        # History tab
        history_tab = QWidget()
        history_layout = QVBoxLayout(history_tab)

        history_actions = QHBoxLayout()

        delete_button = QPushButton("DELETE SELECTED SCAN")
        delete_button.setObjectName("SecondaryButton")
        delete_button.clicked.connect(self.delete_scan)

        history_actions.addWidget(delete_button)
        history_actions.addStretch()

        history_layout.addLayout(history_actions)

        self.history_table = QTableWidget(0, 8)
        self.history_table.setHorizontalHeaderLabels([
            "ID", "File Name", "Type", "Size",
            "Entropy", "Risk Score", "Risk Level", "Scanned At"
        ])

        self.configure_table(self.history_table)

        self.history_table.itemSelectionChanged.connect(
            self.load_selected_scan
        )

        history_layout.addWidget(self.history_table)

        self.tabs.addTab(history_tab, "Scan History")

        root.addWidget(self.tabs)

        export_row = QHBoxLayout()

        export_json = QPushButton("EXPORT JSON")
        export_json.setObjectName("SecondaryButton")
        export_json.clicked.connect(
            lambda: self.export_report("json")
        )

        export_csv = QPushButton("EXPORT CSV")
        export_csv.setObjectName("SecondaryButton")
        export_csv.clicked.connect(
            lambda: self.export_report("csv")
        )

        export_row.addWidget(export_json)
        export_row.addWidget(export_csv)
        export_row.addStretch()

        root.addLayout(export_row)

    def configure_table(self, table):

        table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )

        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        table.setSortingEnabled(True)
        table.setWordWrap(False)
        table.setMinimumHeight(260)

    # --------------------------------------------------
    # FILE ANALYSIS
    # --------------------------------------------------

    @staticmethod
    def calculate_hash(path):

        digest = hashlib.sha256()

        with open(path, "rb") as file:
            for chunk in iter(
                lambda: file.read(1024 * 1024), b""
            ):
                digest.update(chunk)

        return digest.hexdigest()

    @staticmethod
    def calculate_entropy(data):

        if not data:
            return 0.0

        frequencies = [
            data.count(bytes([value])) / len(data)
            for value in range(256)
        ]

        return -sum(
            probability * math.log2(probability)
            for probability in frequencies
            if probability > 0
        )

    @staticmethod
    def identify_file_type(data, suffix):

        if data.startswith(b"\x7fELF"):
            return "ELF Executable"

        if data.startswith(b"MZ"):
            return "Windows PE Executable"

        if data.startswith(b"\x1f\x8b"):
            return "GZIP Archive"

        if data.startswith(b"PK\x03\x04"):
            return "ZIP Archive"

        if data.startswith(b"\xfd7zXZ"):
            return "XZ Archive"

        if data.startswith(b"\x28\xb5\x2f\xfd"):
            return "Zstandard Archive"

        if data.startswith(b"UBI#"):
            return "UBI Firmware Image"

        if data.startswith(b"hsqs"):
            return "SquashFS Image"

        if data.startswith(b"ANDROID!"):
            return "Android Boot Image"

        if suffix.lower() in [
            ".bin", ".img", ".fw", ".rom", ".hex"
        ]:
            return "Binary Firmware Image"

        if suffix.lower() in [".conf", ".cfg", ".ini", ".txt"]:
            return "Configuration / Text File"

        return "Unknown / Raw Binary"

    @staticmethod
    def extract_strings(data, minimum=5):

        results = []

        for match in re.finditer(
            rb"[\x20-\x7e]{%d,}" % minimum,
            data
        ):
            try:
                results.append(
                    match.group().decode("ascii", errors="ignore")
                )
            except Exception:
                continue

        return results[:50000]

    # --------------------------------------------------
    # DETECTION ENGINE
    # --------------------------------------------------

    def analyze_strings(self, strings):

        findings = []

        rules = [
            (
                "HIGH", "Remote Access",
                "Telnet Service Reference",
                r"\btelnet\b",
                "Firmware contains a Telnet service reference.",
                "Telnet-related string"
            ),
            (
                "MEDIUM", "Network Service",
                "FTP Service Reference",
                r"\bftp\b",
                "Firmware contains an FTP service reference.",
                "FTP-related string"
            ),
            (
                "HIGH", "Authentication",
                "Root SSH Access Reference",
                r"PermitRootLogin\s+yes",
                "Configuration appears to permit root SSH login.",
                "PermitRootLogin yes"
            ),
            (
                "MEDIUM", "Authentication",
                "Password Authentication Enabled",
                r"PasswordAuthentication\s+yes",
                "SSH password authentication appears enabled.",
                "PasswordAuthentication yes"
            ),
            (
                "MEDIUM", "Debug Configuration",
                "Debug Mode Reference",
                r"\b(debug_mode|enable_debug|debug=true)\b",
                "A debug configuration reference was found.",
                "Debug configuration string"
            ),
            (
                "HIGH", "Transport Security",
                "TLS Verification Disabled",
                r"(verify\s*=\s*False|CERT_NONE|ssl_verify\s*=\s*0)",
                "A setting may disable TLS certificate verification.",
                "TLS verification configuration"
            ),
            (
                "CRITICAL", "Cryptographic Material",
                "Private Key Marker",
                r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
                "A private-key marker was found in the firmware.",
                "Private key header"
            ),
            (
                "HIGH", "Credential Exposure",
                "Hardcoded Password Assignment",
                r"(password|passwd)\s*[:=]\s*['\"][^'\"]{3,}['\"]",
                "A possible hardcoded password assignment was found.",
                "Password assignment pattern"
            ),
            (
                "HIGH", "Credential Exposure",
                "API Key Assignment",
                r"(api[_-]?key|access[_-]?token)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
                "A possible embedded API key or access token was found.",
                "API key assignment pattern"
            ),
            (
                "MEDIUM", "Network Security",
                "Unencrypted HTTP Endpoint",
                r"http://[a-zA-Z0-9._:/?=&%-]+",
                "An unencrypted HTTP endpoint was found.",
                "HTTP URL"
            ),
            (
                "HIGH", "Credential Exposure",
                "Default Credential Pair",
                r"(admin\s*[:/]\s*admin|root\s*[:/]\s*root|admin\s*[:/]\s*password)",
                "A possible default credential pair was found.",
                "Default credential pattern"
            )
        ]

        for severity, category, title, pattern, description, evidence in rules:

            matched = []

            for value in strings:
                if re.search(pattern, value, re.IGNORECASE):
                    matched.append(value[:250])

                if len(matched) >= 3:
                    break

            if matched:
                findings.append({
                    "severity": severity,
                    "category": category,
                    "title": title,
                    "description": description,
                    "evidence": " | ".join(matched)
                })

        return findings

    def analyze_configuration(self, strings):

        findings = []

        combined = "\n".join(strings).lower()

        config_rules = [
            (
                "HIGH",
                "Authentication",
                "Authentication Disabled",
                [
                    "authentication=disabled",
                    "auth_enabled=false",
                    "disable_auth=true"
                ],
                "Configuration contains a possible disabled-authentication setting."
            ),
            (
                "MEDIUM",
                "Logging",
                "Audit Logging Disabled",
                [
                    "audit_log=false",
                    "logging_enabled=false",
                    "disable_logging=true"
                ],
                "Configuration contains a possible disabled-logging setting."
            ),
            (
                "HIGH",
                "Flight Safety",
                "Flight Safety Checks Disabled",
                [
                    "safety_checks=false",
                    "failsafe_enabled=false",
                    "disable_failsafe=true"
                ],
                "Configuration contains a possible disabled flight-safety setting."
            ),
            (
                "HIGH",
                "MAVLink Security",
                "MAVLink Authentication Reference",
                [
                    "mavlink_auth=false",
                    "signing_required=false",
                    "message_signing=disabled"
                ],
                "Configuration may disable MAVLink message authentication or signing."
            )
        ]

        for severity, category, title, patterns, description in config_rules:

            matched = [
                pattern for pattern in patterns
                if pattern in combined
            ]

            if matched:
                findings.append({
                    "severity": severity,
                    "category": category,
                    "title": title,
                    "description": description,
                    "evidence": ", ".join(matched)
                })

        return findings

    def calculate_risk(self, findings, entropy):

        weights = {
            "CRITICAL": 25,
            "HIGH": 12,
            "MEDIUM": 6,
            "LOW": 2
        }

        score = sum(
            weights.get(item["severity"], 0)
            for item in findings
        )

        if entropy >= 7.7:
            findings.append({
                "severity": "MEDIUM",
                "category": "Binary Analysis",
                "title": "High File Entropy",
                "description": (
                    "High entropy may indicate compression, encryption "
                    "or packed content. It is not proof of malicious activity."
                ),
                "evidence": f"Entropy: {entropy:.4f} bits per byte"
            })
            score += 6

        score = min(100, score)

        if score >= 70:
            level = "CRITICAL"
        elif score >= 40:
            level = "HIGH"
        elif score >= 15:
            level = "MODERATE"
        else:
            level = "LOW"

        return score, level

    # --------------------------------------------------
    # SCAN
    # --------------------------------------------------

    def scan_firmware(self):

        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Firmware or Configuration File",
            "",
            "Firmware Files (*.bin *.img *.fw *.rom *.hex "
            "*.elf *.conf *.cfg *.ini *.txt *.zip);;"
            "All Files (*.*)"
        )

        if not path:
            return

        file_path = Path(path)

        if not file_path.is_file():
            QMessageBox.warning(
                self, "Invalid File", "Selected file does not exist."
            )
            return

        file_size = file_path.stat().st_size

        if file_size == 0:
            QMessageBox.warning(
                self, "Empty File", "The selected file is empty."
            )
            return

        if file_size > MAX_FILE_SIZE:
            QMessageBox.warning(
                self,
                "File Too Large",
                "Maximum supported file size is 128 MB."
            )
            return

        self.scan_button.setEnabled(False)
        self.status_label.setText("Analyzing firmware...")
        QApplication.processEvents()

        try:

            data = file_path.read_bytes()

            file_hash = hashlib.sha256(data).hexdigest()
            entropy = self.calculate_entropy(data)
            file_type = self.identify_file_type(
                data, file_path.suffix
            )

            strings = self.extract_strings(data)

            findings = self.analyze_strings(strings)
            findings.extend(
                self.analyze_configuration(strings)
            )

            risk_score, risk_level = self.calculate_risk(
                findings, entropy
            )

            scanned_at = datetime.now().isoformat(
                timespec="seconds"
            )

            connection = self.db.connect()

            try:
                cursor = connection.cursor()

                cursor.execute("""
                    INSERT INTO firmware_scans (
                        file_name, file_path, file_hash,
                        file_size, file_type, entropy,
                        risk_score, risk_level,
                        finding_count, scanned_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    file_path.name,
                    str(file_path.resolve()),
                    file_hash,
                    file_size,
                    file_type,
                    entropy,
                    risk_score,
                    risk_level,
                    len(findings),
                    scanned_at
                ))

                scan_id = cursor.lastrowid

                for item in findings:
                    cursor.execute("""
                        INSERT INTO firmware_findings (
                            scan_id, severity, category,
                            title, description, evidence
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        scan_id,
                        item["severity"],
                        item["category"],
                        item["title"],
                        item["description"],
                        item["evidence"]
                    ))

                connection.commit()

            finally:
                connection.close()

            self.selected_scan_id = scan_id
            self.current_findings = findings

            self.current_metadata = {
                "scan_id": scan_id,
                "file_name": file_path.name,
                "file_path": str(file_path.resolve()),
                "file_size": file_size,
                "file_type": file_type,
                "sha256": file_hash,
                "entropy": round(entropy, 4),
                "risk_score": risk_score,
                "risk_level": risk_level,
                "finding_count": len(findings),
                "scanned_at": scanned_at,
                "strings_extracted": len(strings)
            }

            self.display_metadata(self.current_metadata)
            self.display_findings(findings)
            self.refresh()

            self.status_label.setText(
                f"Scan complete: {file_path.name} | "
                f"Risk: {risk_level} | Findings: {len(findings)}"
            )

            self.tabs.setCurrentIndex(0)

            try:
                self.db.log_event(
                    "FIRMWARE_SCAN_COMPLETED",
                    f"Scan ID {scan_id}: {file_path.name}"
                )
            except Exception:
                pass

            QMessageBox.information(
                self,
                "Firmware Scan Complete",
                f"File: {file_path.name}\n"
                f"Type: {file_type}\n"
                f"Risk Score: {risk_score}/100\n"
                f"Risk Level: {risk_level}\n"
                f"Findings: {len(findings)}\n\n"
                f"SHA-256:\n{file_hash}"
            )

        except Exception as error:

            self.status_label.setText("Firmware scan failed.")

            QMessageBox.critical(
                self, "Firmware Scan Error", str(error)
            )

        finally:
            self.scan_button.setEnabled(True)

    # --------------------------------------------------
    # DISPLAY
    # --------------------------------------------------

    def display_metadata(self, metadata):

        lines = [
            f"Scan ID: {metadata.get('scan_id')}",
            f"File Name: {metadata.get('file_name')}",
            f"File Path: {metadata.get('file_path')}",
            f"File Type: {metadata.get('file_type')}",
            f"File Size: {metadata.get('file_size')} bytes",
            f"SHA-256: {metadata.get('sha256')}",
            f"Entropy: {metadata.get('entropy')}",
            f"Risk Score: {metadata.get('risk_score')}/100",
            f"Risk Level: {metadata.get('risk_level')}",
            f"Findings: {metadata.get('finding_count')}",
            f"Extracted Strings: {metadata.get('strings_extracted')}",
            f"Scanned At: {metadata.get('scanned_at')}",
            "",
            "Analysis is static and offline. Indicators require analyst verification."
        ]

        self.metadata_text.setPlainText("\n".join(lines))

    def display_findings(self, findings):

        self.findings_table.setSortingEnabled(False)
        self.findings_table.setRowCount(0)

        for index, finding in enumerate(findings):

            self.findings_table.insertRow(index)

            values = [
                index + 1,
                finding.get("severity"),
                finding.get("category"),
                finding.get("title"),
                finding.get("description"),
                finding.get("evidence")
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value or ""))
                item.setToolTip(str(value or ""))

                self.findings_table.setItem(
                    index, column, item
                )

        self.findings_table.setSortingEnabled(True)

    # --------------------------------------------------
    # HISTORY
    # --------------------------------------------------

    def refresh(self):

        scans = self.query("""
            SELECT id, file_name, file_type, file_size,
                   entropy, risk_score, risk_level, scanned_at
            FROM firmware_scans
            ORDER BY id DESC
        """, fetch=True)

        findings = self.query("""
            SELECT COUNT(*) FROM firmware_findings
        """, fetch=True)[0][0]

        high = self.query("""
            SELECT COUNT(*) FROM firmware_scans
            WHERE risk_level IN ('HIGH', 'CRITICAL')
        """, fetch=True)[0][0]

        self.metric_labels["scans"].setText(str(len(scans)))
        self.metric_labels["findings"].setText(str(findings))
        self.metric_labels["high"].setText(str(high))

        latest = scans[0][6] if scans else "N/A"
        self.metric_labels["latest"].setText(str(latest))

        self.history_table.setSortingEnabled(False)
        self.history_table.setRowCount(0)

        for row_index, record in enumerate(scans):

            self.history_table.insertRow(row_index)

            for column, value in enumerate(record):

                if column == 4 and value is not None:
                    value = f"{float(value):.4f}"

                item = QTableWidgetItem(str(value or ""))

                if column == 0:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        record[0]
                    )

                self.history_table.setItem(
                    row_index, column, item
                )

        self.history_table.setSortingEnabled(True)

    def load_selected_scan(self):

        row = self.history_table.currentRow()

        if row < 0:
            return

        item = self.history_table.item(row, 0)

        if item is None:
            return

        try:
            scan_id = int(
                item.data(Qt.ItemDataRole.UserRole)
                or item.text()
            )

            records = self.query("""
                SELECT id, file_name, file_path, file_hash,
                       file_size, file_type, entropy,
                       risk_score, risk_level,
                       finding_count, scanned_at
                FROM firmware_scans
                WHERE id = ?
            """, (scan_id,), fetch=True)

            if not records:
                return

            record = records[0]

            findings = self.query("""
                SELECT id, severity, category, title,
                       description, evidence
                FROM firmware_findings
                WHERE scan_id = ?
                ORDER BY id
            """, (scan_id,), fetch=True)

            metadata = {
                "scan_id": record[0],
                "file_name": record[1],
                "file_path": record[2],
                "sha256": record[3],
                "file_size": record[4],
                "file_type": record[5],
                "entropy": record[6],
                "risk_score": record[7],
                "risk_level": record[8],
                "finding_count": record[9],
                "scanned_at": record[10]
            }

            self.selected_scan_id = scan_id
            self.current_metadata = metadata

            self.current_findings = [
                {
                    "severity": value[1],
                    "category": value[2],
                    "title": value[3],
                    "description": value[4],
                    "evidence": value[5]
                }
                for value in findings
            ]

            self.display_metadata(metadata)
            self.display_findings(self.current_findings)

        except Exception as error:

            QMessageBox.warning(
                self, "Scan History Error", str(error)
            )

    def delete_scan(self):

        row = self.history_table.currentRow()

        if row < 0:
            QMessageBox.warning(
                self, "Select Scan", "Select a scan first."
            )
            return

        item = self.history_table.item(row, 0)

        scan_id = int(
            item.data(Qt.ItemDataRole.UserRole) or item.text()
        )

        confirm = QMessageBox.question(
            self,
            "Delete Scan",
            f"Delete scan #{scan_id} and its findings?"
        )

        if confirm != QMessageBox.StandardButton.Yes:
            return

        connection = self.db.connect()

        try:
            cursor = connection.cursor()

            cursor.execute(
                "DELETE FROM firmware_findings WHERE scan_id = ?",
                (scan_id,)
            )

            cursor.execute(
                "DELETE FROM firmware_scans WHERE id = ?",
                (scan_id,)
            )

            connection.commit()

        finally:
            connection.close()

        if self.selected_scan_id == scan_id:
            self.selected_scan_id = None
            self.current_findings = []
            self.current_metadata = {}
            self.metadata_text.clear()
            self.findings_table.setRowCount(0)

        self.refresh()

    # --------------------------------------------------
    # EXPORT
    # --------------------------------------------------

    def export_report(self, file_format):

        if not self.selected_scan_id:
            QMessageBox.warning(
                self,
                "No Scan Selected",
                "Select a firmware scan from Scan History first."
            )
            return

        default_name = (
            REPORTS_DIR /
            f"firmware_scan_{self.selected_scan_id}.{file_format}"
        )

        filters = (
            "JSON Files (*.json)"
            if file_format == "json"
            else "CSV Files (*.csv)"
        )

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Firmware Security Report",
            str(default_name),
            filters
        )

        if not path:
            return

        try:

            if file_format == "json":

                output = {
                    "report_type": "DroneGuard X Firmware Security",
                    "generated_at": datetime.now().isoformat(),
                    "scan": self.current_metadata,
                    "findings": self.current_findings,
                    "limitations": (
                        "Static offline analysis. Findings are indicators "
                        "and require manual validation."
                    )
                }

                if not path.lower().endswith(".json"):
                    path += ".json"

                with open(path, "w", encoding="utf-8") as file:
                    json.dump(output, file, indent=4)

            else:

                if not path.lower().endswith(".csv"):
                    path += ".csv"

                with open(
                    path, "w", newline="", encoding="utf-8"
                ) as file:

                    writer = csv.writer(file)

                    writer.writerow([
                        "Scan ID", "File Name", "SHA-256",
                        "Risk Score", "Risk Level",
                        "Severity", "Category", "Finding",
                        "Description", "Evidence"
                    ])

                    for finding in self.current_findings:

                        writer.writerow([
                            self.current_metadata.get("scan_id"),
                            self.current_metadata.get("file_name"),
                            self.current_metadata.get("sha256"),
                            self.current_metadata.get("risk_score"),
                            self.current_metadata.get("risk_level"),
                            finding.get("severity"),
                            finding.get("category"),
                            finding.get("title"),
                            finding.get("description"),
                            finding.get("evidence")
                        ])

            QMessageBox.information(
                self,
                "Export Complete",
                f"Report saved successfully:\n{path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self, "Export Error", str(error)
            )
