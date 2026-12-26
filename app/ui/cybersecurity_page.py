
import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QGridLayout, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox, QTabWidget, QFileDialog,
    QInputDialog, QApplication
)

from app.forensics.advanced_forensics import analyze_telemetry


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
GEOFENCE_FILE = DATA_DIR / "geofences.json"
REPORTS_DIR = PROJECT_ROOT / "reports"


class CybersecurityPage(QWidget):

    def __init__(self, db):
        super().__init__()

        self.db = db
        self.metric_labels = {}
        self.findings = []
        self.timeline = []
        self.flight_assessments = []
        self.geofences = []
        self.assessment_running = False

        self.load_geofences()
        self.build_ui()

        self.run_assessment()

    # ---------------------------------------------------------
    # USER INTERFACE
    # ---------------------------------------------------------

    def build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 22, 25, 22)
        layout.setSpacing(14)

        title = QLabel("Advanced Cybersecurity & Flight Forensics")
        title.setObjectName("PageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "Integrated telemetry investigation, GPS indicators, "
            "flight risk assessment and evidence integrity monitoring."
        )
        subtitle.setObjectName("Subtitle")
        layout.addWidget(subtitle)

        metrics = QGridLayout()
        metrics.setSpacing(10)

        cards = [
            ("FLIGHTS CHECKED", "flights"),
            ("EVIDENCE CHECKED", "evidence"),
            ("TOTAL FINDINGS", "issues"),
            ("INTEGRITY FAILURES", "failures"),
            ("HIGH-RISK FLIGHTS", "high_risk"),
            ("AVERAGE RISK SCORE", "risk"),
        ]

        for index, (heading, key) in enumerate(cards):
            card = QFrame()
            card.setObjectName("MetricCard")

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(14, 12, 14, 12)

            label = QLabel(heading)
            label.setObjectName("MetricTitle")

            value = QLabel("0")
            value.setObjectName("MetricValue")

            card_layout.addWidget(label)
            card_layout.addWidget(value)

            metrics.addWidget(card, index // 3, index % 3)
            self.metric_labels[key] = value

        layout.addLayout(metrics)

        toolbar = QHBoxLayout()

        self.status_label = QLabel("Assessment not yet completed.")
        self.status_label.setObjectName("Subtitle")

        self.refresh_button = QPushButton("RUN FULL ASSESSMENT")
        self.refresh_button.setObjectName("PrimaryButton")
        self.refresh_button.setEnabled(True)

        self.refresh_button.clicked.connect(
            self.handle_assessment_click
        )

        zones = QPushButton("MANAGE GEOFENCES")
        zones.clicked.connect(self.add_geofence)

        export_csv = QPushButton("EXPORT CSV")
        export_csv.clicked.connect(self.export_csv)

        export_pdf = QPushButton("EXPORT PDF")
        export_pdf.clicked.connect(self.export_pdf)

        toolbar.addWidget(self.status_label, 1)
        toolbar.addWidget(zones)
        toolbar.addWidget(export_csv)
        toolbar.addWidget(export_pdf)
        toolbar.addWidget(self.refresh_button)

        layout.addLayout(toolbar)

        self.tabs = QTabWidget()

        self.findings_table = self.create_table([
            "Severity", "Source", "Category",
            "Security Check", "Status", "Details"
        ])

        self.timeline_table = self.create_table([
            "Timestamp (s)", "Severity", "Event", "Details"
        ])

        self.flights_table = self.create_table([
            "Flight", "Records", "GPS Coverage",
            "Findings", "Risk Score", "Risk Level"
        ])

        self.tabs.addTab(
            self.findings_table, "Security Findings"
        )
        self.tabs.addTab(
            self.timeline_table, "Forensic Timeline"
        )
        self.tabs.addTab(
            self.flights_table, "Flight Risk Assessment"
        )

        layout.addWidget(self.tabs, 1)

        note = QLabel(
            "Investigation scope: imported flight telemetry and registered "
            "evidence. GPS and behavioural results are indicators, not proof "
            "of spoofing or malicious activity. Live RF, network and firmware "
            "scanning are not performed by this module."
        )

        note.setWordWrap(True)
        note.setObjectName("Subtitle")
        layout.addWidget(note)

    @staticmethod
    def create_table(headers):
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)

        table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        table.setWordWrap(True)
        return table

    # ---------------------------------------------------------
    # ASSESSMENT BUTTON
    # ---------------------------------------------------------

    def handle_assessment_click(self):
        if self.assessment_running:
            return

        self.assessment_running = True

        self.refresh_button.setEnabled(False)
        self.refresh_button.setText("ASSESSMENT RUNNING...")

        self.status_label.setText(
            "Running full security and forensic assessment..."
        )

        QApplication.processEvents()

        try:
            self.run_assessment()

        finally:
            self.assessment_running = False

            self.refresh_button.setEnabled(True)
            self.refresh_button.setText("RUN FULL ASSESSMENT")

            QApplication.processEvents()

    # ---------------------------------------------------------
    # GEOFENCE MANAGEMENT
    # ---------------------------------------------------------

    def load_geofences(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)

        try:
            if GEOFENCE_FILE.is_file():
                with open(
                    GEOFENCE_FILE, "r", encoding="utf-8"
                ) as file:
                    data = json.load(file)

                    self.geofences = (
                        data if isinstance(data, list) else []
                    )

        except (OSError, json.JSONDecodeError):
            self.geofences = []

    def save_geofences(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)

        with open(
            GEOFENCE_FILE, "w", encoding="utf-8"
        ) as file:
            json.dump(self.geofences, file, indent=4)

    def add_geofence(self):
        name, ok = QInputDialog.getText(
            self, "New Restricted Zone", "Zone name:"
        )

        if not ok or not name.strip():
            return

        latitude, ok = QInputDialog.getDouble(
            self, "Zone Coordinates", "Centre latitude:",
            0.0, -90.0, 90.0, 7
        )

        if not ok:
            return

        longitude, ok = QInputDialog.getDouble(
            self, "Zone Coordinates", "Centre longitude:",
            0.0, -180.0, 180.0, 7
        )

        if not ok:
            return

        radius, ok = QInputDialog.getDouble(
            self, "Zone Radius", "Radius in metres:",
            500.0, 1.0, 1000000.0, 1
        )

        if not ok:
            return

        self.geofences.append({
            "name": name.strip(),
            "latitude": latitude,
            "longitude": longitude,
            "radius_m": radius,
        })

        try:
            self.save_geofences()

            QMessageBox.information(
                self,
                "Geofence Saved",
                "Restricted zone saved successfully. "
                "Run the assessment to check imported flights."
            )

        except OSError as error:
            QMessageBox.critical(
                self, "Save Error", str(error)
            )

    # ---------------------------------------------------------
    # FILE INTEGRITY
    # ---------------------------------------------------------

    @staticmethod
    def calculate_hash(file_path):
        digest = hashlib.sha256()

        with open(file_path, "rb") as file:
            for chunk in iter(
                lambda: file.read(1024 * 1024), b""
            ):
                digest.update(chunk)

        return digest.hexdigest()

    def add_finding(
        self,
        severity,
        source,
        category,
        check,
        status,
        details,
        timestamp=None
    ):
        self.findings.append({
            "severity": str(severity),
            "source": str(source),
            "category": str(category),
            "check": str(check),
            "status": str(status),
            "details": str(details),
            "timestamp_s": timestamp,
        })

    def check_file_integrity(self, record, source_type):
        file_path = record.get("file_path")
        stored_hash = record.get("file_hash")

        name = (
            record.get("file_name")
            or record.get("name")
            or f"{source_type} record"
        )

        if not file_path:
            self.add_finding(
                "REVIEW", name, "EVIDENCE",
                "Stored file path", "NOT AVAILABLE",
                "No file path is recorded for this item."
            )
            return False

        path = Path(file_path)

        if not path.is_file():
            self.add_finding(
                "HIGH", name, "EVIDENCE",
                "File availability", "MISSING",
                f"Stored file could not be found: {path}"
            )
            return False

        if not stored_hash:
            self.add_finding(
                "REVIEW", name, "EVIDENCE",
                "SHA-256 verification", "NO STORED HASH",
                "No stored SHA-256 hash is available."
            )
            return False

        try:
            current_hash = self.calculate_hash(path)

        except OSError as error:
            self.add_finding(
                "HIGH", name, "EVIDENCE",
                "File readability", "ERROR", str(error)
            )
            return False

        if current_hash.lower() == str(stored_hash).lower():
            self.add_finding(
                "INFO", name, "EVIDENCE",
                "SHA-256 verification", "VERIFIED",
                "Current file hash matches the stored hash."
            )
            return True

        self.add_finding(
            "CRITICAL", name, "EVIDENCE",
            "SHA-256 verification", "MISMATCH",
            "Current file hash differs from the stored database hash."
        )

        return False

    # ---------------------------------------------------------
    # FULL ASSESSMENT ENGINE
    # ---------------------------------------------------------

    def run_assessment(self):
        self.findings = []
        self.timeline = []
        self.flight_assessments = []

        flight_count = 0
        evidence_count = 0
        integrity_failures = 0

        try:
            self.load_geofences()

            self.status_label.setText(
                "Loading flight and evidence records..."
            )
            QApplication.processEvents()

            flights = self.db.get_flights() or []
            evidence = self.db.get_evidence() or []

            total_items = len(flights) + len(evidence)
            processed = 0

            # FLIGHT ANALYSIS

            for flight in flights:
                flight_count += 1
                processed += 1

                flight_id = flight.get("id", "Unknown")
                source = f"Flight #{flight_id}"

                self.status_label.setText(
                    f"Analysing flight {flight_count}/{len(flights)}..."
                )
                QApplication.processEvents()

                if not self.check_file_integrity(
                    flight, "Flight"
                ):
                    integrity_failures += 1

                try:
                    telemetry = (
                        self.db.get_flight_telemetry(flight_id) or []
                    )

                    result = analyze_telemetry(
                        telemetry, self.geofences
                    )

                    for finding in result.get("findings", []):
                        self.add_finding(
                            finding.get("severity", "REVIEW"),
                            source,
                            finding.get("category", "TELEMETRY"),
                            finding.get("check", "Unknown check"),
                            finding.get("status", "REVIEW"),
                            finding.get("details", ""),
                            finding.get("timestamp_s"),
                        )

                    for event in result.get("timeline", []):
                        self.timeline.append({
                            "source": source,
                            **event
                        })

                    self.flight_assessments.append({
                        "flight": (
                            flight.get("file_name") or source
                        ),
                        "records": result.get("record_count", 0),
                        "gps": result.get(
                            "gps_coverage_percent", 0
                        ),
                        "findings": result.get("anomaly_count", 0),
                        "score": result.get("risk_score", 0),
                        "risk": result.get("risk_level", "UNKNOWN"),
                    })

                except Exception as error:
                    self.add_finding(
                        "HIGH",
                        source,
                        "DATA ACCESS",
                        "Telemetry analysis",
                        "ERROR",
                        str(error)
                    )

            # EVIDENCE ANALYSIS

            for item in evidence:
                evidence_count += 1
                processed += 1

                self.status_label.setText(
                    f"Verifying evidence {evidence_count}/{len(evidence)}..."
                )
                QApplication.processEvents()

                if not self.check_file_integrity(
                    item, "Evidence"
                ):
                    integrity_failures += 1

            # EVIDENCE TIMELINE

            for item in self.findings:
                if item["category"] == "EVIDENCE":
                    self.timeline.append({
                        "source": item["source"],
                        "timestamp_s": item["timestamp_s"],
                        "severity": item["severity"],
                        "event": item["check"],
                        "details": item["details"],
                    })

            # METRICS

            issue_count = sum(
                1 for item in self.findings
                if item["severity"].upper() != "INFO"
            )

            high_risk = sum(
                1 for item in self.flight_assessments
                if str(item["risk"]).upper() in (
                    "HIGH", "CRITICAL"
                )
            )

            average_risk = (
                sum(
                    float(item["score"])
                    for item in self.flight_assessments
                ) / len(self.flight_assessments)
                if self.flight_assessments else 0
            )

            # UPDATE DASHBOARD

            self.metric_labels["flights"].setText(
                str(flight_count)
            )

            self.metric_labels["evidence"].setText(
                str(evidence_count)
            )

            self.metric_labels["issues"].setText(
                str(issue_count)
            )

            self.metric_labels["failures"].setText(
                str(integrity_failures)
            )

            self.metric_labels["high_risk"].setText(
                str(high_risk)
            )

            self.metric_labels["risk"].setText(
                f"{average_risk:.1f}/100"
            )

            # REFRESH ALL TABLES

            self.populate_tables()

            completed_at = datetime.now().strftime(
                "%d-%m-%Y %I:%M:%S %p"
            )

            self.status_label.setText(
                f"ASSESSMENT COMPLETED | "
                f"{flight_count} flights | "
                f"{evidence_count} evidence records | "
                f"{issue_count} findings | "
                f"Last run: {completed_at}"
            )

            QApplication.processEvents()

        except Exception as error:
            self.status_label.setText(
                "ASSESSMENT FAILED — Check error details."
            )

            QMessageBox.critical(
                self,
                "Cybersecurity Assessment Error",
                str(error)
            )

    # ---------------------------------------------------------
    # TABLE POPULATION
    # ---------------------------------------------------------

    def populate_tables(self):
        self.findings_table.setRowCount(0)
        self.timeline_table.setRowCount(0)
        self.flights_table.setRowCount(0)

        # FINDINGS

        for row, finding in enumerate(self.findings):
            self.findings_table.insertRow(row)

            values = [
                finding["severity"],
                finding["source"],
                finding["category"],
                finding["check"],
                finding["status"],
                finding["details"],
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))

                if column == 0:
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                    )

                self.findings_table.setItem(
                    row, column, item
                )

        # TIMELINE

        for row, event in enumerate(self.timeline):
            self.timeline_table.insertRow(row)

            timestamp = event.get("timestamp_s")

            timestamp_text = (
                f"{timestamp:.2f}"
                if isinstance(timestamp, (int, float))
                else "Not available"
            )

            values = [
                timestamp_text,
                event.get("severity", ""),
                event.get("event", ""),
                f'{event.get("source", "")}: '
                f'{event.get("details", "")}',
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))

                self.timeline_table.setItem(
                    row, column, item
                )

        # FLIGHT RISK

        for row, assessment in enumerate(
            self.flight_assessments
        ):
            self.flights_table.insertRow(row)

            values = [
                assessment["flight"],
                assessment["records"],
                f'{assessment["gps"]:.1f}%',
                assessment["findings"],
                assessment["score"],
                assessment["risk"],
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))

                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignCenter
                )

                self.flights_table.setItem(
                    row, column, item
                )

        self.findings_table.resizeRowsToContents()
        self.timeline_table.resizeRowsToContents()
        self.flights_table.resizeRowsToContents()

    # ---------------------------------------------------------
    # CSV EXPORT
    # ---------------------------------------------------------

    def export_csv(self):
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Security Findings",
            str(REPORTS_DIR / "stage7_findings.csv"),
            "CSV Files (*.csv)"
        )

        if not path:
            return

        try:
            Path(path).parent.mkdir(
                parents=True, exist_ok=True
            )

            with open(
                path, "w", newline="", encoding="utf-8-sig"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=[
                        "severity", "source", "category",
                        "check", "status", "details",
                        "timestamp_s"
                    ]
                )

                writer.writeheader()
                writer.writerows(self.findings)

            QMessageBox.information(
                self,
                "Export Complete",
                f"CSV report saved:\n{path}"
            )

        except OSError as error:
            QMessageBox.critical(
                self, "Export Error", str(error)
            )

    # ---------------------------------------------------------
    # PDF EXPORT
    # ---------------------------------------------------------

    def export_pdf(self):
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Forensic Report",
            str(REPORTS_DIR / "stage7_report.pdf"),
            "PDF Files (*.pdf)"
        )

        if not path:
            return

        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4, landscape
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer,
                Table, TableStyle
            )

            from xml.sax.saxutils import escape

            Path(path).parent.mkdir(
                parents=True, exist_ok=True
            )

            document = SimpleDocTemplate(
                path,
                pagesize=landscape(A4),
                rightMargin=12 * mm,
                leftMargin=12 * mm,
                topMargin=12 * mm,
                bottomMargin=12 * mm,
            )

            styles = getSampleStyleSheet()
            story = []

            story.append(Paragraph(
                "DRONEGUARD_X — STAGE 7 FORENSIC REPORT",
                styles["Title"]
            ))

            story.append(Spacer(1, 8))

            story.append(Paragraph(
                f"Flights assessed: {len(self.flight_assessments)}",
                styles["Normal"]
            ))

            story.append(Paragraph(
                f"Total findings: {len(self.findings)}",
                styles["Normal"]
            ))

            story.append(Paragraph(
                f"Configured geofences: {len(self.geofences)}",
                styles["Normal"]
            ))

            story.append(Spacer(1, 12))

            story.append(Paragraph(
                "FLIGHT RISK ASSESSMENT",
                styles["Heading2"]
            ))

            flight_data = [[
                "Flight", "Records", "GPS Coverage",
                "Findings", "Risk Score", "Risk"
            ]]

            for item in self.flight_assessments:
                flight_data.append([
                    str(item["flight"]),
                    str(item["records"]),
                    f'{item["gps"]:.1f}%',
                    str(item["findings"]),
                    str(item["score"]),
                    str(item["risk"]),
                ])

            flight_table = Table(
                flight_data,
                repeatRows=1
            )

            flight_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0),
                 colors.HexColor("#202938")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#F0F2F5")]),
            ]))

            story.append(flight_table)
            story.append(Spacer(1, 14))

            story.append(Paragraph(
                "SECURITY FINDINGS",
                styles["Heading2"]
            ))

            finding_data = [[
                "Severity", "Source", "Category",
                "Check", "Status", "Details"
            ]]

            for item in self.findings:
                finding_data.append([
                    escape(str(item["severity"])),
                    escape(str(item["source"])),
                    escape(str(item["category"])),
                    escape(str(item["check"])),
                    escape(str(item["status"])),
                    Paragraph(
                        escape(str(item["details"])),
                        styles["BodyText"]
                    ),
                ])

            finding_table = Table(
                finding_data,
                repeatRows=1,
                colWidths=[
                    22 * mm, 28 * mm, 30 * mm,
                    35 * mm, 28 * mm, 120 * mm
                ]
            )

            finding_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0),
                 colors.HexColor("#202938")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#F0F2F5")]),
            ]))

            story.append(finding_table)
            story.append(Spacer(1, 14))

            story.append(Paragraph(
                "METHODOLOGY AND LIMITATIONS",
                styles["Heading2"]
            ))

            story.append(Paragraph(
                "This report summarizes rule-based analysis of imported "
                "flight telemetry and SHA-256 evidence integrity checks. "
                "Risk scores are prioritization indicators, not proof of "
                "an attack. Geofence results depend on user-configured "
                "zones. This assessment does not perform live RF, network, "
                "GPS receiver or firmware security testing.",
                styles["BodyText"]
            ))

            document.build(story)

            QMessageBox.information(
                self,
                "Report Exported",
                f"PDF report saved successfully:\n{path}"
            )

        except ImportError:
            QMessageBox.critical(
                self,
                "Missing Dependency",
                "ReportLab is required for PDF export.\n"
                "Install it with: pip install reportlab"
            )

        except Exception as error:
            QMessageBox.critical(
                self, "PDF Export Error", str(error)
            )

    # ---------------------------------------------------------
    # PAGE REFRESH
    # ---------------------------------------------------------

    def refresh(self):
        self.handle_assessment_click()
