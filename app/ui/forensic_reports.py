
import csv
import hashlib
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QMessageBox, QFileDialog,
    QTableWidget, QTableWidgetItem, QHeaderView
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, PageBreak
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = PROJECT_ROOT / "reports"


class ForensicReportsPage(QWidget):

    def __init__(self, database):
        super().__init__()

        self.db = database
        REPORT_DIR.mkdir(parents=True, exist_ok=True)

        self.build_interface()
        self.refresh_reports()

    # --------------------------------------------------
    # INTERFACE
    # --------------------------------------------------

    def build_interface(self):

        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(14)

        heading = QLabel("Forensic Reports")
        heading.setObjectName("PageTitle")

        subtitle = QLabel(
            "Generate investigation reports and export "
            "verified evidence records."
        )
        subtitle.setObjectName("Subtitle")

        layout.addWidget(heading)
        layout.addWidget(subtitle)

        # Summary cards

        cards = QHBoxLayout()

        self.evidence_value = self.create_metric(
            cards, "Evidence Records"
        )

        self.verified_value = self.create_metric(
            cards, "Integrity Verified"
        )

        self.flights_value = self.create_metric(
            cards, "Flight Records"
        )

        layout.addLayout(cards)

        # Export panel

        panel = QFrame()
        panel.setObjectName("ContentCard")

        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(20, 18, 20, 18)
        panel_layout.setSpacing(12)

        panel_title = QLabel("REPORT GENERATION")
        panel_title.setObjectName("SectionTitle")

        description = QLabel(
            "Create a PDF investigation report containing "
            "flight summaries, evidence integrity results, "
            "and chain-of-custody information. Export the "
            "evidence register separately as a CSV file."
        )
        description.setWordWrap(True)
        description.setStyleSheet(
            "color: #A9B7C2; font-size: 13px;"
        )

        buttons = QHBoxLayout()

        pdf_button = QPushButton("EXPORT PDF REPORT")
        pdf_button.setObjectName("PrimaryButton")
        pdf_button.clicked.connect(self.export_pdf)

        csv_button = QPushButton("EXPORT CSV REGISTER")
        csv_button.setObjectName("SecondaryButton")
        csv_button.clicked.connect(self.export_csv)

        refresh_button = QPushButton("REFRESH")
        refresh_button.setObjectName("SecondaryButton")
        refresh_button.clicked.connect(self.refresh_reports)

        buttons.addWidget(pdf_button)
        buttons.addWidget(csv_button)
        buttons.addWidget(refresh_button)
        buttons.addStretch()

        panel_layout.addWidget(panel_title)
        panel_layout.addWidget(description)
        panel_layout.addLayout(buttons)

        layout.addWidget(panel)

        # Evidence preview

        table_heading = QLabel("EVIDENCE REPORT PREVIEW")
        table_heading.setObjectName("SectionTitle")

        layout.addWidget(table_heading)

        self.table = QTableWidget(0, 6)

        self.table.setHorizontalHeaderLabels([
            "ID",
            "Evidence File",
            "Size",
            "SHA-256",
            "Integrity",
            "Custody Events"
        ])

        self.table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)

        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        layout.addWidget(self.table, 1)

        self.status_label = QLabel(
            "Ready to generate forensic reports."
        )
        self.status_label.setObjectName("Subtitle")

        layout.addWidget(self.status_label)

    def create_metric(self, parent_layout, title):

        card = QFrame()
        card.setObjectName("MetricCard")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 12, 16, 12)

        title_label = QLabel(title.upper())
        title_label.setObjectName("MetricTitle")

        value_label = QLabel("0")
        value_label.setObjectName("MetricValue")

        card_layout.addWidget(title_label)
        card_layout.addWidget(value_label)

        parent_layout.addWidget(card)

        return value_label

    # --------------------------------------------------
    # HASHING AND VERIFICATION
    # --------------------------------------------------

    @staticmethod
    def calculate_hash(file_path):

        digest = hashlib.sha256()

        with open(file_path, "rb") as file:

            for chunk in iter(
                lambda: file.read(1024 * 1024),
                b""
            ):
                digest.update(chunk)

        return digest.hexdigest()

    def verify_file(self, evidence):

        file_path = Path(evidence.get("file_path", ""))

        if not file_path.is_file():
            return False, "MISSING"

        try:
            current_hash = self.calculate_hash(file_path)

            stored_hash = str(
                evidence.get("file_hash", "")
            ).lower()

            if current_hash.lower() == stored_hash:
                return True, "VERIFIED"

            return False, "MISMATCH"

        except Exception:
            return False, "ERROR"

    @staticmethod
    def verify_chain(events):

        if not events:
            return True

        # Database returns newest first.
        ordered = list(reversed(events))
        previous_hash = "GENESIS"

        for event in ordered:

            stored_previous = str(
                event.get("previous_hash") or ""
            )

            if stored_previous != previous_hash:
                return False

            evidence_id = event.get("evidence_id")
            action = event.get("action") or ""
            details = event.get("details") or ""
            timestamp = event.get("created_at") or ""

            payload = (
                f"{evidence_id}|{action}|{details}|"
                f"{timestamp}|{previous_hash}"
            )

            calculated_hash = hashlib.sha256(
                payload.encode("utf-8")
            ).hexdigest()

            stored_hash = str(
                event.get("event_hash") or ""
            )

            if calculated_hash != stored_hash:
                return False

            previous_hash = stored_hash

        return True

    # --------------------------------------------------
    # DATA COLLECTION
    # --------------------------------------------------

    def collect_data(self):

        evidence_records = self.db.get_evidence()
        flights = self.db.get_flights()

        results = []

        for evidence in evidence_records:

            evidence_id = evidence.get("id")

            events = self.db.get_custody_events(
                evidence_id
            )

            integrity_ok, integrity_status = (
                self.verify_file(evidence)
            )

            chain_ok = self.verify_chain(events)

            results.append({
                "evidence": evidence,
                "events": events,
                "integrity_ok": integrity_ok,
                "integrity_status": integrity_status,
                "chain_ok": chain_ok
            })

        return results, flights

    # --------------------------------------------------
    # REFRESH
    # --------------------------------------------------

    def refresh_reports(self):

        try:

            results, flights = self.collect_data()

            self.table.setRowCount(0)

            verified_count = 0

            for row_index, result in enumerate(results):

                evidence = result["evidence"]
                events = result["events"]

                if result["integrity_ok"]:
                    verified_count += 1

                values = [
                    evidence.get("id", ""),
                    evidence.get("file_name", ""),
                    evidence.get("file_size", ""),
                    str(evidence.get("file_hash", ""))[:18] + "...",
                    result["integrity_status"],
                    len(events)
                ]

                self.table.insertRow(row_index)

                for col_index, value in enumerate(values):

                    item = QTableWidgetItem(str(value))

                    if col_index == 4:

                        item.setForeground(
                            colors_to_qt(
                                result["integrity_ok"]
                            )
                        )

                    self.table.setItem(
                        row_index,
                        col_index,
                        item
                    )

            self.evidence_value.setText(
                str(len(results))
            )

            self.verified_value.setText(
                str(verified_count)
            )

            self.flights_value.setText(
                str(len(flights))
            )

            self.status_label.setText(
                "Report data refreshed successfully."
            )

        except Exception as error:

            QMessageBox.warning(
                self,
                "Report Refresh Error",
                str(error)
            )

    # --------------------------------------------------
    # CSV EXPORT
    # --------------------------------------------------

    def export_csv(self):

        try:

            results, _ = self.collect_data()

            if not results:
                QMessageBox.information(
                    self,
                    "No Evidence",
                    "There are no evidence records to export."
                )
                return

            default_name = (
                REPORT_DIR /
                f"evidence_register_{datetime.now():%Y%m%d_%H%M%S}.csv"
            )

            file_path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Evidence Register",
                str(default_name),
                "CSV Files (*.csv)"
            )

            if not file_path:
                return

            if not file_path.lower().endswith(".csv"):
                file_path += ".csv"

            with open(
                file_path,
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([
                    "Evidence ID",
                    "File Name",
                    "File Path",
                    "File Size",
                    "Stored SHA-256",
                    "Current SHA-256",
                    "Integrity Status",
                    "Custody Event Count",
                    "Custody Chain Status"
                ])

                for result in results:

                    evidence = result["evidence"]

                    current_hash = ""

                    path = Path(
                        evidence.get("file_path", "")
                    )

                    if path.is_file():

                        try:
                            current_hash = self.calculate_hash(
                                path
                            )
                        except Exception:
                            current_hash = "ERROR"

                    writer.writerow([
                        evidence.get("id", ""),
                        evidence.get("file_name", ""),
                        evidence.get("file_path", ""),
                        evidence.get("file_size", ""),
                        evidence.get("file_hash", ""),
                        current_hash,
                        result["integrity_status"],
                        len(result["events"]),
                        (
                            "VALID"
                            if result["chain_ok"]
                            else "INVALID"
                        )
                    ])

            self.status_label.setText(
                f"CSV exported: {Path(file_path).name}"
            )

            QMessageBox.information(
                self,
                "CSV Export Successful",
                f"Evidence register exported successfully.\n\n"
                f"{file_path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "CSV Export Error",
                str(error)
            )

    # --------------------------------------------------
    # PDF EXPORT
    # --------------------------------------------------

    def export_pdf(self):

        try:

            results, flights = self.collect_data()

            default_name = (
                REPORT_DIR /
                f"forensic_report_{datetime.now():%Y%m%d_%H%M%S}.pdf"
            )

            file_path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Forensic Report",
                str(default_name),
                "PDF Files (*.pdf)"
            )

            if not file_path:
                return

            if not file_path.lower().endswith(".pdf"):
                file_path += ".pdf"

            document = SimpleDocTemplate(
                file_path,
                pagesize=landscape(A4),
                rightMargin=15 * mm,
                leftMargin=15 * mm,
                topMargin=15 * mm,
                bottomMargin=15 * mm
            )

            styles = getSampleStyleSheet()

            title_style = ParagraphStyle(
                "ReportTitle",
                parent=styles["Title"],
                textColor=colors.HexColor("#163A35"),
                fontSize=21,
                spaceAfter=8
            )

            section_style = ParagraphStyle(
                "SectionHeading",
                parent=styles["Heading2"],
                textColor=colors.HexColor("#176B55"),
                spaceBefore=14,
                spaceAfter=8
            )

            body_style = styles["BodyText"]

            story = []

            # Report heading

            story.append(
                Paragraph(
                    "DRONEGUARD X",
                    title_style
                )
            )

            story.append(
                Paragraph(
                    "Digital Forensic Investigation Report",
                    styles["Heading2"]
                )
            )

            story.append(
                Paragraph(
                    f"Generated: {datetime.now():%d %B %Y, %H:%M:%S}",
                    body_style
                )
            )

            story.append(Spacer(1, 12))

            # Executive summary

            verified = sum(
                1 for item in results
                if item["integrity_ok"]
            )

            valid_chains = sum(
                1 for item in results
                if item["chain_ok"]
            )

            story.append(
                Paragraph("1. Investigation Summary", section_style)
            )

            summary_data = [
                ["Metric", "Result"],
                ["Evidence records", str(len(results))],
                ["Integrity verified", str(verified)],
                ["Custody chains valid", str(valid_chains)],
                ["Flight records", str(len(flights))]
            ]

            summary_table = Table(
                summary_data,
                colWidths=[75 * mm, 75 * mm]
            )

            summary_table.setStyle(self.pdf_table_style())
            story.append(summary_table)

            # Evidence register

            story.append(
                Paragraph("2. Evidence Register", section_style)
            )

            evidence_data = [[
                "ID",
                "File Name",
                "Size (bytes)",
                "Integrity",
                "Custody Events",
                "Chain Status"
            ]]

            for result in results:

                evidence = result["evidence"]

                evidence_data.append([
                    str(evidence.get("id", "")),
                    Paragraph(
                        str(evidence.get("file_name", "")),
                        body_style
                    ),
                    str(evidence.get("file_size", "")),
                    result["integrity_status"],
                    str(len(result["events"])),
                    (
                        "VALID"
                        if result["chain_ok"]
                        else "INVALID"
                    )
                ])

            evidence_table = Table(
                evidence_data,
                repeatRows=1,
                colWidths=[
                    15 * mm,
                    75 * mm,
                    28 * mm,
                    30 * mm,
                    30 * mm,
                    30 * mm
                ]
            )

            evidence_table.setStyle(self.pdf_table_style())
            story.append(evidence_table)

            # Custody event history

            story.append(
                Paragraph(
                    "3. Chain of Custody History",
                    section_style
                )
            )

            for result in results:

                evidence = result["evidence"]

                story.append(
                    Paragraph(
                        f"Evidence #{evidence.get('id')} - "
                        f"{evidence.get('file_name', '')}",
                        styles["Heading3"]
                    )
                )

                events = list(reversed(result["events"]))

                if not events:

                    story.append(
                        Paragraph(
                            "No custody events recorded.",
                            body_style
                        )
                    )
                    continue

                event_data = [[
                    "Timestamp",
                    "Action",
                    "Details",
                    "Event Hash"
                ]]

                for event in events:

                    event_data.append([
                        str(event.get("created_at", "")),
                        str(event.get("action", "")),
                        Paragraph(
                            str(event.get("details", "")),
                            body_style
                        ),
                        Paragraph(
                            str(event.get("event_hash", "")),
                            ParagraphStyle(
                                "Hash",
                                parent=body_style,
                                fontSize=6
                            )
                        )
                    ])

                event_table = Table(
                    event_data,
                    repeatRows=1,
                    colWidths=[
                        38 * mm,
                        35 * mm,
                        90 * mm,
                        65 * mm
                    ]
                )

                event_table.setStyle(self.pdf_table_style())
                story.append(event_table)
                story.append(Spacer(1, 8))

            # Flight summaries

            story.append(
                Paragraph("4. Flight Investigation Summary", section_style)
            )

            flight_data = [[
                "Flight ID",
                "File Name",
                "Format",
                "Records",
                "Duration (s)",
                "Distance (m)",
                "SHA-256"
            ]]

            for flight in flights:

                flight_data.append([
                    str(flight.get("id", "")),
                    Paragraph(
                        str(flight.get("file_name", "")),
                        body_style
                    ),
                    str(flight.get("source_format", "")),
                    str(flight.get("record_count", "")),
                    str(flight.get("duration_s", "")),
                    str(flight.get("distance_m", "")),
                    Paragraph(
                        str(flight.get("file_hash", "")),
                        ParagraphStyle(
                            "FlightHash",
                            parent=body_style,
                            fontSize=6
                        )
                    )
                ])

            flight_table = Table(
                flight_data,
                repeatRows=1,
                colWidths=[
                    18 * mm,
                    55 * mm,
                    20 * mm,
                    20 * mm,
                    25 * mm,
                    25 * mm,
                    65 * mm
                ]
            )

            flight_table.setStyle(self.pdf_table_style())
            story.append(flight_table)

            # Methodology and limitations

            story.append(
                Paragraph("5. Verification Methodology", section_style)
            )

            story.append(
                Paragraph(
                    "Evidence integrity is assessed by calculating "
                    "the current SHA-256 hash of each accessible "
                    "evidence file and comparing it with the stored "
                    "acquisition hash. Chain-of-custody verification "
                    "recalculates each event hash and checks the "
                    "previous-hash linkage in chronological order.",
                    body_style
                )
            )

            story.append(Spacer(1, 8))

            story.append(
                Paragraph(
                    "A missing file, hash mismatch, or invalid custody "
                    "link is reported as a verification failure. "
                    "This report records the application's current "
                    "database and file-system state; it does not by "
                    "itself establish the authenticity of the original "
                    "source device or flight.",
                    body_style
                )
            )

            document.build(story)

            self.status_label.setText(
                f"PDF report generated: {Path(file_path).name}"
            )

            QMessageBox.information(
                self,
                "PDF Export Successful",
                f"Forensic report generated successfully.\n\n"
                f"{file_path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "PDF Export Error",
                str(error)
            )

    # --------------------------------------------------
    # PDF TABLE STYLE
    # --------------------------------------------------

    @staticmethod
    def pdf_table_style():

        return TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0),
             colors.HexColor("#173F38")),

            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),

            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),

            ("FONTSIZE", (0, 0), (-1, -1), 7),

            ("GRID", (0, 0), (-1, -1), 0.4,
             colors.HexColor("#CBD5D1")),

            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [
                 colors.white,
                 colors.HexColor("#F0F5F2")
             ]),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("LEFTPADDING", (0, 0), (-1, -1), 5),

            ("RIGHTPADDING", (0, 0), (-1, -1), 5),

            ("TOPPADDING", (0, 0), (-1, -1), 5),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 5)
        ])


def colors_to_qt(verified):

    from PySide6.QtGui import QColor

    if verified:
        return QColor("#45F0A5")

    return QColor("#FF6B6B")
