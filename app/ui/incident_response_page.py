import csv
import hashlib
import json
import sqlite3

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QTextDocument
from PySide6.QtPrintSupport import QPrinter
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QFrame, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QHeaderView, QMessageBox,
    QInputDialog, QFileDialog, QComboBox,
    QTextEdit, QSplitter, QSizePolicy
)


class IncidentResponsePage(QWidget):

    SOURCE_TABLES = [
        "findings",
        "network_findings",
        "firmware_findings",
        "threat_detection_events",
        "threat_correlations"
    ]

    SEVERITY_LEVELS = [
        "Critical", "High", "Medium", "Low", "Info"
    ]

    STATUSES = [
        "Open",
        "Investigating",
        "Contained",
        "Resolved",
        "Closed"
    ]

    def __init__(self, db):
        super().__init__()

        self.db = db
        self.selected_incident_id = None
        self.selected_alert_id = None

        self.ensure_schema()
        self.build_ui()
        self.refresh()

    # ==================================================
    # DATABASE
    # ==================================================

    def connection(self):
        conn = self.db.connect()
        conn.row_factory = sqlite3.Row
        return conn

    def ensure_schema(self):

        conn = self.connection()

        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS response_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    severity TEXT DEFAULT 'Medium',
                    status TEXT DEFAULT 'Open',
                    source TEXT DEFAULT 'Manual',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS response_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    source_table TEXT NOT NULL,
                    source_id TEXT,
                    title TEXT NOT NULL,
                    severity TEXT DEFAULT 'Medium',
                    confidence TEXT DEFAULT 'Unknown',
                    details TEXT DEFAULT '',
                    status TEXT DEFAULT 'New',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS response_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    action_type TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    performed_by TEXT DEFAULT 'Investigator',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS response_evidence_links (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    evidence_id INTEGER NOT NULL,
                    notes TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id, evidence_id)
                );

                CREATE TABLE IF NOT EXISTS response_playbooks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    steps TEXT NOT NULL
                );
            """)

            conn.commit()
            self.seed_playbooks(conn)

        finally:
            conn.close()

    def seed_playbooks(self, conn):

        existing = conn.execute(
            "SELECT COUNT(*) FROM response_playbooks"
        ).fetchone()[0]

        if existing:
            return

        playbooks = [
            (
                "Critical Security Finding",
                "Critical",
                [
                    "Preserve the original logs and evidence.",
                    "Verify the finding against its source data.",
                    "Create or update the incident record.",
                    "Review related network, firmware and flight findings.",
                    "Document containment recommendations.",
                    "Record investigator approval and response actions."
                ]
            ),
            (
                "Network Security Investigation",
                "High",
                [
                    "Preserve the relevant PCAP or network logs.",
                    "Review affected hosts, ports and protocols.",
                    "Correlate observations with known indicators.",
                    "Document authorized containment recommendations.",
                    "Record the investigation outcome."
                ]
            ),
            (
                "Flight Anomaly Investigation",
                "High",
                [
                    "Preserve the original flight log.",
                    "Verify the SHA-256 evidence copy.",
                    "Review GPS, altitude, speed and battery anomalies.",
                    "Compare observations with flight context.",
                    "Document findings without treating heuristics as proof."
                ]
            ),
            (
                "Firmware Security Investigation",
                "Medium",
                [
                    "Preserve the original firmware image.",
                    "Verify the firmware SHA-256 hash.",
                    "Review static-analysis findings.",
                    "Inspect configuration and exposed credentials.",
                    "Document remediation recommendations."
                ]
            )
        ]

        for name, severity, steps in playbooks:
            conn.execute(
                """
                INSERT INTO response_playbooks
                (name, severity, steps)
                VALUES (?, ?, ?)
                """,
                (name, severity, json.dumps(steps))
            )

        conn.commit()

    def table_exists(self, conn, table_name):

        row = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type='table' AND name=?
            """,
            (table_name,)
        ).fetchone()

        return row is not None

    def table_columns(self, conn, table_name):

        if not self.table_exists(conn, table_name):
            return []

        return [
            row["name"]
            for row in conn.execute(
                f'PRAGMA table_info("{table_name}")'
            ).fetchall()
        ]

    @staticmethod
    def first_value(record, candidates, default=None):

        for key in candidates:
            if key in record and record[key] is not None:
                value = record[key]

                if str(value).strip():
                    return value

        return default

    @staticmethod
    def normalize_severity(value):

        value = str(value or "Medium").strip().lower()

        mapping = {
            "critical": "Critical",
            "crit": "Critical",
            "high": "High",
            "medium": "Medium",
            "moderate": "Medium",
            "low": "Low",
            "info": "Info",
            "informational": "Info"
        }

        return mapping.get(value, "Medium")

    @staticmethod
    def now():
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ==================================================
    # USER INTERFACE
    # ==================================================

    def build_ui(self):

        root = QVBoxLayout(self)
        root.setContentsMargins(26, 24, 26, 26)
        root.setSpacing(15)

        title = QLabel("INCIDENT RESPONSE COMMAND CENTER")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Security incident management, threat correlation "
            "and digital evidence response."
        )
        subtitle.setObjectName("Subtitle")

        root.addWidget(title)
        root.addWidget(subtitle)

        # Metrics

        metrics = QGridLayout()
        metrics.setSpacing(12)

        self.metric_labels = {}

        metric_names = [
            "Total Incidents",
            "Open Incidents",
            "Critical Incidents",
            "New Alerts"
        ]

        for index, name in enumerate(metric_names):

            card = QFrame()
            card.setObjectName("ContentCard")

            layout = QVBoxLayout(card)

            heading = QLabel(name.upper())
            heading.setObjectName("MetricTitle")

            value = QLabel("0")
            value.setObjectName("MetricValue")

            layout.addWidget(heading)
            layout.addWidget(value)

            metrics.addWidget(card, 0, index)
            self.metric_labels[name] = value

        root.addLayout(metrics)

        # Action buttons

        actions = QHBoxLayout()

        self.scan_button = QPushButton(
            "Scan Security Findings"
        )
        self.scan_button.setObjectName("PrimaryButton")
        self.scan_button.clicked.connect(
            self.scan_security_findings
        )

        create_button = QPushButton("＋ Create Incident")
        create_button.setObjectName("PrimaryButton")
        create_button.clicked.connect(
            self.create_incident
        )

        action_button = QPushButton("＋ Add Response Action")
        action_button.setObjectName("SecondaryButton")
        action_button.clicked.connect(
            self.add_response_action
        )

        status_button = QPushButton("Update Status")
        status_button.setObjectName("SecondaryButton")
        status_button.clicked.connect(
            self.update_incident_status
        )

        evidence_button = QPushButton("Link Evidence")
        evidence_button.setObjectName("SecondaryButton")
        evidence_button.clicked.connect(
            self.link_evidence
        )

        refresh_button = QPushButton("Refresh")
        refresh_button.setObjectName("SecondaryButton")
        refresh_button.clicked.connect(self.refresh)

        for button in [
            self.scan_button,
            create_button,
            action_button,
            status_button,
            evidence_button,
            refresh_button
        ]:
            actions.addWidget(button)

        root.addLayout(actions)

        # Main tables

        splitter = QSplitter(Qt.Orientation.Vertical)

        alert_widget = QWidget()
        alert_layout = QVBoxLayout(alert_widget)
        alert_layout.setContentsMargins(0, 0, 0, 0)

        alert_heading = QLabel("DETECTED SECURITY ALERTS")
        alert_heading.setObjectName("SectionTitle")
        alert_layout.addWidget(alert_heading)

        self.alert_table = QTableWidget(0, 7)
        self.alert_table.setHorizontalHeaderLabels([
            "ID",
            "Source",
            "Finding",
            "Severity",
            "Confidence",
            "Status",
            "Detected"
        ])

        self.configure_table(self.alert_table)
        self.alert_table.setMinimumHeight(180)

        self.alert_table.itemSelectionChanged.connect(
            self.on_alert_selected
        )

        alert_layout.addWidget(self.alert_table)

        incident_widget = QWidget()
        incident_layout = QVBoxLayout(incident_widget)
        incident_layout.setContentsMargins(0, 0, 0, 0)

        incident_heading = QLabel("INCIDENT REGISTER")
        incident_heading.setObjectName("SectionTitle")
        incident_layout.addWidget(incident_heading)

        self.incident_table = QTableWidget(0, 7)
        self.incident_table.setHorizontalHeaderLabels([
            "ID",
            "Incident",
            "Severity",
            "Status",
            "Source",
            "Created",
            "Updated"
        ])

        self.configure_table(self.incident_table)
        self.incident_table.setMinimumHeight(180)

        self.incident_table.itemSelectionChanged.connect(
            self.on_incident_selected
        )

        incident_layout.addWidget(self.incident_table)

        splitter.addWidget(alert_widget)
        splitter.addWidget(incident_widget)
        splitter.setSizes([300, 300])

        root.addWidget(splitter, 2)

        # Investigation details

        details_heading = QLabel("INVESTIGATION DETAILS")
        details_heading.setObjectName("SectionTitle")
        root.addWidget(details_heading)

        self.details_box = QTextEdit()
        self.details_box.setReadOnly(True)
        self.details_box.setPlaceholderText(
            "Select an incident to inspect its response history."
        )
        self.details_box.setMinimumHeight(150)

        root.addWidget(self.details_box)

        # Playbook

        playbook_row = QHBoxLayout()

        playbook_label = QLabel("RESPONSE PLAYBOOK")
        playbook_label.setObjectName("SectionTitle")

        self.playbook_combo = QComboBox()
        self.playbook_combo.setMinimumWidth(280)

        playbook_button = QPushButton("View Playbook")
        playbook_button.setObjectName("SecondaryButton")
        playbook_button.clicked.connect(
            self.show_playbook
        )

        playbook_row.addWidget(playbook_label)
        playbook_row.addStretch()
        playbook_row.addWidget(self.playbook_combo)
        playbook_row.addWidget(playbook_button)

        root.addLayout(playbook_row)

        # Exports

        export_row = QHBoxLayout()

        for label, callback in [
            ("Export JSON", self.export_json),
            ("Export CSV", self.export_csv),
            ("Export PDF", self.export_pdf)
        ]:
            button = QPushButton(label)
            button.setObjectName("SecondaryButton")
            button.clicked.connect(callback)
            export_row.addWidget(button)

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

        table.verticalHeader().setVisible(False)
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        table.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding
        )

    # ==================================================
    # AUTOMATED FINDING DISCOVERY
    # ==================================================

    def scan_security_findings(self):

        self.scan_button.setEnabled(False)

        discovered = 0

        try:
            conn = self.connection()

            try:
                for table_name in self.SOURCE_TABLES:

                    if not self.table_exists(conn, table_name):
                        continue

                    columns = self.table_columns(
                        conn,
                        table_name
                    )

                    if not columns:
                        continue

                    rows = conn.execute(
                        f'SELECT * FROM "{table_name}"'
                    ).fetchall()

                    for row in rows:

                        record = dict(row)

                        severity = self.normalize_severity(
                            self.first_value(
                                record,
                                [
                                    "severity",
                                    "risk_level",
                                    "priority",
                                    "risk"
                                ],
                                "Medium"
                            )
                        )

                        if severity not in [
                            "Critical", "High", "Medium"
                        ]:
                            continue

                        source_id = self.first_value(
                            record,
                            ["id", "finding_id", "event_id"],
                            "Unknown"
                        )

                        title = self.first_value(
                            record,
                            [
                                "title",
                                "name",
                                "finding",
                                "rule_name",
                                "category",
                                "event_type",
                                "type"
                            ],
                            f"{table_name} security finding"
                        )

                        confidence = self.first_value(
                            record,
                            [
                                "confidence",
                                "confidence_level"
                            ],
                            "Unknown"
                        )

                        details = self.first_value(
                            record,
                            [
                                "description",
                                "details",
                                "message",
                                "observation",
                                "evidence",
                                "recommendation"
                            ],
                            ""
                        )

                        fingerprint_data = (
                            f"{table_name}|{source_id}|"
                            f"{title}|{severity}"
                        )

                        fingerprint = hashlib.sha256(
                            fingerprint_data.encode("utf-8")
                        ).hexdigest()

                        cursor = conn.execute(
                            """
                            INSERT OR IGNORE INTO response_alerts
                            (
                                fingerprint,
                                source_table,
                                source_id,
                                title,
                                severity,
                                confidence,
                                details,
                                status,
                                created_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, 'New', ?)
                            """,
                            (
                                fingerprint,
                                table_name,
                                str(source_id),
                                str(title)[:300],
                                severity,
                                str(confidence),
                                str(details)[:3000],
                                self.now()
                            )
                        )

                        if cursor.rowcount > 0:
                            discovered += 1

                conn.commit()

            finally:
                conn.close()

            self.refresh()

            QMessageBox.information(
                self,
                "Security Scan Complete",
                f"New alerts discovered: {discovered}\n\n"
                "Existing alerts were not duplicated."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Finding Scan Error",
                str(error)
            )

        finally:
            self.scan_button.setEnabled(True)

    # ==================================================
    # INCIDENT MANAGEMENT
    # ==================================================

    def create_incident(self):

        title, accepted = QInputDialog.getText(
            self,
            "Create Incident",
            "Incident title:"
        )

        if not accepted or not title.strip():
            return

        description, accepted = QInputDialog.getMultiLineText(
            self,
            "Incident Description",
            "Describe the incident:"
        )

        if not accepted:
            return

        severity, accepted = QInputDialog.getItem(
            self,
            "Incident Severity",
            "Select severity:",
            self.SEVERITY_LEVELS,
            2,
            False
        )

        if not accepted:
            return

        try:
            conn = self.connection()

            try:
                timestamp = self.now()

                cursor = conn.execute(
                    """
                    INSERT INTO response_incidents
                    (
                        title,
                        description,
                        severity,
                        status,
                        source,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, 'Open', 'Manual', ?, ?)
                    """,
                    (
                        title.strip(),
                        description,
                        severity,
                        timestamp,
                        timestamp
                    )
                )

                incident_id = cursor.lastrowid

                conn.execute(
                    """
                    INSERT INTO response_actions
                    (
                        incident_id,
                        action_type,
                        details,
                        performed_by,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        "INCIDENT_CREATED",
                        "Incident created manually.",
                        "Investigator",
                        timestamp
                    )
                )

                conn.commit()

            finally:
                conn.close()

            self.refresh()

            QMessageBox.information(
                self,
                "Incident Created",
                f"Incident #{incident_id} created successfully."
            )

        except Exception as error:
            QMessageBox.critical(
                self,
                "Incident Creation Error",
                str(error)
            )

    def create_incident_from_alert(self):

        if self.selected_alert_id is None:
            QMessageBox.warning(
                self,
                "Select Alert",
                "Select a security alert first."
            )
            return

        conn = self.connection()

        try:
            alert = conn.execute(
                """
                SELECT * FROM response_alerts
                WHERE id=?
                """,
                (self.selected_alert_id,)
            ).fetchone()

            if alert is None:
                return

            timestamp = self.now()

            cursor = conn.execute(
                """
                INSERT INTO response_incidents
                (
                    title,
                    description,
                    severity,
                    status,
                    source,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, 'Open', ?, ?, ?)
                """,
                (
                    alert["title"],
                    alert["details"],
                    alert["severity"],
                    alert["source_table"],
                    timestamp,
                    timestamp
                )
            )

            incident_id = cursor.lastrowid

            conn.execute(
                """
                INSERT INTO response_actions
                (
                    incident_id,
                    action_type,
                    details,
                    performed_by,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    "INCIDENT_CREATED_FROM_ALERT",
                    (
                        f"Created from alert #{alert['id']} "
                        f"({alert['source_table']})."
                    ),
                    "Investigator",
                    timestamp
                )
            )

            conn.execute(
                """
                UPDATE response_alerts
                SET status='Incident Created'
                WHERE id=?
                """,
                (self.selected_alert_id,)
            )

            conn.commit()

        except Exception as error:
            conn.rollback()

            QMessageBox.critical(
                self,
                "Incident Creation Error",
                str(error)
            )

        finally:
            conn.close()

        self.refresh()

    # ==================================================
    # RESPONSE ACTIONS
    # ==================================================

    def add_response_action(self):

        if self.selected_incident_id is None:
            QMessageBox.warning(
                self,
                "Select Incident",
                "Select an incident before adding an action."
            )
            return

        action_types = [
            "Investigation Note",
            "Evidence Preservation",
            "Threat Correlation",
            "Containment Recommendation",
            "Remediation Recommendation",
            "False Positive Review",
            "Resolution Note"
        ]

        action_type, accepted = QInputDialog.getItem(
            self,
            "Response Action",
            "Action type:",
            action_types,
            0,
            False
        )

        if not accepted:
            return

        details, accepted = QInputDialog.getMultiLineText(
            self,
            "Response Details",
            "Describe the action or recommendation:"
        )

        if not accepted or not details.strip():
            return

        self.record_action(
            self.selected_incident_id,
            action_type,
            details.strip()
        )

        self.refresh()

    def record_action(
        self,
        incident_id,
        action_type,
        details
    ):

        conn = self.connection()

        try:
            timestamp = self.now()

            conn.execute(
                """
                INSERT INTO response_actions
                (
                    incident_id,
                    action_type,
                    details,
                    performed_by,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    action_type,
                    details,
                    "Investigator",
                    timestamp
                )
            )

            conn.execute(
                """
                UPDATE response_incidents
                SET updated_at=?
                WHERE id=?
                """,
                (timestamp, incident_id)
            )

            conn.commit()

        finally:
            conn.close()

    def update_incident_status(self):

        if self.selected_incident_id is None:
            QMessageBox.warning(
                self,
                "Select Incident",
                "Select an incident first."
            )
            return

        status, accepted = QInputDialog.getItem(
            self,
            "Update Incident Status",
            "New status:",
            self.STATUSES,
            0,
            False
        )

        if not accepted:
            return

        conn = self.connection()

        try:
            timestamp = self.now()

            conn.execute(
                """
                UPDATE response_incidents
                SET status=?, updated_at=?
                WHERE id=?
                """,
                (
                    status,
                    timestamp,
                    self.selected_incident_id
                )
            )

            conn.execute(
                """
                INSERT INTO response_actions
                (
                    incident_id,
                    action_type,
                    details,
                    performed_by,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    self.selected_incident_id,
                    "STATUS_CHANGED",
                    f"Incident status changed to {status}.",
                    "Investigator",
                    timestamp
                )
            )

            conn.commit()

        finally:
            conn.close()

        self.refresh()

    # ==================================================
    # EVIDENCE LINKING
    # ==================================================

    def link_evidence(self):

        if self.selected_incident_id is None:
            QMessageBox.warning(
                self,
                "Select Incident",
                "Select an incident first."
            )
            return

        evidence_id, accepted = QInputDialog.getInt(
            self,
            "Link Evidence",
            "Enter Evidence Vault ID:",
            1,
            1,
            2147483647
        )

        if not accepted:
            return

        notes, accepted = QInputDialog.getText(
            self,
            "Evidence Notes",
            "Evidence relevance or notes:"
        )

        if not accepted:
            return

        conn = self.connection()

        try:

            if not self.table_exists(conn, "evidence_items"):
                raise RuntimeError(
                    "Evidence Vault table was not found."
                )

            evidence_columns = self.table_columns(
                conn,
                "evidence_items"
            )

            if "id" not in evidence_columns:
                raise RuntimeError(
                    "Evidence Vault does not expose an ID column."
                )

            evidence = conn.execute(
                """
                SELECT id FROM evidence_items
                WHERE id=?
                """,
                (evidence_id,)
            ).fetchone()

            if evidence is None:
                raise ValueError(
                    f"Evidence ID {evidence_id} does not exist."
                )

            conn.execute(
                """
                INSERT OR IGNORE INTO response_evidence_links
                (
                    incident_id,
                    evidence_id,
                    notes,
                    created_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    self.selected_incident_id,
                    evidence_id,
                    notes,
                    self.now()
                )
            )

            conn.execute(
                """
                UPDATE response_incidents
                SET updated_at=?
                WHERE id=?
                """,
                (
                    self.now(),
                    self.selected_incident_id
                )
            )

            conn.commit()

        except Exception as error:
            conn.rollback()

            QMessageBox.warning(
                self,
                "Evidence Linking Error",
                str(error)
            )

            return

        finally:
            conn.close()

        self.record_action(
            self.selected_incident_id,
            "EVIDENCE_LINKED",
            f"Evidence Vault record #{evidence_id} linked. {notes}"
        )

        self.refresh()

        QMessageBox.information(
            self,
            "Evidence Linked",
            f"Evidence #{evidence_id} linked to the incident."
        )

    # ==================================================
    # TABLE SELECTION
    # ==================================================

    def on_alert_selected(self):

        row = self.alert_table.currentRow()

        if row < 0:
            self.selected_alert_id = None
            return

        item = self.alert_table.item(row, 0)

        if item:
            self.selected_alert_id = item.data(
                Qt.ItemDataRole.UserRole
            )

    def on_incident_selected(self):

        row = self.incident_table.currentRow()

        if row < 0:
            self.selected_incident_id = None
            return

        item = self.incident_table.item(row, 0)

        if item is None:
            return

        self.selected_incident_id = item.data(
            Qt.ItemDataRole.UserRole
        )

        self.load_incident_details()

    # ==================================================
    # INCIDENT DETAILS
    # ==================================================

    def load_incident_details(self):

        if self.selected_incident_id is None:
            return

        conn = self.connection()

        try:
            incident = conn.execute(
                """
                SELECT * FROM response_incidents
                WHERE id=?
                """,
                (self.selected_incident_id,)
            ).fetchone()

            if incident is None:
                return

            actions = conn.execute(
                """
                SELECT * FROM response_actions
                WHERE incident_id=?
                ORDER BY id DESC
                """,
                (self.selected_incident_id,)
            ).fetchall()

            evidence = conn.execute(
                """
                SELECT * FROM response_evidence_links
                WHERE incident_id=?
                ORDER BY id DESC
                """,
                (self.selected_incident_id,)
            ).fetchall()

        finally:
            conn.close()

        lines = [
            f"INCIDENT #{incident['id']}",
            f"Title: {incident['title']}",
            f"Severity: {incident['severity']}",
            f"Status: {incident['status']}",
            f"Source: {incident['source']}",
            f"Created: {incident['created_at']}",
            f"Updated: {incident['updated_at']}",
            "",
            "DESCRIPTION",
            incident["description"] or "No description recorded.",
            "",
            f"RESPONSE HISTORY ({len(actions)} actions)"
        ]

        for action in actions:
            lines.extend([
                "",
                f"[{action['created_at']}] "
                f"{action['action_type']}",
                action["details"]
            ])

        lines.extend([
            "",
            f"LINKED EVIDENCE ({len(evidence)} records)"
        ])

        for item in evidence:
            lines.append(
                f"Evidence ID: {item['evidence_id']} | "
                f"{item['notes']}"
            )

        self.details_box.setPlainText("\n".join(lines))

    # ==================================================
    # PLAYBOOKS
    # ==================================================

    def load_playbooks(self):

        self.playbook_combo.clear()

        conn = self.connection()

        try:
            rows = conn.execute(
                """
                SELECT id, name
                FROM response_playbooks
                ORDER BY id
                """
            ).fetchall()

            for row in rows:
                self.playbook_combo.addItem(
                    row["name"],
                    row["id"]
                )

        finally:
            conn.close()

    def show_playbook(self):

        playbook_id = self.playbook_combo.currentData()

        if playbook_id is None:
            return

        conn = self.connection()

        try:
            row = conn.execute(
                """
                SELECT * FROM response_playbooks
                WHERE id=?
                """,
                (playbook_id,)
            ).fetchone()

        finally:
            conn.close()

        if row is None:
            return

        steps = json.loads(row["steps"])

        message = (
            f"{row['name']}\n"
            f"Severity: {row['severity']}\n\n"
            + "\n".join(
                f"{index + 1}. {step}"
                for index, step in enumerate(steps)
            )
        )

        QMessageBox.information(
            self,
            "Incident Response Playbook",
            message
        )

    # ==================================================
    # DASHBOARD REFRESH
    # ==================================================

    def refresh(self):

        conn = self.connection()

        try:

            total = conn.execute(
                "SELECT COUNT(*) FROM response_incidents"
            ).fetchone()[0]

            open_count = conn.execute(
                """
                SELECT COUNT(*) FROM response_incidents
                WHERE status IN ('Open', 'Investigating')
                """
            ).fetchone()[0]

            critical = conn.execute(
                """
                SELECT COUNT(*) FROM response_incidents
                WHERE severity='Critical'
                AND status NOT IN ('Resolved', 'Closed')
                """
            ).fetchone()[0]

            new_alerts = conn.execute(
                """
                SELECT COUNT(*) FROM response_alerts
                WHERE status='New'
                """
            ).fetchone()[0]

            incidents = conn.execute(
                """
                SELECT * FROM response_incidents
                ORDER BY id DESC
                """
            ).fetchall()

            alerts = conn.execute(
                """
                SELECT * FROM response_alerts
                ORDER BY id DESC
                """
            ).fetchall()

        finally:
            conn.close()

        self.metric_labels["Total Incidents"].setText(
            str(total)
        )

        self.metric_labels["Open Incidents"].setText(
            str(open_count)
        )

        self.metric_labels["Critical Incidents"].setText(
            str(critical)
        )

        self.metric_labels["New Alerts"].setText(
            str(new_alerts)
        )

        self.populate_alert_table(alerts)
        self.populate_incident_table(incidents)
        self.load_playbooks()

        if self.selected_incident_id is not None:
            self.load_incident_details()

    def populate_alert_table(self, rows):

        self.alert_table.setSortingEnabled(False)
        self.alert_table.setRowCount(0)

        for row_index, record in enumerate(rows):

            self.alert_table.insertRow(row_index)

            values = [
                record["id"],
                record["source_table"],
                record["title"],
                record["severity"],
                record["confidence"],
                record["status"],
                record["created_at"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                if column == 0:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        record["id"]
                    )

                self.alert_table.setItem(
                    row_index,
                    column,
                    item
                )

        self.alert_table.setSortingEnabled(True)

    def populate_incident_table(self, rows):

        self.incident_table.setSortingEnabled(False)
        self.incident_table.setRowCount(0)

        for row_index, record in enumerate(rows):

            self.incident_table.insertRow(row_index)

            values = [
                record["id"],
                record["title"],
                record["severity"],
                record["status"],
                record["source"],
                record["created_at"],
                record["updated_at"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                if column == 0:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        record["id"]
                    )

                self.incident_table.setItem(
                    row_index,
                    column,
                    item
                )

        self.incident_table.setSortingEnabled(True)

    # ==================================================
    # REPORT DATA
    # ==================================================

    def get_report_data(self):

        conn = self.connection()

        try:

            incidents = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM response_incidents
                    ORDER BY id DESC
                    """
                ).fetchall()
            ]

            actions = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM response_actions
                    ORDER BY id DESC
                    """
                ).fetchall()
            ]

            evidence = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM response_evidence_links
                    ORDER BY id DESC
                    """
                ).fetchall()
            ]

            alerts = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM response_alerts
                    ORDER BY id DESC
                    """
                ).fetchall()
            ]

        finally:
            conn.close()

        return {
            "generated_at": self.now(),
            "application": "DroneGuard X",
            "report": "Incident Response Report",
            "incidents": incidents,
            "response_actions": actions,
            "evidence_links": evidence,
            "security_alerts": alerts
        }

    # ==================================================
    # EXPORT JSON
    # ==================================================

    def export_json(self):

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Incident Report",
            "DroneGuard_Incident_Report.json",
            "JSON Files (*.json)"
        )

        if not path:
            return

        try:
            data = self.get_report_data()

            Path(path).write_text(
                json.dumps(data, indent=4, default=str),
                encoding="utf-8"
            )

            QMessageBox.information(
                self,
                "Export Complete",
                f"JSON report saved:\n{path}"
            )

        except Exception as error:
            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )

    # ==================================================
    # EXPORT CSV
    # ==================================================

    def export_csv(self):

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Incident CSV",
            "DroneGuard_Incident_Report.csv",
            "CSV Files (*.csv)"
        )

        if not path:
            return

        try:
            data = self.get_report_data()

            with open(
                path,
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([
                    "Record Type",
                    "ID",
                    "Incident ID",
                    "Title / Action",
                    "Severity / Type",
                    "Status / Details",
                    "Created At"
                ])

                for item in data["incidents"]:
                    writer.writerow([
                        "Incident",
                        item["id"],
                        item["id"],
                        item["title"],
                        item["severity"],
                        item["status"],
                        item["created_at"]
                    ])

                for item in data["response_actions"]:
                    writer.writerow([
                        "Response Action",
                        item["id"],
                        item["incident_id"],
                        item["action_type"],
                        "",
                        item["details"],
                        item["created_at"]
                    ])

                for item in data["evidence_links"]:
                    writer.writerow([
                        "Evidence Link",
                        item["id"],
                        item["incident_id"],
                        f"Evidence #{item['evidence_id']}",
                        "",
                        item["notes"],
                        item["created_at"]
                    ])

                for item in data["security_alerts"]:
                    writer.writerow([
                        "Security Alert",
                        item["id"],
                        "",
                        item["title"],
                        item["severity"],
                        item["status"],
                        item["created_at"]
                    ])

            QMessageBox.information(
                self,
                "Export Complete",
                f"CSV report saved:\n{path}"
            )

        except Exception as error:
            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )

    # ==================================================
    # EXPORT PDF
    # ==================================================

    def export_pdf(self):

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Incident PDF",
            "DroneGuard_Incident_Report.pdf",
            "PDF Files (*.pdf)"
        )

        if not path:
            return

        try:

            data = self.get_report_data()

            html = [
                """
                <html>
                <head>
                <style>
                    body {
                        font-family: Arial;
                        color: #17212b;
                        font-size: 10pt;
                    }
                    h1 { color: #183b50; }
                    h2 {
                        color: #176b59;
                        border-bottom: 1px solid #ccc;
                    }
                    .meta { color: #566; }
                    .item {
                        margin-bottom: 12px;
                        padding: 8px;
                        border-bottom: 1px solid #ddd;
                    }
                </style>
                </head>
                <body>
                <h1>DroneGuard X</h1>
                <h2>Incident Response Report</h2>
                """
            ]

            html.append(
                f"<p class='meta'>Generated: "
                f"{data['generated_at']}</p>"
            )

            html.append(
                f"<p>Total incidents: "
                f"{len(data['incidents'])}</p>"
            )

            html.append(
                f"<p>Total alerts: "
                f"{len(data['security_alerts'])}</p>"
            )

            html.append("<h2>Incidents</h2>")

            for item in data["incidents"]:

                html.append(
                    "<div class='item'>"
                    f"<b>#{item['id']} - {item['title']}</b><br>"
                    f"Severity: {item['severity']}<br>"
                    f"Status: {item['status']}<br>"
                    f"Source: {item['source']}<br>"
                    f"Created: {item['created_at']}<br>"
                    f"Description: {item['description']}"
                    "</div>"
                )

            html.append("<h2>Response Actions</h2>")

            for item in data["response_actions"]:

                html.append(
                    "<div class='item'>"
                    f"Incident #{item['incident_id']}<br>"
                    f"<b>{item['action_type']}</b><br>"
                    f"{item['details']}<br>"
                    f"{item['created_at']}"
                    "</div>"
                )

            html.append("<h2>Linked Evidence</h2>")

            for item in data["evidence_links"]:

                html.append(
                    "<div class='item'>"
                    f"Incident #{item['incident_id']}<br>"
                    f"Evidence #{item['evidence_id']}<br>"
                    f"{item['notes']}<br>"
                    f"{item['created_at']}"
                    "</div>"
                )

            html.append("</body></html>")

            printer = QPrinter(
                QPrinter.PrinterMode.HighResolution
            )

            printer.setOutputFormat(
                QPrinter.OutputFormat.PdfFormat
            )

            printer.setOutputFileName(path)

            document = QTextDocument()
            document.setHtml("".join(html))
            document.print_(printer)

            QMessageBox.information(
                self,
                "PDF Export Complete",
                f"PDF report saved:\n{path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "PDF Export Error",
                str(error)
            )