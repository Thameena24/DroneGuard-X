
import csv
import hashlib
import ipaddress
import json
import math
import re
import sqlite3

from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QFrame, QTableWidget,
    QTableWidgetItem, QHeaderView, QLineEdit,
    QComboBox, QTextEdit, QMessageBox, QInputDialog,
    QFileDialog, QTabWidget, QAbstractItemView
)


# ============================================================
# THREAT INTELLIGENCE ENGINE
# ============================================================

SEVERITY_WEIGHTS = {
    "LOW": 4,
    "MEDIUM": 10,
    "HIGH": 20,
    "CRITICAL": 30
}

SUSPICIOUS_COMMANDS = (
    "MAV_CMD_DO_SET_MODE",
    "MAV_CMD_COMPONENT_ARM_DISARM",
    "MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN",
    "MAV_CMD_DO_FLIGHTTERMINATION",
    "MAV_CMD_DO_SET_HOME",
    "MAV_CMD_DO_PARACHUTE",
    "MAV_CMD_PREFLIGHT_CALIBRATION",
    "COMMAND_LONG",
    "COMMAND_INT",
    "PARAM_SET",
    "FTP",
    "SHELL",
    "REBOOT",
    "FLIGHT_TERMINATION",
    "FORCE_DISARM"
)


def calculate_threat_score(findings):
    score = 0

    for finding in findings:
        severity = str(
            finding.get("severity", "LOW")
        ).upper()

        try:
            confidence = max(
                0, min(100, int(finding.get("confidence", 50)))
            )
        except (ValueError, TypeError):
            confidence = 50

        score += SEVERITY_WEIGHTS.get(severity, 4) * (
            confidence / 100
        )

    score = min(100, round(score))

    if score >= 70:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    return score, level


def haversine_distance(lat1, lon1, lat2, lon2):
    radius = 6371000

    lat1 = math.radians(float(lat1))
    lon1 = math.radians(float(lon1))
    lat2 = math.radians(float(lat2))
    lon2 = math.radians(float(lon2))

    dlat = lat2 - lat1
    dlon = lon2 - lon1

    value = (
        math.sin(dlat / 2) ** 2
        + math.cos(lat1) * math.cos(lat2)
        * math.sin(dlon / 2) ** 2
    )

    return radius * 2 * math.atan2(
        math.sqrt(value), math.sqrt(1 - value)
    )


# ============================================================
# MAIN PAGE
# ============================================================

class ThreatIntelligencePage(QWidget):

    def __init__(self, database):
        super().__init__()

        self.db = database
        self.selected_correlation = None
        self.selected_detection = None

        self.build_database()
        self.build_ui()
        self.refresh()

    # ========================================================
    # DATABASE
    # ========================================================

    def build_database(self):
        connection = self.db.connect()

        try:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS threat_indicators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_type TEXT NOT NULL,
                    indicator_value TEXT NOT NULL,
                    severity TEXT DEFAULT 'MEDIUM',
                    confidence INTEGER DEFAULT 50,
                    source TEXT DEFAULT 'MANUAL',
                    description TEXT DEFAULT '',
                    status TEXT DEFAULT 'ACTIVE',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(indicator_type, indicator_value)
                );

                CREATE TABLE IF NOT EXISTS security_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    category TEXT DEFAULT 'GENERAL',
                    severity TEXT DEFAULT 'MEDIUM',
                    status TEXT DEFAULT 'OPEN',
                    confidence INTEGER DEFAULT 50,
                    description TEXT DEFAULT '',
                    response_notes TEXT DEFAULT '',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS incident_timeline (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(incident_id)
                        REFERENCES security_incidents(id)
                );

                CREATE TABLE IF NOT EXISTS incident_indicators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    indicator_id INTEGER NOT NULL,
                    UNIQUE(incident_id, indicator_id),
                    FOREIGN KEY(incident_id)
                        REFERENCES security_incidents(id),
                    FOREIGN KEY(indicator_id)
                        REFERENCES threat_indicators(id)
                );

                CREATE TABLE IF NOT EXISTS threat_correlations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_id INTEGER NOT NULL,
                    source_table TEXT NOT NULL,
                    source_record_id TEXT,
                    matched_value TEXT,
                    severity TEXT DEFAULT 'LOW',
                    confidence INTEGER DEFAULT 50,
                    description TEXT DEFAULT '',
                    risk_score INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(indicator_id)
                        REFERENCES threat_indicators(id)
                );

                CREATE TABLE IF NOT EXISTS threat_detection_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    signature TEXT UNIQUE,
                    category TEXT NOT NULL,
                    source_table TEXT DEFAULT '',
                    source_record_id TEXT DEFAULT '',
                    severity TEXT DEFAULT 'LOW',
                    confidence INTEGER DEFAULT 50,
                    risk_score INTEGER DEFAULT 0,
                    risk_level TEXT DEFAULT 'LOW',
                    title TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS incident_evidence_links (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    evidence_id INTEGER NOT NULL,
                    details TEXT DEFAULT '',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(incident_id, evidence_id)
                );

                CREATE INDEX IF NOT EXISTS idx_threat_type
                ON threat_indicators(indicator_type);

                CREATE INDEX IF NOT EXISTS idx_incident_status
                ON security_incidents(status);

                CREATE INDEX IF NOT EXISTS idx_correlation_indicator
                ON threat_correlations(indicator_id);

                CREATE INDEX IF NOT EXISTS idx_detection_category
                ON threat_detection_events(category);

                CREATE INDEX IF NOT EXISTS idx_detection_risk
                ON threat_detection_events(risk_score);
            """)

            connection.commit()

        finally:
            connection.close()

    def query(self, sql, parameters=(), fetch=True):
        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            cursor = connection.execute(sql, parameters)

            if fetch:
                return cursor.fetchall()

            connection.commit()
            return cursor.lastrowid

        finally:
            connection.close()

    # ========================================================
    # UI
    # ========================================================

    def build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(13)

        title = QLabel("Advanced Threat Intelligence")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Drone threat monitoring, IOC correlation, flight "
            "anomaly intelligence and incident response."
        )
        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(subtitle)

        metrics = QGridLayout()
        metrics.setSpacing(10)

        self.indicator_metric = self.create_metric(
            metrics, 0, "THREAT INDICATORS"
        )
        self.incident_metric = self.create_metric(
            metrics, 1, "TOTAL INCIDENTS"
        )
        self.open_metric = self.create_metric(
            metrics, 2, "OPEN INCIDENTS"
        )
        self.critical_metric = self.create_metric(
            metrics, 3, "CRITICAL INCIDENTS"
        )
        self.correlation_metric = self.create_metric(
            metrics, 4, "CORRELATIONS"
        )
        self.detection_metric = self.create_metric(
            metrics, 5, "DETECTION EVENTS"
        )

        layout.addLayout(metrics)

        actions = QHBoxLayout()

        buttons = [
            ("＋ Add Indicator", self.add_indicator),
            ("＋ Create Incident", self.add_incident),
            ("Run Threat Scan", self.run_threat_scan),
            ("Run IOC Correlation", self.run_correlation),
            ("Refresh", self.refresh),
            ("Export Intelligence", self.export_data)
        ]

        for label, callback in buttons:
            button = QPushButton(label)
            button.setObjectName("PrimaryButton")
            button.clicked.connect(callback)
            actions.addWidget(button)

        actions.addStretch()
        layout.addLayout(actions)

        self.status_label = QLabel(
            "Threat intelligence database ready."
        )
        self.status_label.setObjectName("Subtitle")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self.build_indicator_tab()
        self.build_incident_tab()
        self.build_timeline_tab()
        self.build_details_tab()
        self.build_correlation_tab()
        self.build_detection_tab()
        self.build_analytics_tab()

    # Renamed to avoid overriding QWidget.metric()
    def create_metric(self, parent, column, heading):
        frame = QFrame()
        frame.setObjectName("Panel")

        box = QVBoxLayout(frame)
        box.setContentsMargins(13, 12, 13, 12)

        label = QLabel(heading)
        label.setObjectName("Subtitle")

        value_label = QLabel("0")
        value_label.setObjectName("MetricValue")

        box.addWidget(label)
        box.addWidget(value_label)

        parent.addWidget(frame, 0, column)
        return value_label

    # ========================================================
    # TABLE HELPERS
    # ========================================================

    @staticmethod
    def configure_table(table):
        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        table.setAlternatingRowColors(True)
        table.setWordWrap(True)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

    @staticmethod
    def add_table_row(table, values):
        row = table.rowCount()
        table.insertRow(row)

        for column, value in enumerate(values):
            item = QTableWidgetItem(str(value or ""))
            item.setToolTip(str(value or ""))
            table.setItem(row, column, item)

        table.resizeRowsToContents()

    # ========================================================
    # INDICATOR TAB
    # ========================================================

    def build_indicator_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        self.ioc_search = QLineEdit()
        self.ioc_search.setPlaceholderText(
            "Search indicators, type, source or description..."
        )
        self.ioc_search.textChanged.connect(
            self.filter_indicators
        )
        layout.addWidget(self.ioc_search)

        self.ioc_table = QTableWidget(0, 7)
        self.ioc_table.setHorizontalHeaderLabels([
            "ID", "Type", "Indicator", "Severity",
            "Confidence", "Source", "Status"
        ])
        self.configure_table(self.ioc_table)
        layout.addWidget(self.ioc_table)

        buttons = QHBoxLayout()

        deactivate = QPushButton("Deactivate Indicator")
        deactivate.clicked.connect(self.deactivate_indicator)

        activate = QPushButton("Activate Indicator")
        activate.clicked.connect(self.activate_indicator)

        buttons.addWidget(deactivate)
        buttons.addWidget(activate)
        buttons.addStretch()

        layout.addLayout(buttons)
        self.tabs.addTab(page, "Threat Indicators")

    # ========================================================
    # INCIDENT TAB
    # ========================================================

    def build_incident_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        self.incident_table = QTableWidget(0, 7)
        self.incident_table.setHorizontalHeaderLabels([
            "ID", "Title", "Category", "Severity",
            "Confidence", "Status", "Created"
        ])
        self.configure_table(self.incident_table)
        self.incident_table.itemSelectionChanged.connect(
            self.load_incident_details
        )
        layout.addWidget(self.incident_table)

        controls = QHBoxLayout()

        self.incident_status = QComboBox()
        self.incident_status.addItems([
            "OPEN", "INVESTIGATING", "CONTAINED",
            "RESOLVED", "CLOSED"
        ])

        update = QPushButton("Update Incident Status")
        update.clicked.connect(self.update_incident_status)

        controls.addWidget(QLabel("New status:"))
        controls.addWidget(self.incident_status)
        controls.addWidget(update)
        controls.addStretch()

        layout.addLayout(controls)
        self.tabs.addTab(page, "Incident Management")

    # ========================================================
    # TIMELINE TAB
    # ========================================================

    def build_timeline_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        self.timeline_table = QTableWidget(0, 3)
        self.timeline_table.setHorizontalHeaderLabels([
            "Timestamp", "Action", "Details"
        ])
        self.configure_table(self.timeline_table)

        layout.addWidget(self.timeline_table)
        self.tabs.addTab(page, "Investigation Timeline")

    # ========================================================
    # INCIDENT DETAILS AND EVIDENCE
    # ========================================================

    def build_details_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        self.incident_details = QTextEdit()
        self.incident_details.setReadOnly(True)
        self.incident_details.setPlaceholderText(
            "Select an incident to inspect its details."
        )
        layout.addWidget(self.incident_details)

        note_row = QHBoxLayout()

        self.note_input = QLineEdit()
        self.note_input.setPlaceholderText(
            "Enter investigation or response note..."
        )

        add_note = QPushButton("Add Investigation Note")
        add_note.clicked.connect(self.add_incident_note)

        note_row.addWidget(self.note_input, 1)
        note_row.addWidget(add_note)
        layout.addLayout(note_row)

        evidence_row = QHBoxLayout()

        link_evidence = QPushButton("Link Evidence to Incident")
        link_evidence.clicked.connect(self.link_incident_evidence)

        evidence_row.addWidget(link_evidence)
        evidence_row.addStretch()

        layout.addLayout(evidence_row)

        self.evidence_links_table = QTableWidget(0, 4)
        self.evidence_links_table.setHorizontalHeaderLabels([
            "Evidence ID", "File Name", "Details", "Linked At"
        ])
        self.configure_table(self.evidence_links_table)
        layout.addWidget(self.evidence_links_table)

        self.tabs.addTab(page, "Incident Details")

    # ========================================================
    # CORRELATION TAB
    # ========================================================

    def build_correlation_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        heading = QLabel("CROSS-MODULE THREAT CORRELATION")
        heading.setObjectName("SectionTitle")
        layout.addWidget(heading)

        description = QLabel(
            "Compare active threat indicators against collected "
            "network, firmware and forensic findings."
        )
        description.setObjectName("Subtitle")
        description.setWordWrap(True)
        layout.addWidget(description)

        controls = QHBoxLayout()

        run = QPushButton("RUN CORRELATION")
        run.setObjectName("PrimaryButton")
        run.clicked.connect(self.run_correlation)

        create = QPushButton("CREATE INCIDENT FROM MATCH")
        create.clicked.connect(
            self.create_incident_from_correlation
        )

        refresh = QPushButton("REFRESH RESULTS")
        refresh.clicked.connect(self.refresh_correlations)

        controls.addWidget(run)
        controls.addWidget(create)
        controls.addWidget(refresh)
        controls.addStretch()
        layout.addLayout(controls)

        self.correlation_table = QTableWidget(0, 7)
        self.correlation_table.setHorizontalHeaderLabels([
            "ID", "Indicator", "Source", "Record",
            "Severity", "Confidence", "Risk Score"
        ])
        self.configure_table(self.correlation_table)
        self.correlation_table.itemSelectionChanged.connect(
            self.select_correlation
        )
        layout.addWidget(self.correlation_table)

        self.correlation_details = QTextEdit()
        self.correlation_details.setReadOnly(True)
        self.correlation_details.setMaximumHeight(130)
        layout.addWidget(self.correlation_details)

        self.tabs.addTab(page, "Threat Correlation")

    # ========================================================
    # DETECTION TAB
    # ========================================================

    def build_detection_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        heading = QLabel("DRONE THREAT DETECTION")
        heading.setObjectName("SectionTitle")
        layout.addWidget(heading)

        description = QLabel(
            "Analyze stored flight telemetry and network, firmware "
            "and forensic findings for suspicious indicators."
        )
        description.setObjectName("Subtitle")
        description.setWordWrap(True)
        layout.addWidget(description)

        controls = QHBoxLayout()

        scan = QPushButton("RUN FULL THREAT SCAN")
        scan.setObjectName("PrimaryButton")
        scan.clicked.connect(self.run_threat_scan)

        create = QPushButton("CREATE INCIDENT FROM EVENT")
        create.clicked.connect(
            self.create_incident_from_detection
        )

        refresh = QPushButton("REFRESH EVENTS")
        refresh.clicked.connect(self.refresh_detections)

        controls.addWidget(scan)
        controls.addWidget(create)
        controls.addWidget(refresh)
        controls.addStretch()
        layout.addLayout(controls)

        self.detection_table = QTableWidget(0, 7)
        self.detection_table.setHorizontalHeaderLabels([
            "ID", "Category", "Title", "Severity",
            "Confidence", "Risk", "Source"
        ])
        self.configure_table(self.detection_table)
        self.detection_table.itemSelectionChanged.connect(
            self.select_detection
        )
        layout.addWidget(self.detection_table)

        self.detection_details = QTextEdit()
        self.detection_details.setReadOnly(True)
        self.detection_details.setMaximumHeight(150)
        layout.addWidget(self.detection_details)

        self.tabs.addTab(page, "Threat Monitoring")

    # ========================================================
    # ANALYTICS TAB
    # ========================================================

    def build_analytics_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        heading = QLabel("THREAT ANALYTICS")
        heading.setObjectName("SectionTitle")
        layout.addWidget(heading)

        self.analytics_summary = QTextEdit()
        self.analytics_summary.setReadOnly(True)
        self.analytics_summary.setMinimumHeight(180)
        layout.addWidget(self.analytics_summary)

        refresh = QPushButton("REFRESH ANALYTICS")
        refresh.clicked.connect(self.refresh_analytics)
        layout.addWidget(refresh)

        self.analytics_table = QTableWidget(0, 3)
        self.analytics_table.setHorizontalHeaderLabels([
            "Category", "Event Count", "Highest Risk"
        ])
        self.configure_table(self.analytics_table)
        layout.addWidget(self.analytics_table)

        self.tabs.addTab(page, "Threat Analytics")

    # ========================================================
    # INDICATOR VALIDATION
    # ========================================================

    @staticmethod
    def validate_indicator(kind, value):
        value = value.strip()

        if not value:
            return False

        if kind == "IP":
            try:
                ipaddress.ip_address(value)
                return True
            except ValueError:
                return False

        if kind == "HASH":
            return bool(re.fullmatch(
                r"(?:[a-fA-F0-9]{32}|"
                r"[a-fA-F0-9]{40}|"
                r"[a-fA-F0-9]{64})",
                value
            ))

        if kind == "DOMAIN":
            return bool(re.fullmatch(
                r"(?=.{1,253}$)"
                r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                r"[A-Za-z0-9])?\.)+"
                r"[A-Za-z]{2,63}",
                value
            ))

        if kind == "URL":
            return bool(re.fullmatch(
                r"https?://[^\s]+",
                value,
                re.I
            ))

        return True

    # ========================================================
    # INDICATOR MANAGEMENT
    # ========================================================

    def add_indicator(self):
        kind, ok = QInputDialog.getItem(
            self, "Indicator Type", "Select indicator type:",
            ["IP", "DOMAIN", "URL", "HASH", "OTHER"],
            0, False
        )
        if not ok:
            return

        value, ok = QInputDialog.getText(
            self, "Indicator Value", "Enter indicator:"
        )
        if not ok:
            return

        value = value.strip()

        if not self.validate_indicator(kind, value):
            QMessageBox.warning(
                self, "Invalid Indicator",
                f"The supplied {kind} indicator is not valid."
            )
            return

        severity, ok = QInputDialog.getItem(
            self, "Threat Severity", "Select severity:",
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
            1, False
        )
        if not ok:
            return

        confidence, ok = QInputDialog.getInt(
            self, "Confidence", "Confidence percentage:",
            75, 0, 100, 5
        )
        if not ok:
            return

        description, ok = QInputDialog.getText(
            self, "Description",
            "Threat context or investigation notes:"
        )
        if not ok:
            return

        try:
            self.query(
                """
                INSERT INTO threat_indicators
                (indicator_type, indicator_value, severity,
                 confidence, source, description)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    kind, value, severity, confidence,
                    "MANUAL", description
                ),
                fetch=False
            )

            self.status_label.setText(
                f"Indicator registered: {value}"
            )
            self.refresh()

        except sqlite3.IntegrityError:
            QMessageBox.warning(
                self, "Duplicate Indicator",
                "This indicator already exists."
            )
        except Exception as error:
            QMessageBox.critical(
                self, "Indicator Error", str(error)
            )

    def deactivate_indicator(self):
        self.set_indicator_status("INACTIVE")

    def activate_indicator(self):
        self.set_indicator_status("ACTIVE")

    def set_indicator_status(self, status):
        row = self.ioc_table.currentRow()

        if row < 0:
            QMessageBox.warning(
                self, "Select Indicator",
                "Select an indicator first."
            )
            return

        indicator_id = int(
            self.ioc_table.item(row, 0).text()
        )

        self.query(
            "UPDATE threat_indicators SET status=? WHERE id=?",
            (status, indicator_id),
            fetch=False
        )
        self.refresh()

    # ========================================================
    # INCIDENT MANAGEMENT
    # ========================================================

    def add_incident(self):
        title, ok = QInputDialog.getText(
            self, "New Incident", "Incident title:"
        )
        if not ok or not title.strip():
            return

        category, ok = QInputDialog.getItem(
            self, "Incident Category", "Select category:",
            [
                "NETWORK", "FLIGHT", "GPS", "FIRMWARE",
                "EVIDENCE", "MALWARE", "GENERAL"
            ],
            6, False
        )
        if not ok:
            return

        severity, ok = QInputDialog.getItem(
            self, "Incident Severity", "Select severity:",
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
            1, False
        )
        if not ok:
            return

        confidence, ok = QInputDialog.getInt(
            self, "Confidence", "Assessment confidence:",
            50, 0, 100, 5
        )
        if not ok:
            return

        description, ok = QInputDialog.getMultiLineText(
            self, "Incident Description",
            "Describe the incident:"
        )
        if not ok:
            return

        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            cursor = connection.execute(
                """
                INSERT INTO security_incidents
                (title, category, severity, confidence, description)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    title.strip(), category, severity,
                    confidence, description
                )
            )

            incident_id = cursor.lastrowid

            connection.execute(
                """
                INSERT INTO incident_timeline
                (incident_id, action, details)
                VALUES (?, ?, ?)
                """,
                (
                    incident_id,
                    "INCIDENT_CREATED",
                    description or "Incident registered."
                )
            )

            connection.commit()

        finally:
            connection.close()

        self.refresh()

        QMessageBox.information(
            self, "Incident Created",
            f"Incident #{incident_id} created successfully."
        )

    def selected_incident_id(self):
        row = self.incident_table.currentRow()

        if row < 0:
            return None

        item = self.incident_table.item(row, 0)
        return int(item.text()) if item else None

    def update_incident_status(self):
        incident_id = self.selected_incident_id()

        if incident_id is None:
            QMessageBox.warning(
                self, "Select Incident",
                "Select an incident first."
            )
            return

        new_status = self.incident_status.currentText()

        self.query(
            """
            UPDATE security_incidents
            SET status=?, updated_at=CURRENT_TIMESTAMP
            WHERE id=?
            """,
            (new_status, incident_id),
            fetch=False
        )

        self.add_timeline_event(
            incident_id,
            "STATUS_UPDATED",
            f"Incident status changed to {new_status}."
        )

        self.refresh()
        self.status_label.setText(
            f"Incident #{incident_id} updated to {new_status}."
        )

    def add_timeline_event(self, incident_id, action, details):
        self.query(
            """
            INSERT INTO incident_timeline
            (incident_id, action, details)
            VALUES (?, ?, ?)
            """,
            (incident_id, action, details),
            fetch=False
        )

    def add_incident_note(self):
        incident_id = self.selected_incident_id()
        note = self.note_input.text().strip()

        if incident_id is None or not note:
            QMessageBox.warning(
                self, "Missing Information",
                "Select an incident and enter a note."
            )
            return

        self.query(
            """
            UPDATE security_incidents
            SET response_notes =
                CASE
                    WHEN response_notes IS NULL OR response_notes=''
                    THEN ?
                    ELSE response_notes || char(10) || ?
                END,
                updated_at=CURRENT_TIMESTAMP
            WHERE id=?
            """,
            (note, note, incident_id),
            fetch=False
        )

        self.add_timeline_event(
            incident_id, "INVESTIGATION_NOTE", note
        )

        self.note_input.clear()
        self.load_incident_details()
        self.load_timeline(incident_id)

    def load_incident_details(self):
        incident_id = self.selected_incident_id()

        if incident_id is None:
            return

        records = self.query(
            "SELECT * FROM security_incidents WHERE id=?",
            (incident_id,)
        )
        if not records:
            return

        incident = records[0]

        self.incident_details.setPlainText(
            f"INCIDENT #{incident['id']}\n"
            f"{incident['title']}\n\n"
            f"Category: {incident['category']}\n"
            f"Severity: {incident['severity']}\n"
            f"Confidence: {incident['confidence']}%\n"
            f"Status: {incident['status']}\n"
            f"Created: {incident['created_at']}\n"
            f"Updated: {incident['updated_at']}\n\n"
            f"DESCRIPTION\n{incident['description']}\n\n"
            f"RESPONSE NOTES\n{incident['response_notes']}"
        )

        self.incident_status.setCurrentText(
            incident["status"]
        )

        self.load_timeline(incident_id)
        self.load_evidence_links(incident_id)

    def load_timeline(self, incident_id):
        events = self.query(
            """
            SELECT created_at, action, details
            FROM incident_timeline
            WHERE incident_id=?
            ORDER BY id DESC
            """,
            (incident_id,)
        )

        self.timeline_table.setRowCount(0)

        for event in events:
            self.add_table_row(
                self.timeline_table,
                [
                    event["created_at"],
                    event["action"],
                    event["details"]
                ]
            )

    # ========================================================
    # EVIDENCE LINKING
    # ========================================================

    def link_incident_evidence(self):
        incident_id = self.selected_incident_id()

        if incident_id is None:
            QMessageBox.warning(
                self, "Select Incident",
                "Select an incident first."
            )
            return

        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            tables = {
                row["name"]
                for row in connection.execute(
                    """
                    SELECT name FROM sqlite_master
                    WHERE type='table'
                    """
                ).fetchall()
            }

            if "evidence_items" not in tables:
                QMessageBox.warning(
                    self, "Evidence Unavailable",
                    "The Evidence Vault table was not found."
                )
                return

            evidence = connection.execute(
                """
                SELECT id, file_name
                FROM evidence_items
                ORDER BY id DESC
                """
            ).fetchall()

        finally:
            connection.close()

        if not evidence:
            QMessageBox.information(
                self, "No Evidence",
                "Register evidence in the Evidence Vault first."
            )
            return

        options = [
            f"#{item['id']} - {item['file_name']}"
            for item in evidence
        ]

        selected, ok = QInputDialog.getItem(
            self, "Link Evidence",
            "Select evidence file:",
            options, 0, False
        )

        if not ok:
            return

        evidence_id = int(
            selected.split(" - ", 1)[0].replace("#", "")
        )

        details, ok = QInputDialog.getText(
            self, "Evidence Link",
            "Enter why this evidence is relevant:"
        )

        if not ok:
            return

        try:
            self.query(
                """
                INSERT OR IGNORE INTO incident_evidence_links
                (incident_id, evidence_id, details)
                VALUES (?, ?, ?)
                """,
                (incident_id, evidence_id, details),
                fetch=False
            )

            self.add_timeline_event(
                incident_id,
                "EVIDENCE_LINKED",
                f"Evidence #{evidence_id}: {details}"
            )

            self.load_evidence_links(incident_id)
            self.load_timeline(incident_id)

        except Exception as error:
            QMessageBox.critical(
                self, "Evidence Link Error", str(error)
            )

    def load_evidence_links(self, incident_id):
        rows = self.query(
            """
            SELECT
                l.evidence_id,
                l.details,
                l.created_at,
                COALESCE(e.file_name, 'Evidence record')
                    AS file_name
            FROM incident_evidence_links l
            LEFT JOIN evidence_items e
                ON e.id = l.evidence_id
            WHERE l.incident_id=?
            ORDER BY l.id DESC
            """,
            (incident_id,)
        )

        self.evidence_links_table.setRowCount(0)

        for item in rows:
            self.add_table_row(
                self.evidence_links_table,
                [
                    item["evidence_id"],
                    item["file_name"],
                    item["details"],
                    item["created_at"]
                ]
            )

    # ========================================================
    # CROSS-MODULE FINDING COLLECTION
    # ========================================================

    def get_existing_findings(self):
        results = []
        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            tables = {
                row["name"]
                for row in connection.execute(
                    """
                    SELECT name FROM sqlite_master
                    WHERE type='table'
                    """
                ).fetchall()
            }

            for table_name in (
                "findings",
                "network_findings",
                "firmware_findings"
            ):
                if table_name not in tables:
                    continue

                rows = connection.execute(
                    f'SELECT * FROM "{table_name}" '
                    'ORDER BY id DESC LIMIT 500'
                ).fetchall()

                for row in rows:
                    results.append({
                        "source": table_name.upper(),
                        "data": dict(row)
                    })

        except Exception:
            pass

        finally:
            connection.close()

        return results

    def get_flight_records(self):
        results = []
        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            tables = {
                row["name"]
                for row in connection.execute(
                    """
                    SELECT name FROM sqlite_master
                    WHERE type='table'
                    """
                ).fetchall()
            }

            if "flight_telemetry" not in tables:
                return results

            rows = connection.execute(
                """
                SELECT * FROM flight_telemetry
                ORDER BY flight_id, timestamp_s
                LIMIT 50000
                """
            ).fetchall()

            for row in rows:
                results.append(dict(row))

        except Exception:
            pass

        finally:
            connection.close()

        return results

    @staticmethod
    def searchable_record(data):
        return " ".join(
            str(value)
            for value in data.values()
            if value is not None
        ).lower()

    # ========================================================
    # THREAT EVENT STORAGE
    # ========================================================

    def save_detection(
        self, category, source, record_id, severity,
        confidence, title, details
    ):
        score, level = calculate_threat_score([{
            "severity": severity,
            "confidence": confidence
        }])

        signature_source = (
            f"{category}|{source}|{record_id}|{title}|{details}"
        )

        signature = hashlib.sha256(
            signature_source.encode("utf-8", errors="replace")
        ).hexdigest()

        self.query(
            """
            INSERT OR IGNORE INTO threat_detection_events (
                signature, category, source_table,
                source_record_id, severity, confidence,
                risk_score, risk_level, title, details
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                signature, category, source, str(record_id),
                severity, confidence, score, level,
                title, details
            ),
            fetch=False
        )

    # ========================================================
    # GPS AND FLIGHT ANOMALY DETECTION
    # ========================================================

    def detect_flight_anomalies(self):
        records = self.get_flight_records()

        grouped = {}

        for record in records:
            flight_id = record.get("flight_id", "UNKNOWN")
            grouped.setdefault(flight_id, []).append(record)

        total_events = 0

        for flight_id, telemetry in grouped.items():
            telemetry.sort(
                key=lambda item: float(
                    item.get("timestamp_s") or 0
                )
            )

            missing_gps = 0
            previous = None

            for item in telemetry:
                lat = item.get("latitude")
                lon = item.get("longitude")
                record_id = item.get("id", "")

                try:
                    valid_gps = (
                        lat is not None
                        and lon is not None
                        and -90 <= float(lat) <= 90
                        and -180 <= float(lon) <= 180
                        and not (
                            float(lat) == 0 and float(lon) == 0
                        )
                    )
                except (ValueError, TypeError):
                    valid_gps = False

                if not valid_gps:
                    missing_gps += 1

                    if missing_gps == 3:
                        self.save_detection(
                            "GPS_SIGNAL",
                            "FLIGHT_TELEMETRY",
                            record_id,
                            "MEDIUM",
                            65,
                            "Repeated GPS data unavailable",
                            (
                                f"Flight #{flight_id} contains "
                                "at least three consecutive telemetry "
                                "records with missing or invalid GPS."
                            )
                        )
                        total_events += 1

                    continue

                missing_gps = 0

                if previous is not None:
                    try:
                        old_time = float(
                            previous.get("timestamp_s") or 0
                        )
                        new_time = float(
                            item.get("timestamp_s") or 0
                        )
                        elapsed = new_time - old_time

                        old_lat = float(previous["latitude"])
                        old_lon = float(previous["longitude"])
                        new_lat = float(lat)
                        new_lon = float(lon)

                        if elapsed > 0:
                            distance = haversine_distance(
                                old_lat, old_lon, new_lat, new_lon
                            )
                            implied_speed = distance / elapsed

                            reported_speed = float(
                                item.get("speed_m_s") or 0
                            )

                            threshold = max(
                                80,
                                reported_speed * 4 + 20
                            )

                            if implied_speed > threshold:
                                self.save_detection(
                                    "GPS_ANOMALY",
                                    "FLIGHT_TELEMETRY",
                                    record_id,
                                    "HIGH",
                                    75,
                                    "Abnormal GPS position displacement",
                                    (
                                        f"Flight #{flight_id}: implied "
                                        f"position speed {implied_speed:.1f} "
                                        f"m/s; reported speed "
                                        f"{reported_speed:.1f} m/s. "
                                        "Review GPS integrity and timestamps."
                                    )
                                )
                                total_events += 1

                    except (ValueError, TypeError, KeyError):
                        pass

                previous = item

        return total_events

    # ========================================================
    # NETWORK / FIRMWARE / IOC DETECTION
    # ========================================================

    def detect_finding_anomalies(self):
        findings = self.get_existing_findings()
        total_events = 0

        indicators = self.query(
            """
            SELECT * FROM threat_indicators
            WHERE status='ACTIVE'
            """
        )

        for finding in findings:
            data = finding["data"]
            searchable = self.searchable_record(data)
            source = finding["source"]
            record_id = data.get("id", "")

            for command in SUSPICIOUS_COMMANDS:
                if command.lower() not in searchable:
                    continue

                self.save_detection(
                    "SUSPICIOUS_COMMAND",
                    source,
                    record_id,
                    "HIGH",
                    70,
                    f"Suspicious drone command indicator: {command}",
                    (
                        f"Command keyword {command} was observed in "
                        f"{source} record #{record_id}. "
                        "Verify whether this activity was authorized."
                    )
                )
                total_events += 1

            gps_terms = (
                "gps spoof",
                "gps interference",
                "gps jamming",
                "gnss loss",
                "gps denied",
                "position jump"
            )

            for term in gps_terms:
                if term in searchable:
                    self.save_detection(
                        "GPS_SIGNAL",
                        source,
                        record_id,
                        "HIGH",
                        70,
                        "GPS interference indicator",
                        (
                            f"GPS-related keyword '{term}' found in "
                            f"{source} record #{record_id}. "
                            "This is an indicator, not proof of jamming."
                        )
                    )
                    total_events += 1
                    break

            for indicator in indicators:
                value = str(
                    indicator["indicator_value"] or ""
                ).strip().lower()

                if len(value) < 4:
                    continue

                if value in searchable:
                    severity = str(
                        indicator["severity"] or "MEDIUM"
                    ).upper()

                    self.save_detection(
                        "IOC_MATCH",
                        source,
                        record_id,
                        severity,
                        int(indicator["confidence"] or 50),
                        f"Threat indicator match: {value}",
                        (
                            f"Active indicator {value} matched "
                            f"{source} record #{record_id}."
                        )
                    )
                    total_events += 1

        return total_events

    # ========================================================
    # FULL THREAT SCAN
    # ========================================================

    def run_threat_scan(self):
        try:
            flight_events = self.detect_flight_anomalies()
            finding_events = self.detect_finding_anomalies()

            self.refresh_detections()
            self.refresh_analytics()
            self.refresh()

            rows = self.query(
                "SELECT COUNT(*) AS total FROM threat_detection_events"
            )
            total = rows[0]["total"] if rows else 0

            self.status_label.setText(
                f"Threat scan complete | Flight indicators: "
                f"{flight_events} | Finding indicators: "
                f"{finding_events} | Stored detection events: {total}"
            )

            QMessageBox.information(
                self,
                "Threat Scan Complete",
                f"Flight anomaly indicators: {flight_events}\n"
                f"Network/firmware/IOC indicators: {finding_events}\n"
                f"Total stored detection events: {total}\n\n"
                "Review the Threat Monitoring tab."
            )

        except Exception as error:
            QMessageBox.critical(
                self, "Threat Scan Error", str(error)
            )

    # ========================================================
    # DETECTION RESULTS
    # ========================================================

    def refresh_detections(self):
        rows = self.query(
            """
            SELECT * FROM threat_detection_events
            ORDER BY risk_score DESC, id DESC
            LIMIT 1000
            """
        )

        self.detection_table.setRowCount(0)

        for item in rows:
            self.add_table_row(
                self.detection_table,
                [
                    item["id"],
                    item["category"],
                    item["title"],
                    item["severity"],
                    f"{item['confidence']}%",
                    f"{item['risk_score']}/100",
                    item["source_table"]
                ]
            )

        count = self.query(
            "SELECT COUNT(*) AS total FROM threat_detection_events"
        )
        self.detection_metric.setText(
            str(count[0]["total"] if count else 0)
        )

    def select_detection(self):
        row = self.detection_table.currentRow()

        if row < 0:
            self.selected_detection = None
            return

        event_id = int(
            self.detection_table.item(row, 0).text()
        )

        records = self.query(
            "SELECT * FROM threat_detection_events WHERE id=?",
            (event_id,)
        )

        if not records:
            return

        record = records[0]
        self.selected_detection = dict(record)

        self.detection_details.setPlainText(
            f"DETECTION EVENT #{record['id']}\n\n"
            f"Category: {record['category']}\n"
            f"Title: {record['title']}\n"
            f"Severity: {record['severity']}\n"
            f"Confidence: {record['confidence']}%\n"
            f"Risk: {record['risk_score']}/100 "
            f"({record['risk_level']})\n"
            f"Source: {record['source_table']}\n"
            f"Source record: {record['source_record_id']}\n"
            f"Created: {record['created_at']}\n\n"
            f"DETAILS\n{record['details']}"
        )

    def create_incident_from_detection(self):
        if not self.selected_detection:
            QMessageBox.warning(
                self, "Select Event",
                "Select a detection event first."
            )
            return

        item = self.selected_detection

        title = item["title"]
        description = (
            f"Automatically generated from Threat Monitoring.\n\n"
            f"Detection ID: {item['id']}\n"
            f"Category: {item['category']}\n"
            f"Source: {item['source_table']}\n"
            f"Source record: {item['source_record_id']}\n"
            f"Confidence: {item['confidence']}%\n"
            f"Risk score: {item['risk_score']}/100\n\n"
            f"{item['details']}"
        )

        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            cursor = connection.execute(
                """
                INSERT INTO security_incidents (
                    title, category, severity, status,
                    confidence, description
                )
                VALUES (?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    title,
                    item["category"],
                    item["severity"],
                    item["confidence"],
                    description
                )
            )

            incident_id = cursor.lastrowid

            connection.execute(
                """
                INSERT INTO incident_timeline
                (incident_id, action, details)
                VALUES (?, ?, ?)
                """,
                (
                    incident_id,
                    "THREAT_DETECTION_INCIDENT_CREATED",
                    description
                )
            )

            connection.commit()

        finally:
            connection.close()

        self.refresh()

        QMessageBox.information(
            self, "Incident Created",
            f"Incident #{incident_id} created from detection."
        )

    # ========================================================
    # IOC CORRELATION
    # ========================================================

    def run_correlation(self):
        indicators = self.query(
            """
            SELECT * FROM threat_indicators
            WHERE status='ACTIVE'
            ORDER BY id DESC
            """
        )

        findings = self.get_existing_findings()
        matches = []

        for indicator in indicators:
            value = str(
                indicator["indicator_value"]
            ).strip().lower()

            if len(value) < 4:
                continue

            for finding in findings:
                data = finding["data"]
                searchable = self.searchable_record(data)

                if value not in searchable:
                    continue

                severity = str(
                    indicator["severity"] or "LOW"
                ).upper()

                confidence = int(
                    indicator["confidence"] or 50
                )

                score, level = calculate_threat_score([{
                    "severity": severity,
                    "confidence": confidence
                }])

                matches.append({
                    "indicator_id": indicator["id"],
                    "indicator": value,
                    "source": finding["source"],
                    "record_id": data.get("id", ""),
                    "severity": severity,
                    "confidence": confidence,
                    "risk_score": score,
                    "description": (
                        f"Indicator {value} matched "
                        f"{finding['source']} record. "
                        f"Details: {json.dumps(data, default=str)}"
                    )
                })

        connection = self.db.connect()

        try:
            connection.execute(
                "DELETE FROM threat_correlations"
            )

            for match in matches:
                connection.execute(
                    """
                    INSERT INTO threat_correlations (
                        indicator_id, source_table,
                        source_record_id, matched_value,
                        severity, confidence, description,
                        risk_score
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        match["indicator_id"],
                        match["source"],
                        str(match["record_id"]),
                        match["indicator"],
                        match["severity"],
                        match["confidence"],
                        match["description"],
                        match["risk_score"]
                    )
                )

            connection.commit()

        finally:
            connection.close()

        self.refresh_correlations()

        self.status_label.setText(
            f"IOC correlation completed: {len(matches)} match(es)."
        )

        QMessageBox.information(
            self,
            "Threat Correlation Complete",
            f"Active indicators checked: {len(indicators)}\n"
            f"Existing findings inspected: {len(findings)}\n"
            f"Matches discovered: {len(matches)}"
        )

    def refresh_correlations(self):
        rows = self.query(
            """
            SELECT id, matched_value, source_table,
                   source_record_id, severity, confidence,
                   risk_score, description
            FROM threat_correlations
            ORDER BY risk_score DESC, id DESC
            """
        )

        self.correlation_table.setRowCount(0)

        for item in rows:
            self.add_table_row(
                self.correlation_table,
                [
                    item["id"],
                    item["matched_value"],
                    item["source_table"],
                    item["source_record_id"],
                    item["severity"],
                    f"{item['confidence']}%",
                    f"{item['risk_score']}/100"
                ]
            )

        self.correlation_metric.setText(str(len(rows)))

    def select_correlation(self):
        row = self.correlation_table.currentRow()

        if row < 0:
            self.selected_correlation = None
            return

        correlation_id = int(
            self.correlation_table.item(row, 0).text()
        )

        records = self.query(
            "SELECT * FROM threat_correlations WHERE id=?",
            (correlation_id,)
        )

        if not records:
            return

        record = records[0]
        self.selected_correlation = dict(record)

        self.correlation_details.setPlainText(
            f"CORRELATION #{record['id']}\n\n"
            f"Matched Indicator: {record['matched_value']}\n"
            f"Source: {record['source_table']}\n"
            f"Source Record: {record['source_record_id']}\n"
            f"Severity: {record['severity']}\n"
            f"Confidence: {record['confidence']}%\n"
            f"Risk Score: {record['risk_score']}/100\n\n"
            f"DETAILS\n{record['description']}"
        )

    def create_incident_from_correlation(self):
        if not self.selected_correlation:
            QMessageBox.warning(
                self, "Select Correlation",
                "Select a correlation result first."
            )
            return

        item = self.selected_correlation

        title = (
            f"Threat Indicator Match: {item['matched_value']}"
        )

        description = (
            "Automatically generated from threat correlation.\n\n"
            f"Indicator: {item['matched_value']}\n"
            f"Source: {item['source_table']}\n"
            f"Source record: {item['source_record_id']}\n"
            f"Confidence: {item['confidence']}%\n"
            f"Risk score: {item['risk_score']}/100\n\n"
            f"{item['description']}"
        )

        connection = self.db.connect()
        connection.row_factory = sqlite3.Row

        try:
            cursor = connection.execute(
                """
                INSERT INTO security_incidents (
                    title, category, severity, status,
                    confidence, description
                )
                VALUES (?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    title,
                    "NETWORK",
                    item["severity"],
                    item["confidence"],
                    description
                )
            )

            incident_id = cursor.lastrowid

            connection.execute(
                """
                INSERT INTO incident_timeline
                (incident_id, action, details)
                VALUES (?, ?, ?)
                """,
                (
                    incident_id,
                    "CORRELATION_INCIDENT_CREATED",
                    description
                )
            )

            connection.execute(
                """
                INSERT OR IGNORE INTO incident_indicators
                (incident_id, indicator_id)
                VALUES (?, ?)
                """,
                (incident_id, item["indicator_id"])
            )

            connection.commit()

        finally:
            connection.close()

        self.refresh()

        QMessageBox.information(
            self, "Incident Created",
            f"Incident #{incident_id} created from correlation."
        )

    # ========================================================
    # ANALYTICS
    # ========================================================

    def refresh_analytics(self):
        rows = self.query(
            """
            SELECT category,
                   COUNT(*) AS event_count,
                   MAX(risk_score) AS highest_risk
            FROM threat_detection_events
            GROUP BY category
            ORDER BY event_count DESC
            """
        )

        self.analytics_table.setRowCount(0)

        for item in rows:
            self.add_table_row(
                self.analytics_table,
                [
                    item["category"],
                    item["event_count"],
                    f"{item['highest_risk']}/100"
                ]
            )

        total = self.query(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END)
                    AS critical,
                SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END)
                    AS high,
                SUM(CASE WHEN severity='MEDIUM' THEN 1 ELSE 0 END)
                    AS medium,
                SUM(CASE WHEN severity='LOW' THEN 1 ELSE 0 END)
                    AS low,
                AVG(risk_score) AS average_risk,
                MAX(risk_score) AS maximum_risk
            FROM threat_detection_events
            """
        )

        stats = total[0]

        self.analytics_summary.setPlainText(
            "DRONEGUARD X — THREAT ANALYTICS\n\n"
            f"Total detection events: {stats['total'] or 0}\n"
            f"Critical events: {stats['critical'] or 0}\n"
            f"High events: {stats['high'] or 0}\n"
            f"Medium events: {stats['medium'] or 0}\n"
            f"Low events: {stats['low'] or 0}\n"
            f"Average risk score: "
            f"{(stats['average_risk'] or 0):.1f}/100\n"
            f"Highest risk score: "
            f"{stats['maximum_risk'] or 0}/100\n\n"
            "Analytics are calculated from locally stored detection "
            "events. A detection is an investigative lead, not a "
            "confirmed security breach."
        )

    # ========================================================
    # FILTERING
    # ========================================================

    def filter_indicators(self, text):
        text = text.strip().lower()

        for row in range(self.ioc_table.rowCount()):
            values = [
                self.ioc_table.item(row, column).text().lower()
                for column in range(self.ioc_table.columnCount())
                if self.ioc_table.item(row, column)
            ]

            self.ioc_table.setRowHidden(
                row,
                bool(text) and not any(
                    text in value for value in values
                )
            )

    # ========================================================
    # EXPORT
    # ========================================================

    def export_data(self):
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Threat Intelligence",
            "droneguard_threat_intelligence.json",
            "JSON Report (*.json);;CSV Report (*.csv)"
        )

        if not path:
            return

        indicators = [
            dict(row) for row in self.query(
                "SELECT * FROM threat_indicators ORDER BY id DESC"
            )
        ]

        incidents = [
            dict(row) for row in self.query(
                "SELECT * FROM security_incidents ORDER BY id DESC"
            )
        ]

        timeline = [
            dict(row) for row in self.query(
                "SELECT * FROM incident_timeline ORDER BY id DESC"
            )
        ]

        correlations = [
            dict(row) for row in self.query(
                "SELECT * FROM threat_correlations ORDER BY id DESC"
            )
        ]

        detections = [
            dict(row) for row in self.query(
                "SELECT * FROM threat_detection_events ORDER BY id DESC"
            )
        ]

        evidence_links = [
            dict(row) for row in self.query(
                "SELECT * FROM incident_evidence_links ORDER BY id DESC"
            )
        ]

        if not Path(path).suffix:
            path += ".csv" if "CSV" in selected_filter else ".json"

        try:
            if path.lower().endswith(".csv"):
                with open(
                    path, "w", newline="", encoding="utf-8-sig"
                ) as file:
                    writer = csv.writer(file)

                    writer.writerow([
                        "Record Type", "ID", "Title / Indicator",
                        "Category / Source", "Severity",
                        "Status / Confidence", "Details"
                    ])

                    for item in indicators:
                        writer.writerow([
                            "INDICATOR", item["id"],
                            item["indicator_value"],
                            item["indicator_type"],
                            item["severity"], item["status"],
                            item["description"]
                        ])

                    for item in incidents:
                        writer.writerow([
                            "INCIDENT", item["id"],
                            item["title"], item["category"],
                            item["severity"], item["status"],
                            item["description"]
                        ])

                    for item in correlations:
                        writer.writerow([
                            "CORRELATION", item["id"],
                            item["matched_value"],
                            item["source_table"],
                            item["severity"],
                            item["confidence"],
                            item["description"]
                        ])

                    for item in detections:
                        writer.writerow([
                            "DETECTION", item["id"],
                            item["title"], item["category"],
                            item["severity"],
                            item["confidence"],
                            item["details"]
                        ])

                    for item in evidence_links:
                        writer.writerow([
                            "EVIDENCE_LINK", item["id"],
                            item["evidence_id"],
                            item["incident_id"],
                            "", "", "",
                            item["details"]
                        ])

            else:
                report = {
                    "report": (
                        "DroneGuard X Advanced Threat Intelligence"
                    ),
                    "generated_at": datetime.now().astimezone().isoformat(),
                    "indicators": indicators,
                    "incidents": incidents,
                    "timeline": timeline,
                    "correlations": correlations,
                    "detection_events": detections,
                    "incident_evidence_links": evidence_links,
                    "existing_findings": self.get_existing_findings()
                }

                with open(path, "w", encoding="utf-8") as file:
                    json.dump(
                        report,
                        file,
                        indent=4,
                        ensure_ascii=False,
                        default=str
                    )

            QMessageBox.information(
                self,
                "Export Complete",
                f"Threat intelligence report saved:\n{path}"
            )

        except Exception as error:
            QMessageBox.critical(
                self, "Export Error", str(error)
            )

    # ========================================================
    # REFRESH
    # ========================================================

    def refresh(self):
        try:
            indicators = self.query(
                "SELECT * FROM threat_indicators ORDER BY id DESC"
            )

            incidents = self.query(
                "SELECT * FROM security_incidents ORDER BY id DESC"
            )

            self.ioc_table.setRowCount(0)

            for item in indicators:
                self.add_table_row(
                    self.ioc_table,
                    [
                        item["id"],
                        item["indicator_type"],
                        item["indicator_value"],
                        item["severity"],
                        f"{item['confidence']}%",
                        item["source"],
                        item["status"]
                    ]
                )

            self.incident_table.setRowCount(0)

            for item in incidents:
                self.add_table_row(
                    self.incident_table,
                    [
                        item["id"],
                        item["title"],
                        item["category"],
                        item["severity"],
                        f"{item['confidence']}%",
                        item["status"],
                        item["created_at"]
                    ]
                )

            open_count = sum(
                item["status"] in ("OPEN", "INVESTIGATING")
                for item in incidents
            )

            critical_count = sum(
                item["severity"] == "CRITICAL"
                and item["status"] not in ("RESOLVED", "CLOSED")
                for item in incidents
            )

            self.indicator_metric.setText(str(len(indicators)))
            self.incident_metric.setText(str(len(incidents)))
            self.open_metric.setText(str(open_count))
            self.critical_metric.setText(str(critical_count))

            self.refresh_correlations()
            self.refresh_detections()
            self.refresh_analytics()

            self.status_label.setText(
                f"Intelligence refreshed | "
                f"{len(indicators)} indicators | "
                f"{len(incidents)} incidents"
            )

        except Exception as error:
            self.status_label.setText(
                f"Intelligence refresh failed: {error}"
            )
