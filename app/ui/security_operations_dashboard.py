
import sqlite3
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QFrame, QTableWidget,
    QTableWidgetItem, QHeaderView, QMessageBox
)


class SecurityOperationsDashboard(QWidget):

    TABLES = {
        "flights": "flight_logs",
        "evidence": "evidence_items",
        "findings": "findings",
        "network": "network_findings",
        "firmware": "firmware_findings",
        "incidents": "security_incidents",
        "detections": "threat_detection_events",
        "audit": "audit_events",
    }

    def __init__(self, db):
        super().__init__()

        self.db = db
        self.metric_labels = {}
        self.setObjectName("SecurityOperationsDashboard")

        self.build_ui()
        self.refresh()

    def build_ui(self):

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 26, 28, 28)
        root.setSpacing(18)

        header = QHBoxLayout()

        title_box = QVBoxLayout()

        title = QLabel("Security Operations Center")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Unified intelligence across drone forensics, "
            "network security, firmware and incident response."
        )
        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)

        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        header.addLayout(title_box)
        header.addStretch()

        refresh_button = QPushButton("↻  REFRESH ALL")
        refresh_button.setObjectName("PrimaryButton")
        refresh_button.clicked.connect(self.refresh)

        header.addWidget(refresh_button)
        root.addLayout(header)

        # Overall risk panel
        risk_panel = QFrame()
        risk_panel.setObjectName("ContentCard")

        risk_layout = QHBoxLayout(risk_panel)
        risk_layout.setContentsMargins(22, 18, 22, 18)

        risk_text = QVBoxLayout()

        risk_heading = QLabel("CONSOLIDATED SECURITY POSTURE")
        risk_heading.setObjectName("MetricTitle")

        self.risk_label = QLabel("--")
        self.risk_label.setStyleSheet(
            "font-size: 32px; font-weight: 800; color: #45F0A5;"
        )

        self.risk_description = QLabel(
            "Waiting for security data..."
        )
        self.risk_description.setObjectName("Subtitle")
        self.risk_description.setWordWrap(True)

        risk_text.addWidget(risk_heading)
        risk_text.addWidget(self.risk_label)
        risk_text.addWidget(self.risk_description)

        risk_layout.addLayout(risk_text)
        risk_layout.addStretch()

        self.risk_badge = QLabel("NOT ASSESSED")
        self.risk_badge.setStyleSheet("""
            color: #45F0A5;
            border: 1px solid #45F0A5;
            border-radius: 8px;
            padding: 10px 16px;
            font-weight: bold;
        """)

        risk_layout.addWidget(self.risk_badge)
        root.addWidget(risk_panel)

        # Metrics
        metrics = QGridLayout()
        metrics.setSpacing(12)

        cards = [
            ("Flight Logs", "flights", "Imported investigations"),
            ("Evidence", "evidence", "Registered evidence files"),
            ("Flight Findings", "findings", "Forensic observations"),
            ("Network Findings", "network", "Network security records"),
            ("Firmware Findings", "firmware", "Firmware observations"),
            ("Open Incidents", "incidents", "Unresolved incidents"),
        ]

        for index, (heading, key, description) in enumerate(cards):

            card = QFrame()
            card.setObjectName("MetricCard")

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(16, 14, 16, 14)
            card_layout.setSpacing(6)

            name = QLabel(heading.upper())
            name.setObjectName("MetricTitle")

            value = QLabel("--")
            value.setObjectName("MetricValue")

            detail = QLabel(description)
            detail.setObjectName("Subtitle")

            card_layout.addWidget(name)
            card_layout.addWidget(value)
            card_layout.addWidget(detail)

            self.metric_labels[key] = value
            metrics.addWidget(card, index // 3, index % 3)

        root.addLayout(metrics)

        # Severity summary
        severity_panel = QFrame()
        severity_panel.setObjectName("ContentCard")

        severity_layout = QVBoxLayout(severity_panel)
        severity_layout.setContentsMargins(20, 18, 20, 18)

        severity_heading = QLabel("THREAT SEVERITY DISTRIBUTION")
        severity_heading.setObjectName("SectionTitle")

        severity_layout.addWidget(severity_heading)

        severity_row = QHBoxLayout()

        self.severity_labels = {}

        for name in ("Critical", "High", "Medium", "Low"):

            block = QFrame()
            block.setObjectName("MetricCard")

            block_layout = QVBoxLayout(block)
            block_layout.setContentsMargins(12, 12, 12, 12)

            heading = QLabel(name.upper())
            heading.setObjectName("MetricTitle")

            value = QLabel("0")
            value.setObjectName("MetricValue")

            block_layout.addWidget(heading)
            block_layout.addWidget(value)

            self.severity_labels[name] = value
            severity_row.addWidget(block)

        severity_layout.addLayout(severity_row)
        root.addWidget(severity_panel)

        # Recent events
        events_panel = QFrame()
        events_panel.setObjectName("ContentCard")

        events_layout = QVBoxLayout(events_panel)
        events_layout.setContentsMargins(20, 18, 20, 18)

        events_heading = QLabel("RECENT SECURITY ACTIVITY")
        events_heading.setObjectName("SectionTitle")

        events_layout.addWidget(events_heading)

        self.events_table = QTableWidget(0, 4)
        self.events_table.setHorizontalHeaderLabels([
            "Source", "Event", "Details", "Timestamp"
        ])

        self.events_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.events_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.events_table.setAlternatingRowColors(True)
        self.events_table.verticalHeader().setVisible(False)
        self.events_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.events_table.setMinimumHeight(240)

        events_layout.addWidget(self.events_table)
        root.addWidget(events_panel)

        note = QLabel(
            "LOCAL ANALYSIS  |  DATABASE-DRIVEN INTELLIGENCE  |  "
            "INDICATORS REQUIRE INVESTIGATOR VALIDATION"
        )
        note.setObjectName("Subtitle")
        root.addWidget(note)

        root.addStretch()

    # --------------------------------------------------
    # DATABASE HELPERS
    # --------------------------------------------------

    def get_connection(self):
        return self.db.connect()

    @staticmethod
    def get_tables(connection):

        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()

        return {row[0] for row in rows}

    @staticmethod
    def get_columns(connection, table):

        rows = connection.execute(
            f'PRAGMA table_info("{table}")'
        ).fetchall()

        return [row[1] for row in rows]

    @staticmethod
    def count_rows(connection, table, available_tables):

        if table not in available_tables:
            return 0

        try:
            return connection.execute(
                f'SELECT COUNT(*) FROM "{table}"'
            ).fetchone()[0]

        except sqlite3.Error:
            return 0

    @staticmethod
    def find_column(columns, candidates):

        lower_columns = {column.lower(): column for column in columns}

        for candidate in candidates:
            if candidate.lower() in lower_columns:
                return lower_columns[candidate.lower()]

        return None

    def get_severity_counts(self, connection, available_tables):

        counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
        }

        finding_tables = (
            "findings",
            "network_findings",
            "firmware_findings",
            "threat_detection_events",
        )

        for table in finding_tables:

            if table not in available_tables:
                continue

            try:
                columns = self.get_columns(connection, table)

                severity_column = self.find_column(
                    columns,
                    ("severity", "risk_level", "priority")
                )

                if not severity_column:
                    continue

                rows = connection.execute(
                    f'SELECT "{severity_column}" '
                    f'FROM "{table}"'
                ).fetchall()

                for row in rows:

                    severity = str(row[0] or "").strip().lower()

                    if severity in ("critical", "crit"):
                        counts["Critical"] += 1

                    elif severity in ("high",):
                        counts["High"] += 1

                    elif severity in ("medium", "moderate"):
                        counts["Medium"] += 1

                    elif severity in ("low",):
                        counts["Low"] += 1

            except sqlite3.Error:
                continue

        return counts

    def get_open_incidents(self, connection, available_tables):

        table = "security_incidents"

        if table not in available_tables:
            return 0

        try:
            columns = self.get_columns(connection, table)

            status_column = self.find_column(
                columns,
                ("status", "incident_status", "state")
            )

            if not status_column:
                return self.count_rows(
                    connection, table, available_tables
                )

            rows = connection.execute(
                f'SELECT "{status_column}" FROM "{table}"'
            ).fetchall()

            open_statuses = {
                "open", "new", "active", "investigating",
                "in progress", "unresolved"
            }

            return sum(
                1 for row in rows
                if str(row[0] or "").strip().lower() in open_statuses
            )

        except sqlite3.Error:
            return 0

    # --------------------------------------------------
    # RECENT ACTIVITY
    # --------------------------------------------------

    def load_recent_events(self, connection, available_tables):

        events = []

        sources = (
            "threat_detection_events",
            "incident_timeline",
            "audit_events",
            "chain_of_custody",
        )

        for table in sources:

            if table not in available_tables:
                continue

            try:
                columns = self.get_columns(connection, table)

                time_column = self.find_column(
                    columns,
                    ("created_at", "timestamp", "event_time", "date")
                )

                action_column = self.find_column(
                    columns,
                    ("action", "event_type", "title", "event", "type")
                )

                details_column = self.find_column(
                    columns,
                    ("details", "description", "message", "notes")
                )

                if not time_column and not action_column:
                    continue

                selected = []

                for column in (
                    action_column,
                    details_column,
                    time_column
                ):
                    selected.append(
                        f'"{column}"' if column else "NULL"
                    )

                query = (
                    f'SELECT {", ".join(selected)} '
                    f'FROM "{table}" '
                )

                if time_column:
                    query += f'ORDER BY "{time_column}" DESC '

                query += "LIMIT 15"

                rows = connection.execute(query).fetchall()

                for row in rows:

                    events.append({
                        "source": table,
                        "event": str(row[0] or "Recorded event"),
                        "details": str(row[1] or ""),
                        "timestamp": str(row[2] or ""),
                    })

            except sqlite3.Error:
                continue

        events.sort(
            key=lambda event: event["timestamp"],
            reverse=True
        )

        self.events_table.setRowCount(0)

        for event in events[:25]:

            row_index = self.events_table.rowCount()
            self.events_table.insertRow(row_index)

            values = [
                event["source"],
                event["event"],
                event["details"],
                event["timestamp"],
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))

                self.events_table.setItem(
                    row_index, column, item
                )

        if not events:
            self.events_table.setRowCount(1)
            self.events_table.setItem(
                0, 0,
                QTableWidgetItem("No activity records available")
            )

    # --------------------------------------------------
    # REFRESH DASHBOARD
    # --------------------------------------------------

    def refresh(self):

        connection = None

        try:

            connection = self.get_connection()
            available_tables = self.get_tables(connection)

            counts = {}

            for key, table in self.TABLES.items():

                counts[key] = self.count_rows(
                    connection,
                    table,
                    available_tables
                )

            counts["incidents"] = self.get_open_incidents(
                connection,
                available_tables
            )

            for key, label in self.metric_labels.items():
                label.setText(str(counts.get(key, 0)))

            severity = self.get_severity_counts(
                connection,
                available_tables
            )

            for key, label in self.severity_labels.items():
                label.setText(str(severity[key]))

            # Weighted indicator score, not a proof of compromise.
            penalty = (
                severity["Critical"] * 25
                + severity["High"] * 12
                + severity["Medium"] * 5
                + severity["Low"] * 1
            )

            score = max(0, 100 - min(100, penalty))

            self.risk_label.setText(f"{score}/100")

            if score >= 85:
                level = "LOW RISK"
                color = "#45F0A5"
            elif score >= 65:
                level = "MODERATE RISK"
                color = "#E8C547"
            elif score >= 35:
                level = "HIGH RISK"
                color = "#FF9F43"
            else:
                level = "CRITICAL RISK"
                color = "#FF5C68"

            self.risk_badge.setText(level)
            self.risk_badge.setStyleSheet(
                f"color: {color}; border: 1px solid {color}; "
                "border-radius: 8px; padding: 10px 16px; "
                "font-weight: bold;"
            )

            self.risk_label.setStyleSheet(
                f"font-size: 32px; font-weight: 800; color: {color};"
            )

            total_findings = sum(severity.values())

            self.risk_description.setText(
                f"{total_findings} severity-classified indicators "
                f"found across available security modules. "
                "This score is a prioritization indicator, not a "
                "validated probability of compromise."
            )

            self.load_recent_events(
                connection,
                available_tables
            )

        except Exception as error:

            QMessageBox.warning(
                self,
                "Security Operations Dashboard",
                f"Dashboard refresh failed:\n{error}"
            )

        finally:

            if connection is not None:
                connection.close()
