
import csv
import json
import math
import sqlite3

from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QFrame, QTabWidget,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QMessageBox, QFileDialog, QTextEdit, QComboBox
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = PROJECT_ROOT / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


class AISecurityIntelligencePage(QWidget):

    SEVERITY_WEIGHTS = {
        "CRITICAL": 25,
        "HIGH": 15,
        "MEDIUM": 8,
        "LOW": 3,
        "INFO": 1,
        "INFORMATIONAL": 1
    }

    TABLE_CANDIDATES = {
        "flight_logs": ["flight_logs"],
        "telemetry": ["flight_telemetry"],
        "findings": ["findings"],
        "network": ["network_findings"],
        "firmware": ["firmware_findings"],
        "threat_events": ["threat_detection_events"],
        "indicators": ["threat_indicators"],
        "incidents": ["security_incidents"],
        "firmware_scans": ["firmware_scans"],
        "network_scans": ["network_scans", "network_scan_history"]
    }

    def __init__(self, db):
        super().__init__()

        self.db = db
        self.latest_assessments = []
        self.latest_summary = {}

        self.initialize_tables()
        self.build_ui()
        self.refresh()

    # --------------------------------------------------
    # DATABASE HELPERS
    # --------------------------------------------------

    def connect(self):
        return self.db.connect()

    def fetch(self, sql, params=()):
        connection = self.connect()
        try:
            cursor = connection.cursor()
            cursor.execute(sql, params)
            columns = [item[0] for item in cursor.description or []]
            return [
                dict(zip(columns, row))
                for row in cursor.fetchall()
            ]
        finally:
            connection.close()

    def execute(self, sql, params=()):
        connection = self.connect()
        try:
            cursor = connection.cursor()
            cursor.execute(sql, params)
            connection.commit()
            return cursor.lastrowid
        finally:
            connection.close()

    def table_names(self):
        records = self.fetch("""
            SELECT name FROM sqlite_master
            WHERE type = 'table'
        """)
        return {str(row["name"]) for row in records}

    def available_table(self, key):
        existing = self.table_names()
        for name in self.TABLE_CANDIDATES.get(key, []):
            if name in existing:
                return name
        return None

    def table_rows(self, table_name):
        if not table_name:
            return []

        allowed = self.table_names()
        if table_name not in allowed:
            return []

        return self.fetch(f'SELECT * FROM "{table_name}"')

    def initialize_tables(self):
        self.execute("""
            CREATE TABLE IF NOT EXISTS ai_risk_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_type TEXT NOT NULL,
                entity_id TEXT,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                summary TEXT,
                signals_json TEXT,
                recommendations_json TEXT,
                created_at TEXT NOT NULL
            )
        """)

        self.execute("""
            CREATE INDEX IF NOT EXISTS idx_ai_assessment_created
            ON ai_risk_assessments(created_at)
        """)

    # --------------------------------------------------
    # UI
    # --------------------------------------------------

    def build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 25, 28, 28)
        root.setSpacing(16)

        header = QHBoxLayout()
        title_box = QVBoxLayout()

        title = QLabel("AI Security Intelligence")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Offline risk prediction, anomaly prioritization "
            "and cross-module security intelligence."
        )
        subtitle.setObjectName("Subtitle")

        title_box.addWidget(title)
        title_box.addWidget(subtitle)

        header.addLayout(title_box)
        header.addStretch()

        self.run_button = QPushButton("RUN INTELLIGENCE")
        self.run_button.setObjectName("PrimaryButton")
        self.run_button.clicked.connect(self.run_assessment)

        refresh_button = QPushButton("REFRESH")
        refresh_button.setObjectName("SecondaryButton")
        refresh_button.clicked.connect(self.refresh)

        header.addWidget(self.run_button)
        header.addWidget(refresh_button)
        root.addLayout(header)

        metrics = QGridLayout()
        metrics.setSpacing(12)

        self.metric_labels = {}

        for index, (key, label) in enumerate([
            ("score", "Overall Risk Score"),
            ("critical", "Critical Signals"),
            ("high", "High Signals"),
            ("sources", "Data Sources"),
            ("flights", "Flights Analyzed"),
            ("incidents", "Open Incidents")
        ]):
            card = QFrame()
            card.setObjectName("MetricCard")
            card_layout = QVBoxLayout(card)

            heading = QLabel(label.upper())
            heading.setObjectName("MetricTitle")

            value = QLabel("--")
            value.setObjectName("MetricValue")

            card_layout.addWidget(heading)
            card_layout.addWidget(value)

            self.metric_labels[key] = value
            metrics.addWidget(card, index // 3, index % 3)

        root.addLayout(metrics)

        self.tabs = QTabWidget()

        # Assessment tab
        assessment_tab = QWidget()
        assessment_layout = QVBoxLayout(assessment_tab)

        self.assessment_status = QLabel(
            "Run an intelligence assessment to analyze available data."
        )
        self.assessment_status.setObjectName("SectionTitle")
        self.assessment_status.setWordWrap(True)

        assessment_layout.addWidget(self.assessment_status)

        self.assessment_table = QTableWidget(0, 6)
        self.assessment_table.setHorizontalHeaderLabels([
            "Priority", "Source", "Reference",
            "Risk Score", "Risk Level", "Assessment"
        ])
        self.configure_table(self.assessment_table)
        assessment_layout.addWidget(self.assessment_table)

        self.tabs.addTab(assessment_tab, "Risk Assessment")

        # Recommendations tab
        recommendations_tab = QWidget()
        recommendations_layout = QVBoxLayout(recommendations_tab)

        self.recommendations_text = QTextEdit()
        self.recommendations_text.setReadOnly(True)
        self.recommendations_text.setMinimumHeight(300)
        self.recommendations_text.setPlaceholderText(
            "Recommendations will appear after an assessment."
        )

        recommendations_layout.addWidget(self.recommendations_text)
        self.tabs.addTab(recommendations_tab, "Recommendations")

        # History tab
        history_tab = QWidget()
        history_layout = QVBoxLayout(history_tab)

        self.history_table = QTableWidget(0, 6)
        self.history_table.setHorizontalHeaderLabels([
            "ID", "Entity", "Reference",
            "Score", "Risk Level", "Created"
        ])
        self.configure_table(self.history_table)
        history_layout.addWidget(self.history_table)

        self.tabs.addTab(history_tab, "Assessment History")

        root.addWidget(self.tabs)

        export_row = QHBoxLayout()

        export_button = QPushButton("EXPORT ASSESSMENT")
        export_button.setObjectName("SecondaryButton")
        export_button.clicked.connect(self.export_report)

        export_row.addWidget(export_button)
        export_row.addStretch()

        root.addLayout(export_row)

    def configure_table(self, table):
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
        table.setMinimumHeight(280)

    # --------------------------------------------------
    # NORMALIZATION
    # --------------------------------------------------

    @staticmethod
    def value(record, *names, default=None):
        for name in names:
            if name in record and record[name] is not None:
                return record[name]
        return default

    @staticmethod
    def number(value):
        try:
            result = float(value)
            if math.isfinite(result):
                return result
        except (TypeError, ValueError):
            pass
        return None

    @staticmethod
    def risk_level(score):
        if score >= 75:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 25:
            return "MODERATE"
        return "LOW"

    def severity_weight(self, severity):
        return self.SEVERITY_WEIGHTS.get(
            str(severity or "").upper(), 2
        )

    # --------------------------------------------------
    # INTELLIGENCE ENGINE
    # --------------------------------------------------

    def collect_assessment(self):
        signals = []
        source_count = 0
        flight_count = 0
        open_incidents = 0

        tables = {
            key: self.available_table(key)
            for key in self.TABLE_CANDIDATES
        }

        def add_signal(source, reference, severity, description,
                       recommendation, score=None):
            signals.append({
                "source": source,
                "reference": str(reference or "General"),
                "severity": str(severity).upper(),
                "description": description,
                "recommendation": recommendation,
                "score": (
                    int(score) if score is not None
                    else self.severity_weight(severity)
                )
            })

        # Existing security findings
        finding_sources = [
            ("findings", "Flight / Security Findings"),
            ("network", "Network Security"),
            ("firmware", "Firmware Security"),
            ("threat_events", "Threat Intelligence")
        ]

        for key, source_label in finding_sources:
            table = tables.get(key)
            if not table:
                continue

            rows = self.table_rows(table)
            if rows:
                source_count += 1

            for index, row in enumerate(rows):
                severity = self.value(
                    row, "severity", "risk_level", "level",
                    default="LOW"
                )
                description = self.value(
                    row, "description", "finding", "details",
                    "title", "message", "observation",
                    default="Security finding recorded."
                )
                reference = self.value(
                    row, "id", "finding_id", "flight_id",
                    "scan_id", default=index + 1
                )

                add_signal(
                    source_label,
                    reference,
                    severity,
                    str(description),
                    "Review the original finding, validate its evidence, "
                    "and document the investigation outcome."
                )

        # Flight log and telemetry analysis
        flight_table = tables.get("flight_logs")
        telemetry_table = tables.get("telemetry")

        flights = self.table_rows(flight_table) if flight_table else []
        telemetry = (
            self.table_rows(telemetry_table)
            if telemetry_table else []
        )

        if flights:
            source_count += 1
            flight_count = len(flights)

        if telemetry:
            source_count += 1

        grouped = {}
        for record in telemetry:
            flight_id = self.value(record, "flight_id", default="Unknown")
            grouped.setdefault(str(flight_id), []).append(record)

        for flight in flights:
            flight_id = self.value(flight, "id", default="Unknown")
            records = grouped.get(str(flight_id), [])

            if not records:
                add_signal(
                    "Flight Telemetry",
                    flight_id,
                    "MEDIUM",
                    "Flight has no linked telemetry records available "
                    "for this assessment.",
                    "Verify the imported flight log and telemetry linkage."
                )
                continue

            gps_missing = 0
            high_speed = 0
            altitude_values = []
            battery_values = []
            valid_gps = 0

            for record in records:
                lat = self.number(self.value(record, "latitude", "lat"))
                lon = self.number(self.value(record, "longitude", "lon"))
                speed = self.number(
                    self.value(record, "speed_m_s", "speed")
                )
                altitude = self.number(
                    self.value(record, "altitude_m", "altitude")
                )
                battery = self.number(
                    self.value(
                        record, "battery_voltage_v", "battery_voltage"
                    )
                )

                if lat is None or lon is None or (
                    abs(lat) < 0.000001 and abs(lon) < 0.000001
                ):
                    gps_missing += 1
                else:
                    valid_gps += 1

                if speed is not None and speed > 35:
                    high_speed += 1

                if altitude is not None:
                    altitude_values.append(altitude)

                if battery is not None:
                    battery_values.append(battery)

            if gps_missing:
                ratio = gps_missing / max(len(records), 1)
                if ratio >= 0.25:
                    add_signal(
                        "Flight GPS",
                        flight_id,
                        "HIGH",
                        f"{gps_missing} of {len(records)} telemetry "
                        "records have missing or invalid GPS coordinates.",
                        "Inspect GPS availability, receiver status and "
                        "the original log before drawing conclusions."
                    )
                else:
                    add_signal(
                        "Flight GPS",
                        flight_id,
                        "LOW",
                        f"{gps_missing} telemetry records have invalid "
                        "or missing GPS coordinates.",
                        "Review GPS gaps against flight conditions."
                    )

            if high_speed:
                add_signal(
                    "Flight Dynamics",
                    flight_id,
                    "HIGH" if high_speed >= 3 else "MEDIUM",
                    f"{high_speed} telemetry records report speeds "
                    "above the 35 m/s screening threshold.",
                    "Compare reported speed with aircraft specifications, "
                    "flight mode and sensor calibration."
                )

            if len(battery_values) >= 2:
                drop = battery_values[0] - min(battery_values)
                if drop >= 1.5:
                    add_signal(
                        "Battery Intelligence",
                        flight_id,
                        "HIGH" if drop >= 3 else "MEDIUM",
                        f"Battery voltage decreased by approximately "
                        f"{drop:.2f} V from the first recorded value.",
                        "Inspect battery health, load, cell balance and "
                        "the full voltage timeline."
                    )

            if len(altitude_values) >= 2:
                altitude_range = max(altitude_values) - min(altitude_values)
                if altitude_range > 500:
                    add_signal(
                        "Flight Dynamics",
                        flight_id,
                        "MEDIUM",
                        f"Recorded altitude range is {altitude_range:.1f} m.",
                        "Validate altitude units, sensor source and "
                        "flight mission profile."
                    )

        # Threat indicators
        indicator_table = tables.get("indicators")
        if indicator_table:
            indicator_rows = self.table_rows(indicator_table)
            if indicator_rows:
                source_count += 1

            for row in indicator_rows:
                status = str(
                    self.value(row, "status", default="ACTIVE")
                ).upper()

                if status not in ("ACTIVE", "MONITORED"):
                    continue

                severity = self.value(
                    row, "severity", default="MEDIUM"
                )
                indicator = self.value(
                    row, "indicator_value", "value",
                    default="Unspecified indicator"
                )

                add_signal(
                    "Threat Indicator",
                    self.value(row, "id", default=indicator),
                    severity,
                    f"Active indicator requires review: {indicator}",
                    "Validate the indicator against trusted telemetry, "
                    "network and firmware evidence."
                )

        # Open incidents
        incident_table = tables.get("incidents")
        if incident_table:
            incident_rows = self.table_rows(incident_table)
            if incident_rows:
                source_count += 1

            for row in incident_rows:
                status = str(
                    self.value(row, "status", default="OPEN")
                ).upper()

                if status in ("OPEN", "INVESTIGATING", "CONTAINED"):
                    open_incidents += 1
                    add_signal(
                        "Incident Response",
                        self.value(row, "id", default="Unknown"),
                        self.value(row, "severity", default="MEDIUM"),
                        str(self.value(
                            row, "title", "description",
                            default="Open security incident."
                        )),
                        "Update incident ownership, evidence, containment "
                        "actions and resolution status."
                    )

        # Avoid unbounded duplicate scoring from repeated database rows.
        signals.sort(
            key=lambda item: item["score"],
            reverse=True
        )

        # Weighted capped score with diminishing contribution.
        raw_score = 0
        for index, signal in enumerate(signals):
            weight = signal["score"]
            raw_score += max(1, int(weight / (1 + index * 0.12)))

        overall_score = min(100, raw_score)

        recommendations = []
        seen = set()

        for signal in signals:
            recommendation = signal["recommendation"]
            if recommendation not in seen:
                seen.add(recommendation)
                recommendations.append(recommendation)

        if not recommendations:
            recommendations.append(
                "No significant screening indicators were found. "
                "Continue routine monitoring and preserve source evidence."
            )

        return {
            "score": overall_score,
            "level": self.risk_level(overall_score),
            "signals": signals,
            "recommendations": recommendations,
            "source_count": source_count,
            "flight_count": flight_count,
            "open_incidents": open_incidents,
            "critical_count": sum(
                1 for item in signals
                if item["severity"] == "CRITICAL"
            ),
            "high_count": sum(
                1 for item in signals
                if item["severity"] == "HIGH"
            )
        }

    # --------------------------------------------------
    # RUN AND SAVE
    # --------------------------------------------------

    def run_assessment(self):
        self.run_button.setEnabled(False)
        self.run_button.setText("ANALYZING...")

        try:
            result = self.collect_assessment()
            now = datetime.now().isoformat(timespec="seconds")

            self.execute("""
                INSERT INTO ai_risk_assessments (
                    entity_type, entity_id, risk_score,
                    risk_level, summary, signals_json,
                    recommendations_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                "SYSTEM",
                "ALL_MODULES",
                result["score"],
                result["level"],
                f'{len(result["signals"])} signals across '
                f'{result["source_count"]} data sources.',
                json.dumps(result["signals"]),
                json.dumps(result["recommendations"]),
                now
            ))

            self.latest_assessments = result["signals"]
            self.latest_summary = result

            self.render_result(result)
            self.refresh_history()

            try:
                self.db.log_event(
                    "AI_SECURITY_ASSESSMENT",
                    f'Risk {result["level"]}, score '
                    f'{result["score"]}, signals '
                    f'{len(result["signals"])}'
                )
            except Exception:
                pass

            QMessageBox.information(
                self,
                "Assessment Complete",
                f'Risk level: {result["level"]}\n'
                f'Score: {result["score"]}/100\n'
                f'Signals: {len(result["signals"])}'
            )

        except Exception as error:
            QMessageBox.critical(
                self, "Intelligence Error", str(error)
            )

        finally:
            self.run_button.setEnabled(True)
            self.run_button.setText("RUN INTELLIGENCE")

    # --------------------------------------------------
    # RENDER
    # --------------------------------------------------

    def render_result(self, result):
        self.metric_labels["score"].setText(
            f'{result["score"]}/100'
        )
        self.metric_labels["critical"].setText(
            str(result["critical_count"])
        )
        self.metric_labels["high"].setText(
            str(result["high_count"])
        )
        self.metric_labels["sources"].setText(
            str(result["source_count"])
        )
        self.metric_labels["flights"].setText(
            str(result["flight_count"])
        )
        self.metric_labels["incidents"].setText(
            str(result["open_incidents"])
        )

        self.assessment_status.setText(
            f'OVERALL RISK: {result["level"]} '
            f'| SCORE: {result["score"]}/100 '
            f'| SIGNALS: {len(result["signals"])}'
        )

        self.assessment_table.setSortingEnabled(False)
        self.assessment_table.setRowCount(0)

        for signal in result["signals"]:
            row = self.assessment_table.rowCount()
            self.assessment_table.insertRow(row)

            values = [
                signal["severity"],
                signal["source"],
                signal["reference"],
                signal["score"],
                signal["severity"],
                signal["description"]
            ]

            for column, value in enumerate(values):
                self.assessment_table.setItem(
                    row, column, QTableWidgetItem(str(value))
                )

        self.assessment_table.setSortingEnabled(True)

        text = "AUTOMATED SECURITY RECOMMENDATIONS\n\n"
        for index, recommendation in enumerate(
            result["recommendations"], 1
        ):
            text += f"{index}. {recommendation}\n\n"

        text += (
            "\nASSESSMENT LIMITATIONS\n"
            "This is an offline heuristic screening engine. "
            "Its risk score prioritizes recorded indicators; it is "
            "not a trained machine-learning model, a live sensor "
            "monitor, or proof of malicious activity. Validate "
            "all indicators against original evidence."
        )

        self.recommendations_text.setPlainText(text)

    # --------------------------------------------------
    # HISTORY
    # --------------------------------------------------

    def refresh_history(self):
        rows = self.fetch("""
            SELECT id, entity_type, entity_id,
                   risk_score, risk_level, created_at
            FROM ai_risk_assessments
            ORDER BY id DESC
            LIMIT 200
        """)

        self.history_table.setRowCount(0)

        for record in rows:
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)

            values = [
                record["id"],
                record["entity_type"],
                record["entity_id"],
                record["risk_score"],
                record["risk_level"],
                record["created_at"]
            ]

            for column, value in enumerate(values):
                self.history_table.setItem(
                    row, column,
                    QTableWidgetItem(str(value or ""))
                )

    def refresh(self):
        try:
            self.refresh_history()

            latest = self.fetch("""
                SELECT risk_score, risk_level, signals_json,
                       recommendations_json, created_at
                FROM ai_risk_assessments
                ORDER BY id DESC LIMIT 1
            """)

            if latest:
                record = latest[0]
                signals = json.loads(record["signals_json"] or "[]")
                recommendations = json.loads(
                    record["recommendations_json"] or "[]"
                )

                self.latest_assessments = signals
                self.latest_summary = {
                    "score": record["risk_score"],
                    "level": record["risk_level"],
                    "signals": signals,
                    "recommendations": recommendations,
                    "critical_count": sum(
                        1 for item in signals
                        if item.get("severity") == "CRITICAL"
                    ),
                    "high_count": sum(
                        1 for item in signals
                        if item.get("severity") == "HIGH"
                    ),
                    "source_count": 0,
                    "flight_count": 0,
                    "open_incidents": 0
                }

                self.render_result(self.latest_summary)

        except Exception as error:
            self.assessment_status.setText(
                f"Unable to refresh intelligence: {error}"
            )

    # --------------------------------------------------
    # EXPORT
    # --------------------------------------------------

    def export_report(self):
        if not self.latest_summary:
            QMessageBox.warning(
                self,
                "No Assessment",
                "Run an assessment before exporting."
            )
            return

        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export AI Security Assessment",
            str(REPORTS_DIR / "ai_security_assessment"),
            "JSON Files (*.json);;CSV Files (*.csv)"
        )

        if not path:
            return

        try:
            if path.lower().endswith(".csv") or "CSV" in selected_filter:
                if not path.lower().endswith(".csv"):
                    path += ".csv"

                with open(
                    path, "w", newline="", encoding="utf-8"
                ) as file:
                    writer = csv.writer(file)
                    writer.writerow([
                        "Source", "Reference", "Severity",
                        "Signal Score", "Description", "Recommendation"
                    ])

                    for item in self.latest_assessments:
                        writer.writerow([
                            item["source"],
                            item["reference"],
                            item["severity"],
                            item["score"],
                            item["description"],
                            item["recommendation"]
                        ])
            else:
                if not path.lower().endswith(".json"):
                    path += ".json"

                output = {
                    "generated_at": datetime.now().isoformat(),
                    "assessment": self.latest_summary
                }

                with open(path, "w", encoding="utf-8") as file:
                    json.dump(output, file, indent=4, default=str)

            QMessageBox.information(
                self,
                "Export Complete",
                f"Assessment exported:\n{path}"
            )

        except Exception as error:
            QMessageBox.critical(
                self, "Export Error", str(error)
            )
