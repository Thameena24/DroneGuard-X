
import csv
import json
import math

from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter, QPen, QFont
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QComboBox, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QMessageBox, QFileDialog, QTextEdit, QTabWidget,
    QSizePolicy
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = PROJECT_ROOT / "reports"
GEOFENCE_FILE = PROJECT_ROOT / "data" / "geofences.json"

REPORTS_DIR.mkdir(parents=True, exist_ok=True)


# ==========================================================
# TELEMETRY CHART
# ==========================================================

class TelemetryChart(QWidget):

    def __init__(self):
        super().__init__()

        self.values = []
        self.chart_title = "ALTITUDE PROFILE"
        self.value_key = "altitude_m"
        self.unit = "m"

        self.setMinimumHeight(250)
        self.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding
        )

    def set_data(self, records, key, title, unit):

        self.values = []

        for record in records:

            value = record.get(key)

            try:
                value = float(value)

                if math.isfinite(value):
                    self.values.append(value)
                else:
                    self.values.append(None)

            except (TypeError, ValueError):
                self.values.append(None)

        self.chart_title = title
        self.value_key = key
        self.unit = unit

        self.update()

    def paintEvent(self, event):

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        painter.fillRect(self.rect(), QColor("#111820"))

        width = self.width()
        height = self.height()

        painter.setPen(QColor("#E8F0F5"))
        painter.setFont(QFont("Arial", 10, QFont.Weight.Bold))
        painter.drawText(18, 24, self.chart_title)

        if not self.values or not any(
            value is not None for value in self.values
        ):

            painter.setPen(QColor("#8495A3"))
            painter.drawText(
                20, height // 2,
                "No telemetry data available."
            )
            return

        valid = [
            value for value in self.values
            if value is not None
        ]

        minimum = min(valid)
        maximum = max(valid)

        if maximum == minimum:
            maximum += 1
            minimum -= 1

        left = 55
        right = width - 20
        top = 48
        bottom = height - 35

        chart_width = max(1, right - left)
        chart_height = max(1, bottom - top)

        painter.setPen(QPen(QColor("#263744"), 1))

        for index in range(5):

            y = top + (chart_height * index / 4)
            painter.drawLine(
                int(left), int(y),
                int(right), int(y)
            )

        painter.setFont(QFont("Arial", 8))
        painter.setPen(QColor("#8495A3"))

        for index in range(5):

            value = maximum - (
                (maximum - minimum) * index / 4
            )

            y = top + (chart_height * index / 4)

            painter.drawText(
                5, int(y + 4),
                f"{value:.1f}"
            )

        painter.drawText(
            left, height - 10,
            "Telemetry record sequence"
        )

        if len(self.values) == 1:
            x_positions = [left + chart_width / 2]
        else:
            x_positions = [
                left + chart_width * index /
                (len(self.values) - 1)
                for index in range(len(self.values))
            ]

        painter.setPen(
            QPen(QColor("#45F0A5"), 2)
        )

        previous = None

        for index, value in enumerate(self.values):

            if value is None:
                previous = None
                continue

            normalized = (
                (value - minimum) /
                (maximum - minimum)
            )

            y = bottom - normalized * chart_height
            point = (int(x_positions[index]), int(y))

            if previous is not None:
                painter.drawLine(
                    previous[0], previous[1],
                    point[0], point[1]
                )

            previous = point

        painter.end()


# ==========================================================
# ADVANCED FLIGHT FORENSICS
# ==========================================================

class AdvancedForensicsPage(QWidget):

    def __init__(self, db):

        super().__init__()

        self.db = db
        self.flights = []
        self.records = []
        self.findings = []
        self.current_flight = None
        self.analysis_summary = {}

        self.build_ui()
        self.refresh()

    # ======================================================
    # UI
    # ======================================================

    def build_ui(self):

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 25, 28, 28)
        root.setSpacing(16)

        header = QHBoxLayout()

        heading_box = QVBoxLayout()

        title = QLabel("Advanced Flight Forensics")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Telemetry anomaly detection, GPS integrity "
            "and flight risk intelligence."
        )
        subtitle.setObjectName("Subtitle")

        heading_box.addWidget(title)
        heading_box.addWidget(subtitle)

        header.addLayout(heading_box)
        header.addStretch()

        self.flight_selector = QComboBox()
        self.flight_selector.setMinimumWidth(230)
        self.flight_selector.currentIndexChanged.connect(
            self.analyze_selected_flight
        )

        header.addWidget(self.flight_selector)

        refresh_button = QPushButton("REFRESH")
        refresh_button.setObjectName("SecondaryButton")
        refresh_button.clicked.connect(self.refresh)

        header.addWidget(refresh_button)

        root.addLayout(header)

        # Metrics

        metrics = QGridLayout()
        metrics.setSpacing(12)

        self.metric_labels = {}

        metric_definitions = [
            ("risk", "Flight Risk"),
            ("anomalies", "Anomalies"),
            ("gps", "GPS Alerts"),
            ("battery", "Battery Alerts"),
            ("records", "Telemetry Records"),
            ("geofence", "Geofence Alerts")
        ]

        for index, (key, label_text) in enumerate(
            metric_definitions
        ):

            card = QFrame()
            card.setObjectName("MetricCard")

            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(14, 13, 14, 13)

            heading = QLabel(label_text.upper())
            heading.setObjectName("MetricTitle")

            value = QLabel("--")
            value.setObjectName("MetricValue")

            card_layout.addWidget(heading)
            card_layout.addWidget(value)

            self.metric_labels[key] = value

            metrics.addWidget(
                card,
                index // 3,
                index % 3
            )

        root.addLayout(metrics)

        self.tabs = QTabWidget()

        # --------------------------------------------------
        # Analysis tab
        # --------------------------------------------------

        analysis_tab = QWidget()
        analysis_layout = QVBoxLayout(analysis_tab)
        analysis_layout.setSpacing(12)

        analysis_header = QHBoxLayout()

        self.risk_label = QLabel(
            "FLIGHT ASSESSMENT: WAITING FOR DATA"
        )
        self.risk_label.setObjectName("SectionTitle")

        analysis_header.addWidget(self.risk_label)
        analysis_header.addStretch()

        self.chart_selector = QComboBox()
        self.chart_selector.addItem(
            "Altitude Profile", "altitude_m"
        )
        self.chart_selector.addItem(
            "Speed Profile", "speed_m_s"
        )
        self.chart_selector.addItem(
            "Battery Voltage", "battery_voltage_v"
        )

        self.chart_selector.currentIndexChanged.connect(
            self.update_chart
        )

        analysis_header.addWidget(self.chart_selector)
        analysis_layout.addLayout(analysis_header)

        self.chart = TelemetryChart()
        analysis_layout.addWidget(self.chart)

        self.summary_box = QTextEdit()
        self.summary_box.setReadOnly(True)
        self.summary_box.setMinimumHeight(145)
        self.summary_box.setPlaceholderText(
            "Flight investigation summary will appear here."
        )

        analysis_layout.addWidget(self.summary_box)

        self.tabs.addTab(
            analysis_tab,
            "Flight Assessment"
        )

        # --------------------------------------------------
        # Findings tab
        # --------------------------------------------------

        findings_tab = QWidget()
        findings_layout = QVBoxLayout(findings_tab)
        findings_layout.setSpacing(10)

        findings_heading = QLabel(
            "DETECTED FORENSIC INDICATORS"
        )
        findings_heading.setObjectName("SectionTitle")

        findings_layout.addWidget(findings_heading)

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels([
            "Severity", "Category", "Timestamp",
            "Observation", "Measured Value", "Reference"
        ])

        self.configure_table(self.findings_table)
        findings_layout.addWidget(self.findings_table)

        self.tabs.addTab(
            findings_tab,
            "Anomaly Findings"
        )

        # --------------------------------------------------
        # Telemetry tab
        # --------------------------------------------------

        telemetry_tab = QWidget()
        telemetry_layout = QVBoxLayout(telemetry_tab)

        telemetry_heading = QLabel(
            "FLIGHT TELEMETRY RECORDS"
        )
        telemetry_heading.setObjectName("SectionTitle")

        telemetry_layout.addWidget(telemetry_heading)

        self.telemetry_table = QTableWidget(0, 7)
        self.telemetry_table.setHorizontalHeaderLabels([
            "Time (s)", "Latitude", "Longitude",
            "Altitude (m)", "Speed (m/s)",
            "Battery (V)", "GPS Status"
        ])

        self.configure_table(self.telemetry_table)
        telemetry_layout.addWidget(self.telemetry_table)

        self.tabs.addTab(
            telemetry_tab,
            "Telemetry Inspection"
        )

        root.addWidget(self.tabs)

        # --------------------------------------------------
        # Actions
        # --------------------------------------------------

        actions = QHBoxLayout()

        analyze_button = QPushButton("RUN FORENSIC ANALYSIS")
        analyze_button.setObjectName("PrimaryButton")
        analyze_button.clicked.connect(
            self.analyze_selected_flight
        )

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

        actions.addWidget(analyze_button)
        actions.addWidget(export_json)
        actions.addWidget(export_csv)
        actions.addStretch()

        root.addLayout(actions)

    # ======================================================
    # TABLE CONFIGURATION
    # ======================================================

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

        table.setSortingEnabled(False)
        table.setWordWrap(False)
        table.setMinimumHeight(250)

    # ======================================================
    # SAFE VALUE HELPERS
    # ======================================================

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
    def display(value, decimals=2):

        if value is None:
            return "N/A"

        try:
            return f"{float(value):.{decimals}f}"
        except (TypeError, ValueError):
            return str(value)

    @staticmethod
    def haversine(lat1, lon1, lat2, lon2):

        radius = 6371000

        lat1 = math.radians(lat1)
        lat2 = math.radians(lat2)

        delta_lat = math.radians(lat2 - lat1)
        delta_lon = math.radians(lon2 - lon1)

        a = (
            math.sin(delta_lat / 2) ** 2
            + math.cos(lat1)
            * math.cos(lat2)
            * math.sin(delta_lon / 2) ** 2
        )

        return radius * 2 * math.atan2(
            math.sqrt(a),
            math.sqrt(max(0, 1 - a))
        )

    def add_finding(
        self,
        severity,
        category,
        timestamp,
        observation,
        measured="N/A",
        reference="N/A"
    ):

        self.findings.append({
            "severity": severity,
            "category": category,
            "timestamp_s": timestamp,
            "observation": observation,
            "measured_value": measured,
            "reference": reference
        })

    # ======================================================
    # GEOFENCE LOADING
    # ======================================================

    def load_geofences(self):

        if not GEOFENCE_FILE.exists():
            return []

        try:

            with open(
                GEOFENCE_FILE,
                "r",
                encoding="utf-8"
            ) as file:

                data = json.load(file)

            if isinstance(data, dict):
                geofences = data.get("geofences", [])
            elif isinstance(data, list):
                geofences = data
            else:
                return []

            return [
                item for item in geofences
                if isinstance(item, dict)
            ]

        except Exception:
            return []

    def check_geofence(self, latitude, longitude):

        alerts = []

        for fence in self.load_geofences():

            center_lat = self.number(
                fence.get("latitude", fence.get("lat"))
            )

            center_lon = self.number(
                fence.get("longitude", fence.get("lon"))
            )

            radius = self.number(
                fence.get("radius_m", fence.get("radius"))
            )

            if (
                center_lat is None
                or center_lon is None
                or radius is None
                or radius <= 0
            ):
                continue

            distance = self.haversine(
                latitude,
                longitude,
                center_lat,
                center_lon
            )

            if distance > radius:

                alerts.append({
                    "name": fence.get("name", "Unnamed geofence"),
                    "distance": distance,
                    "radius": radius
                })

        return alerts

    # ======================================================
    # FLIGHT ANALYSIS ENGINE
    # ======================================================

    def analyze_records(self, records):

        self.findings = []

        if not records:
            self.analysis_summary = {}
            return

        valid_gps_count = 0
        invalid_gps_count = 0
        gps_alert_count = 0
        battery_alert_count = 0
        geofence_alert_count = 0

        speeds = []
        altitudes = []
        voltages = []

        for record in records:

            speed = self.number(record.get("speed_m_s"))
            altitude = self.number(record.get("altitude_m"))
            voltage = self.number(
                record.get("battery_voltage_v")
            )

            if speed is not None:
                speeds.append(speed)

            if altitude is not None:
                altitudes.append(altitude)

            if voltage is not None:
                voltages.append(voltage)

        # GPS validation and geofence checks

        for index, record in enumerate(records):

            timestamp = self.number(
                record.get("timestamp_s")
            )

            latitude = self.number(record.get("latitude"))
            longitude = self.number(record.get("longitude"))

            valid_coordinates = (
                latitude is not None
                and longitude is not None
                and -90 <= latitude <= 90
                and -180 <= longitude <= 180
                and not (
                    latitude == 0 and longitude == 0
                )
            )

            if valid_coordinates:

                valid_gps_count += 1

                fence_alerts = self.check_geofence(
                    latitude,
                    longitude
                )

                for alert in fence_alerts:

                    geofence_alert_count += 1

                    self.add_finding(
                        "HIGH",
                        "GEOFENCE",
                        timestamp,
                        (
                            f"Position outside configured "
                            f"geofence: {alert['name']}"
                        ),
                        f"{alert['distance']:.1f} m",
                        f"Allowed radius: {alert['radius']:.1f} m"
                    )

            else:

                invalid_gps_count += 1

                self.add_finding(
                    "MEDIUM",
                    "GPS INTEGRITY",
                    timestamp,
                    "Missing or invalid GPS coordinates.",
                    f"{latitude}, {longitude}",
                    "Latitude -90 to 90; longitude -180 to 180"
                )

            if index == 0:
                continue

            previous = records[index - 1]

            previous_time = self.number(
                previous.get("timestamp_s")
            )

            previous_lat = self.number(
                previous.get("latitude")
            )

            previous_lon = self.number(
                previous.get("longitude")
            )

            previous_speed = self.number(
                previous.get("speed_m_s")
            )

            current_speed = self.number(
                record.get("speed_m_s")
            )

            current_altitude = self.number(
                record.get("altitude_m")
            )

            previous_altitude = self.number(
                previous.get("altitude_m")
            )

            previous_voltage = self.number(
                previous.get("battery_voltage_v")
            )

            current_voltage = self.number(
                record.get("battery_voltage_v")
            )

            if (
                timestamp is not None
                and previous_time is not None
                and timestamp > previous_time
            ):

                delta_time = timestamp - previous_time

                # GPS jump / position-speed mismatch

                if (
                    valid_coordinates
                    and previous_lat is not None
                    and previous_lon is not None
                    and -90 <= previous_lat <= 90
                    and -180 <= previous_lon <= 180
                    and not (
                        previous_lat == 0
                        and previous_lon == 0
                    )
                ):

                    distance = self.haversine(
                        previous_lat,
                        previous_lon,
                        latitude,
                        longitude
                    )

                    implied_speed = distance / delta_time

                    reference_speed = max(
                        80.0,
                        (
                            current_speed or 0
                        ) * 4 + 20
                    )

                    if implied_speed > reference_speed:

                        gps_alert_count += 1

                        self.add_finding(
                            "HIGH",
                            "GPS MOVEMENT ANOMALY",
                            timestamp,
                            (
                                "Position change implies an "
                                "unusually high ground speed. "
                                "Review GPS integrity and telemetry."
                            ),
                            f"{implied_speed:.2f} m/s",
                            f"Review threshold: {reference_speed:.2f} m/s"
                        )

                # Altitude rate

                if (
                    current_altitude is not None
                    and previous_altitude is not None
                ):

                    vertical_rate = abs(
                        current_altitude - previous_altitude
                    ) / delta_time

                    if vertical_rate > 15:

                        self.add_finding(
                            "MEDIUM",
                            "ALTITUDE ANOMALY",
                            timestamp,
                            "Unusually rapid altitude change detected.",
                            f"{vertical_rate:.2f} m/s",
                            "Review threshold: 15 m/s"
                        )

                # Battery voltage drop

                if (
                    current_voltage is not None
                    and previous_voltage is not None
                ):

                    voltage_drop = (
                        previous_voltage - current_voltage
                    )

                    if voltage_drop >= 1.5:

                        battery_alert_count += 1

                        self.add_finding(
                            "HIGH",
                            "BATTERY ANOMALY",
                            timestamp,
                            "Sudden battery voltage decrease detected.",
                            f"{voltage_drop:.2f} V drop",
                            "Review threshold: 1.5 V per sample"
                        )

                # Reported speed

                if (
                    current_speed is not None
                    and current_speed > 35
                ):

                    self.add_finding(
                        "MEDIUM",
                        "HIGH SPEED",
                        timestamp,
                        "Reported speed exceeds the general review threshold.",
                        f"{current_speed:.2f} m/s",
                        "Review threshold: 35 m/s"
                    )

        # Statistical speed anomaly detection

        if len(speeds) >= 5:

            sorted_speeds = sorted(speeds)
            middle = len(sorted_speeds) // 2

            if len(sorted_speeds) % 2:
                median_speed = sorted_speeds[middle]
            else:
                median_speed = (
                    sorted_speeds[middle - 1]
                    + sorted_speeds[middle]
                ) / 2

            deviations = sorted(
                abs(value - median_speed)
                for value in speeds
            )

            middle = len(deviations) // 2

            if len(deviations) % 2:
                mad = deviations[middle]
            else:
                mad = (
                    deviations[middle - 1]
                    + deviations[middle]
                ) / 2

            speed_threshold = max(
                25.0,
                median_speed + 6 * mad
            )

            for record in records:

                speed = self.number(
                    record.get("speed_m_s")
                )

                if (
                    speed is not None
                    and speed > speed_threshold
                ):

                    self.add_finding(
                        "MEDIUM",
                        "SPEED OUTLIER",
                        self.number(record.get("timestamp_s")),
                        "Speed is a statistical outlier in this flight.",
                        f"{speed:.2f} m/s",
                        f"Calculated threshold: {speed_threshold:.2f} m/s"
                    )

        # Risk score

        weights = {
            "CRITICAL": 25,
            "HIGH": 12,
            "MEDIUM": 6,
            "LOW": 2,
            "INFO": 0
        }

        raw_score = sum(
            weights.get(
                finding["severity"].upper(),
                0
            )
            for finding in self.findings
        )

        risk_score = min(100, raw_score)

        if risk_score >= 70:
            risk_level = "CRITICAL"
        elif risk_score >= 40:
            risk_level = "HIGH"
        elif risk_score >= 15:
            risk_level = "MODERATE"
        else:
            risk_level = "LOW"

        self.analysis_summary = {
            "records": len(records),
            "valid_gps": valid_gps_count,
            "invalid_gps": invalid_gps_count,
            "gps_alerts": gps_alert_count,
            "battery_alerts": battery_alert_count,
            "geofence_alerts": geofence_alert_count,
            "anomalies": len(self.findings),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "max_speed": max(speeds) if speeds else None,
            "max_altitude": max(altitudes) if altitudes else None,
            "min_battery_voltage": (
                min(voltages) if voltages else None
            )
        }

    # ======================================================
    # LOAD AND REFRESH
    # ======================================================

    def refresh(self):

        try:

            self.flights = self.db.get_flights()

            previous_id = None

            if self.current_flight:
                previous_id = self.current_flight.get("id")

            self.flight_selector.blockSignals(True)
            self.flight_selector.clear()

            for flight in self.flights:

                self.flight_selector.addItem(
                    (
                        f"Flight #{flight['id']} - "
                        f"{flight['file_name']}"
                    ),
                    flight["id"]
                )

            selected_index = 0

            if previous_id is not None:

                for index, flight in enumerate(self.flights):

                    if flight["id"] == previous_id:
                        selected_index = index
                        break

            self.flight_selector.setCurrentIndex(
                selected_index if self.flights else -1
            )

            self.flight_selector.blockSignals(False)

            if self.flights:
                self.analyze_selected_flight()
            else:
                self.clear_analysis()

        except Exception as error:

            self.flight_selector.blockSignals(False)

            QMessageBox.warning(
                self,
                "Advanced Forensics",
                f"Unable to load flight records:\n{error}"
            )

    def clear_analysis(self):

        self.current_flight = None
        self.records = []
        self.findings = []
        self.analysis_summary = {}

        for label in self.metric_labels.values():
            label.setText("--")

        self.risk_label.setText(
            "FLIGHT ASSESSMENT: NO FLIGHT SELECTED"
        )

        self.summary_box.clear()
        self.findings_table.setRowCount(0)
        self.telemetry_table.setRowCount(0)

        self.chart.set_data(
            [],
            "altitude_m",
            "ALTITUDE PROFILE",
            "m"
        )

    def analyze_selected_flight(self):

        flight_id = self.flight_selector.currentData()

        if flight_id is None:
            self.clear_analysis()
            return

        try:

            self.current_flight = next(
                (
                    flight for flight in self.flights
                    if flight["id"] == flight_id
                ),
                None
            )

            if self.current_flight is None:
                self.clear_analysis()
                return

            self.records = self.db.get_flight_telemetry(
                flight_id
            )

            self.analyze_records(self.records)

            self.update_metrics()
            self.update_findings_table()
            self.update_telemetry_table()
            self.update_chart()
            self.update_summary()

        except Exception as error:

            QMessageBox.warning(
                self,
                "Flight Analysis Error",
                str(error)
            )

    # ======================================================
    # UPDATE DASHBOARD
    # ======================================================

    def update_metrics(self):

        summary = self.analysis_summary

        values = {
            "risk": (
                f"{summary.get('risk_score', 0)}/100"
            ),
            "anomalies": summary.get("anomalies", 0),
            "gps": (
                summary.get("gps_alerts", 0)
                + summary.get("invalid_gps", 0)
            ),
            "battery": summary.get("battery_alerts", 0),
            "records": summary.get("records", 0),
            "geofence": summary.get("geofence_alerts", 0)
        }

        for key, value in values.items():
            self.metric_labels[key].setText(str(value))

        self.risk_label.setText(
            (
                f"FLIGHT RISK: {summary.get('risk_level', 'N/A')} "
                f"| SCORE: {summary.get('risk_score', 0)}/100"
            )
        )

    def update_summary(self):

        if not self.current_flight:
            return

        flight = self.current_flight
        summary = self.analysis_summary

        lines = [
            "DRONEGUARD X - FLIGHT FORENSIC ASSESSMENT",
            "=" * 48,
            f"Flight ID: {flight['id']}",
            f"File: {flight['file_name']}",
            f"Format: {flight['source_format']}",
            f"Imported: {flight.get('imported_at', 'N/A')}",
            "",
            "RISK ASSESSMENT",
            "-" * 48,
            f"Risk level: {summary.get('risk_level')}",
            f"Risk score: {summary.get('risk_score')}/100",
            f"Detected indicators: {summary.get('anomalies')}",
            "",
            "GPS INTEGRITY",
            "-" * 48,
            f"Valid GPS records: {summary.get('valid_gps')}",
            f"Invalid GPS records: {summary.get('invalid_gps')}",
            f"GPS movement alerts: {summary.get('gps_alerts')}",
            f"Geofence alerts: {summary.get('geofence_alerts')}",
            "",
            "FLIGHT PERFORMANCE",
            "-" * 48,
            f"Maximum speed: {self.display(summary.get('max_speed'))} m/s",
            f"Maximum altitude: {self.display(summary.get('max_altitude'))} m",
            (
                "Minimum battery voltage: "
                f"{self.display(summary.get('min_battery_voltage'))} V"
            ),
            f"Battery alerts: {summary.get('battery_alerts')}",
            "",
            "INVESTIGATION NOTES",
            "-" * 48,
            (
                "These results are heuristic forensic indicators. "
                "They require analyst review and are not conclusive "
                "proof of spoofing, hardware failure or malicious activity."
            )
        ]

        self.summary_box.setPlainText("\n".join(lines))

    # ======================================================
    # FINDINGS TABLE
    # ======================================================

    def update_findings_table(self):

        self.findings_table.setSortingEnabled(False)
        self.findings_table.setRowCount(0)

        severity_order = {
            "CRITICAL": 0,
            "HIGH": 1,
            "MEDIUM": 2,
            "LOW": 3,
            "INFO": 4
        }

        ordered = sorted(
            self.findings,
            key=lambda item: severity_order.get(
                item["severity"], 5
            )
        )

        for finding in ordered:

            row = self.findings_table.rowCount()
            self.findings_table.insertRow(row)

            values = [
                finding["severity"],
                finding["category"],
                self.display(finding["timestamp_s"]),
                finding["observation"],
                finding["measured_value"],
                finding["reference"]
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                if column == 0:

                    colors = {
                        "CRITICAL": "#FF4D6D",
                        "HIGH": "#FF8C42",
                        "MEDIUM": "#E5C453",
                        "LOW": "#45F0A5",
                        "INFO": "#8AA4B8"
                    }

                    item.setForeground(
                        QColor(colors.get(value, "#FFFFFF"))
                    )

                self.findings_table.setItem(
                    row,
                    column,
                    item
                )

        self.findings_table.setSortingEnabled(False)

    # ======================================================
    # TELEMETRY TABLE
    # ======================================================

    def update_telemetry_table(self):

        self.telemetry_table.setRowCount(0)

        for index, record in enumerate(self.records):

            row = self.telemetry_table.rowCount()
            self.telemetry_table.insertRow(row)

            latitude = self.number(record.get("latitude"))
            longitude = self.number(record.get("longitude"))

            valid_gps = (
                latitude is not None
                and longitude is not None
                and -90 <= latitude <= 90
                and -180 <= longitude <= 180
                and not (
                    latitude == 0 and longitude == 0
                )
            )

            values = [
                self.display(record.get("timestamp_s")),
                self.display(latitude, 6),
                self.display(longitude, 6),
                self.display(record.get("altitude_m")),
                self.display(record.get("speed_m_s")),
                self.display(record.get("battery_voltage_v")),
                "VALID" if valid_gps else "INVALID"
            ]

            for column, value in enumerate(values):

                item = QTableWidgetItem(str(value))

                if column == 6:
                    item.setForeground(
                        QColor(
                            "#45F0A5"
                            if value == "VALID"
                            else "#FF8C42"
                        )
                    )

                self.telemetry_table.setItem(
                    row,
                    column,
                    item
                )

    # ======================================================
    # CHART
    # ======================================================

    def update_chart(self):

        key = self.chart_selector.currentData()

        chart_settings = {
            "altitude_m": (
                "ALTITUDE PROFILE",
                "m"
            ),
            "speed_m_s": (
                "SPEED PROFILE",
                "m/s"
            ),
            "battery_voltage_v": (
                "BATTERY VOLTAGE PROFILE",
                "V"
            )
        }

        title, unit = chart_settings.get(
            key,
            ("TELEMETRY PROFILE", "")
        )

        self.chart.set_data(
            self.records,
            key,
            title,
            unit
        )

    # ======================================================
    # REPORT EXPORT
    # ======================================================

    def export_report(self, export_type):

        if not self.current_flight:

            QMessageBox.warning(
                self,
                "No Flight Selected",
                "Import or select a flight before exporting."
            )
            return

        flight_id = self.current_flight["id"]

        default_name = (
            f"flight_{flight_id}_forensic_report"
        )

        if export_type == "json":

            path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Forensic Report",
                str(REPORTS_DIR / f"{default_name}.json"),
                "JSON Files (*.json)"
            )

        else:

            path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Forensic Findings",
                str(REPORTS_DIR / f"{default_name}.csv"),
                "CSV Files (*.csv)"
            )

        if not path:
            return

        try:

            if export_type == "json":

                output = {
                    "report_name": "DroneGuard X Advanced Flight Forensics",
                    "generated_at": datetime.now().isoformat(),
                    "flight": self.current_flight,
                    "assessment": self.analysis_summary,
                    "findings": self.findings,
                    "analyst_notice": (
                        "Automated indicators require analyst review. "
                        "They do not independently establish GPS spoofing, "
                        "malicious activity or hardware failure."
                    )
                }

                if not path.lower().endswith(".json"):
                    path += ".json"

                with open(
                    path,
                    "w",
                    encoding="utf-8"
                ) as file:

                    json.dump(
                        output,
                        file,
                        indent=4,
                        default=str
                    )

            else:

                if not path.lower().endswith(".csv"):
                    path += ".csv"

                with open(
                    path,
                    "w",
                    newline="",
                    encoding="utf-8"
                ) as file:

                    writer = csv.writer(file)

                    writer.writerow([
                        "Severity",
                        "Category",
                        "Timestamp (s)",
                        "Observation",
                        "Measured Value",
                        "Reference"
                    ])

                    for finding in self.findings:

                        writer.writerow([
                            finding["severity"],
                            finding["category"],
                            finding["timestamp_s"],
                            finding["observation"],
                            finding["measured_value"],
                            finding["reference"]
                        ])

            QMessageBox.information(
                self,
                "Export Successful",
                f"Forensic report exported:\n{path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )
