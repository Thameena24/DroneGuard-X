
import csv
import json
import math
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt, QPointF, QTimer
from PySide6.QtGui import QPainter, QPen, QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QComboBox, QTableWidget,
    QTableWidgetItem, QHeaderView, QMessageBox,
    QSizePolicy, QFrame, QSlider, QFileDialog
)

from app.forensics.advanced_forensics import analyze_telemetry


PROJECT_ROOT = Path(__file__).resolve().parents[2]
GEOFENCE_FILE = PROJECT_ROOT / "data" / "geofences.json"
REPORTS_DIR = PROJECT_ROOT / "reports"


# ==========================================================
# SAFE HELPERS
# ==========================================================

def number(value):
    try:
        result = float(value)
        return result if math.isfinite(result) else None
    except (TypeError, ValueError):
        return None


def record_value(record, *keys):
    for key in keys:
        value = record.get(key)
        if value is not None:
            return value
    return None


def valid_gps(record):
    lat = number(record_value(record, "latitude", "lat"))
    lon = number(record_value(record, "longitude", "lon", "lng"))

    if lat is None or lon is None:
        return None

    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None

    return lat, lon


def calculate_distance(lat1, lon1, lat2, lon2):
    """Calculate approximate ground distance using the Haversine formula."""

    radius = 6371000

    p1 = math.radians(lat1)
    p2 = math.radians(lat2)

    delta_lat = math.radians(lat2 - lat1)
    delta_lon = math.radians(lon2 - lon1)

    a = (
        math.sin(delta_lat / 2) ** 2
        + math.cos(p1) * math.cos(p2)
        * math.sin(delta_lon / 2) ** 2
    )

    return radius * 2 * math.atan2(
        math.sqrt(a),
        math.sqrt(max(0, 1 - a))
    )


def create_section_card(title):
    frame = QFrame()
    frame.setObjectName("VisualizationCard")

    layout = QVBoxLayout(frame)
    layout.setContentsMargins(15, 15, 15, 15)
    layout.setSpacing(12)

    heading = QLabel(title)
    heading.setObjectName("SectionTitle")
    layout.addWidget(heading)

    return frame, layout


# ==========================================================
# TELEMETRY CHART
# ==========================================================

class PlotWidget(QWidget):

    def __init__(self, title, unit="", parent=None):
        super().__init__(parent)

        self.title = title
        self.unit = unit
        self.values = []
        self.current_index = -1

        self.setMinimumHeight(245)
        self.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed
        )

    def set_values(self, values):
        self.values = [number(value) for value in values]
        self.current_index = -1
        self.update()

    def set_current_index(self, index):
        self.current_index = index
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        painter.fillRect(self.rect(), QColor("#111827"))

        painter.setPen(QColor("#E5E7EB"))
        painter.setFont(QFont("Arial", 10, QFont.Weight.Bold))
        painter.drawText(16, 24, self.title)

        valid = [
            value for value in self.values
            if value is not None
        ]

        if len(valid) < 2:
            painter.setPen(QColor("#9CA3AF"))
            painter.drawText(
                20, 70,
                "Not enough telemetry data to draw this chart."
            )
            return

        left = 58
        right = self.width() - 20
        top = 48
        bottom = self.height() - 42

        if right <= left or bottom <= top:
            return

        minimum = min(valid)
        maximum = max(valid)

        if maximum == minimum:
            maximum += 1
            minimum -= 1

        painter.setPen(QPen(QColor("#263449"), 1))

        for index in range(5):
            y = top + (bottom - top) * index / 4

            painter.drawLine(
                int(left), int(y),
                int(right), int(y)
            )

        painter.setPen(QColor("#9CA3AF"))
        painter.setFont(QFont("Arial", 8))

        painter.drawText(5, top + 4, f"{maximum:.2f}")
        painter.drawText(5, bottom, f"{minimum:.2f}")

        points = []

        for index, value in enumerate(self.values):
            if value is None:
                points.append(None)
                continue

            x = left + (
                (right - left) * index
                / max(1, len(self.values) - 1)
            )

            y = bottom - (
                (value - minimum) / (maximum - minimum)
            ) * (bottom - top)

            points.append(QPointF(x, y))

        painter.setPen(QPen(QColor("#38BDF8"), 2.5))

        previous = None

        for point in points:
            if point is None:
                previous = None
                continue

            if previous is not None:
                painter.drawLine(previous, point)

            previous = point

        # Playback position
        if (
            0 <= self.current_index < len(points)
            and points[self.current_index] is not None
        ):
            point = points[self.current_index]

            painter.setPen(QPen(QColor("#F97316"), 2))
            painter.setBrush(QBrush(QColor("#F97316")))
            painter.drawEllipse(point, 6, 6)

        painter.setPen(QColor("#9CA3AF"))
        painter.drawText(
            left,
            self.height() - 10,
            f"Samples: {len(valid)} | {self.unit}"
        )


# ==========================================================
# GPS ROUTE MAP
# ==========================================================

class RouteMapWidget(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.records = []
        self.geofences = []
        self.suspicious_times = set()
        self.current_index = -1

        self.setMinimumHeight(390)
        self.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed
        )

    def set_data(self, records, geofences, suspicious_times):
        self.records = records
        self.geofences = geofences
        self.suspicious_times = suspicious_times
        self.current_index = -1
        self.update()

    def set_current_index(self, index):
        self.current_index = index
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        painter.fillRect(self.rect(), QColor("#111827"))

        painter.setPen(QColor("#E5E7EB"))
        painter.setFont(QFont("Arial", 11, QFont.Weight.Bold))
        painter.drawText(16, 25, "GPS FLIGHT PATH")

        valid = []

        for index, record in enumerate(self.records):
            gps = valid_gps(record)

            if gps:
                valid.append((index, record, gps[0], gps[1]))

        if not valid:
            painter.setPen(QColor("#9CA3AF"))
            painter.drawText(
                20, 70,
                "No valid GPS coordinates found in this flight."
            )
            return

        min_lat = min(item[2] for item in valid)
        max_lat = max(item[2] for item in valid)
        min_lon = min(item[3] for item in valid)
        max_lon = max(item[3] for item in valid)

        lat_span = max(max_lat - min_lat, 0.00001)
        lon_span = max(max_lon - min_lon, 0.00001)

        left = 55
        right = self.width() - 40
        top = 55
        bottom = self.height() - 55

        if right <= left or bottom <= top:
            return

        def project(lat, lon):
            x = left + (
                (lon - min_lon) / lon_span
            ) * (right - left)

            y = bottom - (
                (lat - min_lat) / lat_span
            ) * (bottom - top)

            return QPointF(x, y)

        # Grid
        painter.setPen(QPen(QColor("#263449"), 1))

        for index in range(1, 7):
            x = left + (right - left) * index / 7
            y = top + (bottom - top) * index / 7

            painter.drawLine(int(x), top, int(x), bottom)
            painter.drawLine(left, int(y), right, int(y))

        # Geofences
        for zone in self.geofences:
            lat = number(record_value(zone, "latitude", "lat"))
            lon = number(record_value(zone, "longitude", "lon", "lng"))
            radius = number(record_value(zone, "radius_m", "radius"))

            if (
                lat is None or lon is None or radius is None
                or radius <= 0
                or not (-90 <= lat <= 90 and -180 <= lon <= 180)
            ):
                continue

            centre = project(lat, lon)

            lat_radius = radius / 111320.0
            lon_radius = radius / (
                111320.0 * max(
                    0.05,
                    abs(math.cos(math.radians(lat)))
                )
            )

            rx = lon_radius / lon_span * (right - left)
            ry = lat_radius / lat_span * (bottom - top)

            painter.setPen(
                QPen(QColor("#F59E0B"), 1.5, Qt.PenStyle.DashLine)
            )
            painter.setBrush(QBrush(QColor(245, 158, 11, 25)))

            painter.drawEllipse(
                centre,
                max(3, min(rx, right - left)),
                max(3, min(ry, bottom - top))
            )

            painter.setPen(QColor("#FBBF24"))
            painter.drawText(
                int(centre.x()) + 7,
                int(centre.y()) - 7,
                str(zone.get("name", "Restricted zone"))
            )

        points = [
            (index, record, project(lat, lon))
            for index, record, lat, lon in valid
        ]

        # Route
        painter.setPen(QPen(QColor("#38BDF8"), 2.5))

        for index in range(1, len(points)):
            painter.drawLine(
                points[index - 1][2],
                points[index][2]
            )

        # Suspicious locations
        for index, record, point in points:
            timestamp = number(record.get("timestamp_s"))

            if timestamp in self.suspicious_times:
                painter.setPen(QPen(QColor("#EF4444"), 2))
                painter.setBrush(QBrush(QColor("#EF4444")))
                painter.drawEllipse(point, 6, 6)

        # Start marker
        start = points[0][2]

        painter.setPen(QPen(QColor("#22C55E"), 2))
        painter.setBrush(QBrush(QColor("#22C55E")))
        painter.drawEllipse(start, 7, 7)

        # End marker
        end = points[-1][2]

        painter.setPen(QPen(QColor("#F97316"), 2))
        painter.setBrush(QBrush(QColor("#F97316")))
        painter.drawEllipse(end, 7, 7)

        # Playback marker
        current_point = None

        if self.current_index >= 0:
            for index, record, point in points:
                if index == self.current_index:
                    current_point = point
                    break

        if current_point is not None:
            painter.setPen(QPen(QColor("#FFFFFF"), 2))
            painter.setBrush(QBrush(QColor("#A78BFA")))
            painter.drawEllipse(current_point, 9, 9)

        painter.setPen(QColor("#E5E7EB"))
        painter.drawText(
            int(start.x()) + 10,
            int(start.y()),
            "START"
        )

        painter.drawText(
            int(end.x()) + 10,
            int(end.y()),
            "END"
        )

        painter.setPen(QColor("#9CA3AF"))
        painter.setFont(QFont("Arial", 8))

        painter.drawText(
            12,
            self.height() - 12,
            "Blue: Route | Green: Start | Orange: End | "
            "Red: Anomaly | Amber: Geofence | Purple: Playback"
        )


# ==========================================================
# PROJECTED 3D-STYLE FLIGHT PROFILE
# ==========================================================

class Flight3DWidget(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.records = []

        self.setMinimumHeight(300)
        self.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed
        )

    def set_data(self, records):
        self.records = records
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        painter.fillRect(self.rect(), QColor("#111827"))

        painter.setPen(QColor("#E5E7EB"))
        painter.setFont(QFont("Arial", 10, QFont.Weight.Bold))
        painter.drawText(14, 24, "3D-STYLE FLIGHT PROFILE")

        valid = []

        for record in self.records:
            gps = valid_gps(record)
            alt = number(record.get("altitude_m"))

            if gps and alt is not None:
                valid.append((gps[0], gps[1], alt))

        if len(valid) < 2:
            painter.setPen(QColor("#9CA3AF"))
            painter.drawText(
                20, 70,
                "Insufficient GPS and altitude data."
            )
            return

        min_lat = min(item[0] for item in valid)
        max_lat = max(item[0] for item in valid)
        min_lon = min(item[1] for item in valid)
        max_lon = max(item[1] for item in valid)
        min_alt = min(item[2] for item in valid)
        max_alt = max(item[2] for item in valid)

        lat_span = max(max_lat - min_lat, 0.00001)
        lon_span = max(max_lon - min_lon, 0.00001)
        alt_span = max(max_alt - min_alt, 1.0)

        projected = []

        for lat, lon, alt in valid:
            x = (lon - min_lon) / lon_span
            y = (lat - min_lat) / lat_span
            z = (alt - min_alt) / alt_span

            px = (
                45
                + x * (self.width() * 0.70)
                + y * 55
            )

            py = (
                self.height() - 45
                - z * (self.height() * 0.55)
                - y * 35
            )

            projected.append(QPointF(px, py))

        painter.setPen(QPen(QColor("#374151"), 1))

        painter.drawLine(
            35, self.height() - 35,
            self.width() - 20, self.height() - 35
        )

        painter.drawLine(
            35, self.height() - 35,
            90, self.height() - 70
        )

        painter.drawLine(
            35, self.height() - 35,
            35, 45
        )

        painter.setPen(QPen(QColor("#A78BFA"), 2.5))

        for index in range(1, len(projected)):
            painter.drawLine(
                projected[index - 1],
                projected[index]
            )

        painter.setBrush(QBrush(QColor("#22C55E")))
        painter.drawEllipse(projected[0], 5, 5)

        painter.setBrush(QBrush(QColor("#F97316")))
        painter.drawEllipse(projected[-1], 5, 5)

        painter.setPen(QColor("#9CA3AF"))
        painter.drawText(
            12,
            self.height() - 10,
            "Projected view — not a surveyed 3D model"
        )


# ==========================================================
# MAIN FLIGHT VISUALIZATION PAGE
# ==========================================================

class FlightVisualizationPage(QWidget):

    def __init__(self, db):
        super().__init__()

        self.db = db

        self.flights = []
        self.records = []
        self.findings = []
        self.geofences = []
        self.suspicious_times = set()

        self.current_flight_id = None
        self.current_flight_name = "Flight"
        self.current_result = {}

        self.playback_index = 0
        self.playing = False

        self.playback_timer = QTimer(self)
        self.playback_timer.setInterval(250)
        self.playback_timer.timeout.connect(self.advance_playback)

        self.build_ui()
        self.load_flights()

    # ======================================================
    # USER INTERFACE
    # ======================================================

    def build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 26, 28, 30)
        root.setSpacing(18)

        self.setMinimumWidth(0)

        title = QLabel("Advanced Flight Visualization")
        title.setObjectName("PageTitle")
        root.addWidget(title)

        subtitle = QLabel(
            "GPS reconstruction, telemetry playback, "
            "flight comparison, geospatial analysis and reporting."
        )
        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)

        # Flight selector
        selector_card, selector_layout = create_section_card(
            "FLIGHT INVESTIGATION"
        )

        controls = QHBoxLayout()
        controls.setSpacing(12)

        self.flight_combo = QComboBox()
        self.flight_combo.setMinimumWidth(220)
        self.flight_combo.setMinimumHeight(38)
        self.flight_combo.currentIndexChanged.connect(
            self.load_selected_flight
        )

        refresh_button = QPushButton("REFRESH FLIGHTS")
        refresh_button.setMinimumHeight(38)
        refresh_button.clicked.connect(self.load_flights)

        controls.addWidget(QLabel("SELECT FLIGHT"))
        controls.addWidget(self.flight_combo, 1)
        controls.addWidget(refresh_button)

        selector_layout.addLayout(controls)

        self.status = QLabel("Select an imported flight.")
        self.status.setObjectName("Subtitle")
        self.status.setWordWrap(True)
        selector_layout.addWidget(self.status)

        root.addWidget(selector_card)

        # Metrics
        metrics_card, metrics_layout = create_section_card(
            "FLIGHT OVERVIEW"
        )

        metrics_grid = QGridLayout()
        metrics_grid.setSpacing(12)

        self.metric_labels = {}

        metric_names = [
            "Telemetry Records",
            "GPS Records",
            "Flight Distance",
            "Maximum Altitude",
            "Maximum Speed",
            "Flight Duration"
        ]

        for index, name in enumerate(metric_names):
            cell = QFrame()
            cell.setObjectName("VisualizationCard")

            cell_layout = QVBoxLayout(cell)
            cell_layout.setContentsMargins(12, 10, 12, 10)

            name_label = QLabel(name.upper())
            name_label.setObjectName("Subtitle")

            value_label = QLabel("--")
            value_label.setObjectName("SectionTitle")

            cell_layout.addWidget(name_label)
            cell_layout.addWidget(value_label)

            self.metric_labels[name] = value_label

            metrics_grid.addWidget(
                cell,
                index // 3,
                index % 3
            )

        metrics_layout.addLayout(metrics_grid)
        root.addWidget(metrics_card)

        # GPS map
        map_card, map_layout = create_section_card(
            "GPS ROUTE RECONSTRUCTION"
        )

        self.map_widget = RouteMapWidget()
        map_layout.addWidget(self.map_widget)

        root.addWidget(map_card)

        # Playback
        playback_card, playback_layout = create_section_card(
            "TELEMETRY TIMELINE PLAYBACK"
        )

        playback_controls = QHBoxLayout()

        self.play_button = QPushButton("PLAY")
        self.play_button.setMinimumHeight(36)
        self.play_button.clicked.connect(self.toggle_playback)

        self.stop_button = QPushButton("STOP")
        self.stop_button.setMinimumHeight(36)
        self.stop_button.clicked.connect(self.stop_playback)

        self.playback_slider = QSlider(Qt.Orientation.Horizontal)
        self.playback_slider.setMinimum(0)
        self.playback_slider.setMaximum(0)
        self.playback_slider.valueChanged.connect(
            self.seek_playback
        )

        self.playback_label = QLabel("0 / 0")
        self.playback_label.setMinimumWidth(75)

        playback_controls.addWidget(self.play_button)
        playback_controls.addWidget(self.stop_button)
        playback_controls.addWidget(self.playback_slider, 1)
        playback_controls.addWidget(self.playback_label)

        playback_layout.addLayout(playback_controls)

        self.playback_details = QLabel(
            "Select a flight to inspect telemetry playback."
        )
        self.playback_details.setObjectName("Subtitle")
        self.playback_details.setWordWrap(True)

        playback_layout.addWidget(self.playback_details)

        root.addWidget(playback_card)

        # Charts
        charts_card, charts_layout = create_section_card(
            "TELEMETRY ANALYSIS"
        )

        charts = QGridLayout()
        charts.setSpacing(14)

        self.altitude_chart = PlotWidget("ALTITUDE", "metres")
        self.speed_chart = PlotWidget("SPEED", "m/s")
        self.battery_chart = PlotWidget("BATTERY VOLTAGE", "volts")
        self.flight_3d = Flight3DWidget()

        charts.addWidget(self.altitude_chart, 0, 0)
        charts.addWidget(self.speed_chart, 0, 1)
        charts.addWidget(self.battery_chart, 1, 0)
        charts.addWidget(self.flight_3d, 1, 1)

        charts.setColumnStretch(0, 1)
        charts.setColumnStretch(1, 1)

        charts_layout.addLayout(charts)
        root.addWidget(charts_card)

        # Flight comparison
        comparison_card, comparison_layout = create_section_card(
            "FLIGHT COMPARISON"
        )

        comparison_controls = QHBoxLayout()

        comparison_controls.addWidget(
            QLabel("COMPARE WITH")
        )

        self.compare_combo = QComboBox()
        self.compare_combo.setMinimumHeight(36)
        self.compare_combo.setMinimumWidth(220)

        compare_button = QPushButton("COMPARE FLIGHTS")
        compare_button.setMinimumHeight(36)
        compare_button.clicked.connect(self.compare_flights)

        comparison_controls.addWidget(self.compare_combo, 1)
        comparison_controls.addWidget(compare_button)

        comparison_layout.addLayout(comparison_controls)

        self.comparison_result = QLabel(
            "Select another imported flight to compare its telemetry."
        )
        self.comparison_result.setObjectName("Subtitle")
        self.comparison_result.setWordWrap(True)

        comparison_layout.addWidget(self.comparison_result)

        root.addWidget(comparison_card)

        # Anomaly table
        anomaly_card, anomaly_layout = create_section_card(
            "FLIGHT ANOMALY MARKERS"
        )

        self.anomaly_table = QTableWidget(0, 4)

        self.anomaly_table.setHorizontalHeaderLabels([
            "Severity",
            "Category",
            "Timestamp (s)",
            "Details"
        ])

        self.anomaly_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        self.anomaly_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        self.anomaly_table.setAlternatingRowColors(True)
        self.anomaly_table.verticalHeader().setVisible(False)

        self.anomaly_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        self.anomaly_table.setMinimumHeight(250)
        self.anomaly_table.setWordWrap(True)

        anomaly_layout.addWidget(self.anomaly_table)
        root.addWidget(anomaly_card)

        # Export controls
        export_card, export_layout = create_section_card(
            "VISUALIZATION REPORT EXPORT"
        )

        export_controls = QHBoxLayout()

        json_button = QPushButton("EXPORT JSON REPORT")
        csv_button = QPushButton("EXPORT TELEMETRY CSV")

        json_button.setMinimumHeight(38)
        csv_button.setMinimumHeight(38)

        json_button.clicked.connect(self.export_json)
        csv_button.clicked.connect(self.export_csv)

        export_controls.addWidget(json_button)
        export_controls.addWidget(csv_button)

        export_layout.addLayout(export_controls)
        root.addWidget(export_card)

        footer = QLabel(
            "DRONEGUARD X  |  FLIGHT TELEMETRY INTELLIGENCE"
        )
        footer.setObjectName("Subtitle")
        root.addWidget(footer)

        root.addStretch()

    # ======================================================
    # GEOFENCE DATA
    # ======================================================

    def load_geofences(self):
        try:
            if not GEOFENCE_FILE.is_file():
                self.geofences = []
                return

            with open(GEOFENCE_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)

            if isinstance(data, list):
                self.geofences = data
            elif isinstance(data, dict):
                zones = data.get("geofences", [])
                self.geofences = zones if isinstance(zones, list) else []
            else:
                self.geofences = []

        except (OSError, json.JSONDecodeError):
            self.geofences = []

    # ======================================================
    # LOAD FLIGHTS
    # ======================================================

    def load_flights(self):
        try:
            raw_flights = self.db.get_flights() or []

            self.flights = [
                dict(flight) for flight in raw_flights
            ]

            previous_id = self.flight_combo.currentData()

            self.playback_timer.stop()
            self.playing = False
            self.play_button.setText("PLAY")

            self.flight_combo.blockSignals(True)
            self.compare_combo.blockSignals(True)

            self.flight_combo.clear()
            self.compare_combo.clear()

            for flight in self.flights:
                flight_id = flight.get("id")
                name = flight.get("file_name", "Flight")

                label = f"#{flight_id} — {name}"

                self.flight_combo.addItem(label, flight_id)
                self.compare_combo.addItem(label, flight_id)

            self.flight_combo.blockSignals(False)
            self.compare_combo.blockSignals(False)

            if previous_id is not None:
                index = self.flight_combo.findData(previous_id)

                if index >= 0:
                    self.flight_combo.setCurrentIndex(index)
                    self.load_selected_flight()
                    return

            if self.flights:
                self.flight_combo.setCurrentIndex(0)
                self.load_selected_flight()
            else:
                self.clear_visuals()
                self.status.setText("No imported flight logs found.")

        except Exception as error:
            self.flight_combo.blockSignals(False)
            self.compare_combo.blockSignals(False)

            QMessageBox.critical(
                self,
                "Visualization Error",
                str(error)
            )

    # ======================================================
    # CLEAR VISUALS
    # ======================================================

    def clear_visuals(self):
        self.records = []
        self.findings = []
        self.suspicious_times = set()

        self.map_widget.set_data([], [], set())

        self.altitude_chart.set_values([])
        self.speed_chart.set_values([])
        self.battery_chart.set_values([])

        self.flight_3d.set_data([])
        self.anomaly_table.setRowCount(0)

        self.playback_slider.setRange(0, 0)
        self.playback_slider.setValue(0)

        self.playback_label.setText("0 / 0")
        self.playback_details.setText("No telemetry loaded.")

        self.comparison_result.setText(
            "Select another flight to compare."
        )

        for label in self.metric_labels.values():
            label.setText("--")

    # ======================================================
    # FLIGHT METRICS
    # ======================================================

    def calculate_metrics(self, records):
        gps_records = []
        altitudes = []
        speeds = []
        timestamps = []

        for record in records:
            gps = valid_gps(record)

            if gps:
                gps_records.append(gps)

            altitude = number(record.get("altitude_m"))
            speed = number(record.get("speed_m_s"))
            timestamp = number(record.get("timestamp_s"))

            if altitude is not None:
                altitudes.append(altitude)

            if speed is not None:
                speeds.append(speed)

            if timestamp is not None:
                timestamps.append(timestamp)

        distance = 0.0

        for index in range(1, len(gps_records)):
            previous = gps_records[index - 1]
            current = gps_records[index]

            distance += calculate_distance(
                previous[0],
                previous[1],
                current[0],
                current[1]
            )

        duration = (
            max(timestamps) - min(timestamps)
            if len(timestamps) >= 2
            else 0
        )

        return {
            "telemetry_records": len(records),
            "gps_records": len(gps_records),
            "distance_m": distance,
            "max_altitude_m": max(altitudes) if altitudes else None,
            "max_speed_m_s": max(speeds) if speeds else None,
            "duration_s": duration
        }

    def update_metrics(self):
        metrics = self.calculate_metrics(self.records)

        self.metric_labels["Telemetry Records"].setText(
            str(metrics["telemetry_records"])
        )

        self.metric_labels["GPS Records"].setText(
            str(metrics["gps_records"])
        )

        self.metric_labels["Flight Distance"].setText(
            f'{metrics["distance_m"] / 1000:.3f} km'
        )

        altitude = metrics["max_altitude_m"]
        speed = metrics["max_speed_m_s"]

        self.metric_labels["Maximum Altitude"].setText(
            f"{altitude:.2f} m" if altitude is not None else "N/A"
        )

        self.metric_labels["Maximum Speed"].setText(
            f"{speed:.2f} m/s" if speed is not None else "N/A"
        )

        self.metric_labels["Flight Duration"].setText(
            f'{metrics["duration_s"]:.1f} s'
        )

    # ======================================================
    # LOAD SELECTED FLIGHT
    # ======================================================

    def load_selected_flight(self, index=None):
        flight_id = self.flight_combo.currentData()

        if flight_id is None:
            return

        try:
            self.playback_timer.stop()
            self.playing = False
            self.play_button.setText("PLAY")

            self.current_flight_id = flight_id

            selected_flight = next(
                (
                    flight for flight in self.flights
                    if flight.get("id") == flight_id
                ),
                {}
            )

            self.current_flight_name = selected_flight.get(
                "file_name",
                f"Flight_{flight_id}"
            )

            raw_records = (
                self.db.get_flight_telemetry(flight_id) or []
            )

            self.records = [
                dict(record) for record in raw_records
            ]

            self.load_geofences()

            self.current_result = analyze_telemetry(
                self.records,
                self.geofences
            ) or {}

            self.findings = self.current_result.get(
                "findings",
                []
            ) or []

            self.suspicious_times = {
                number(item.get("timestamp_s"))
                for item in self.findings
                if number(item.get("timestamp_s")) is not None
            }

            # GPS route
            self.map_widget.set_data(
                self.records,
                self.geofences,
                self.suspicious_times
            )

            # Telemetry charts
            self.altitude_chart.set_values([
                item.get("altitude_m")
                for item in self.records
            ])

            self.speed_chart.set_values([
                item.get("speed_m_s")
                for item in self.records
            ])

            self.battery_chart.set_values([
                item.get("battery_voltage_v")
                for item in self.records
            ])

            self.flight_3d.set_data(self.records)

            self.populate_anomalies(self.findings)
            self.update_metrics()

            self.playback_slider.blockSignals(True)
            self.playback_slider.setRange(
                0,
                max(0, len(self.records) - 1)
            )
            self.playback_slider.setValue(0)
            self.playback_slider.blockSignals(False)

            self.playback_index = 0
            self.update_playback_display()

            self.status.setText(
                f"Flight #{flight_id} | "
                f"{len(self.records)} telemetry records | "
                f"{len(self.findings)} forensic indicators | "
                f'{self.current_result.get("risk_level", "UNKNOWN")} risk'
            )

            self.comparison_result.setText(
                "Choose another flight and click COMPARE FLIGHTS."
            )

        except Exception as error:
            self.status.setText(
                "Could not load flight visualization."
            )

            QMessageBox.critical(
                self,
                "Flight Visualization Error",
                str(error)
            )

    # ======================================================
    # PLAYBACK
    # ======================================================

    def toggle_playback(self):
        if len(self.records) < 2:
            QMessageBox.information(
                self,
                "Playback",
                "At least two telemetry records are required."
            )
            return

        if self.playing:
            self.playback_timer.stop()
            self.playing = False
            self.play_button.setText("PLAY")
        else:
            if self.playback_index >= len(self.records) - 1:
                self.set_playback_index(0)

            self.playback_timer.start()
            self.playing = True
            self.play_button.setText("PAUSE")

    def stop_playback(self):
        self.playback_timer.stop()
        self.playing = False
        self.play_button.setText("PLAY")
        self.set_playback_index(0)

    def advance_playback(self):
        next_index = self.playback_index + 1

        if next_index >= len(self.records):
            self.playback_timer.stop()
            self.playing = False
            self.play_button.setText("PLAY")
            return

        self.set_playback_index(next_index)

    def seek_playback(self, index):
        self.set_playback_index(index)

    def set_playback_index(self, index):
        if not self.records:
            return

        index = max(0, min(index, len(self.records) - 1))
        self.playback_index = index

        self.playback_slider.blockSignals(True)
        self.playback_slider.setValue(index)
        self.playback_slider.blockSignals(False)

        self.map_widget.set_current_index(index)

        self.altitude_chart.set_current_index(index)
        self.speed_chart.set_current_index(index)
        self.battery_chart.set_current_index(index)

        self.update_playback_display()

    def update_playback_display(self):
        if not self.records:
            self.playback_label.setText("0 / 0")
            return

        index = min(self.playback_index, len(self.records) - 1)
        record = self.records[index]

        timestamp = number(record.get("timestamp_s"))
        altitude = number(record.get("altitude_m"))
        speed = number(record.get("speed_m_s"))
        battery = number(record.get("battery_voltage_v"))
        gps = valid_gps(record)

        timestamp_text = (
            f"{timestamp:.2f} s"
            if timestamp is not None
            else "N/A"
        )

        gps_text = (
            f"{gps[0]:.6f}, {gps[1]:.6f}"
            if gps else "GPS unavailable"
        )

        self.playback_label.setText(
            f"{index + 1} / {len(self.records)}"
        )

        self.playback_details.setText(
            f"Record {index + 1} | Time: {timestamp_text} | "
            f"Altitude: {altitude if altitude is not None else 'N/A'} m | "
            f"Speed: {speed if speed is not None else 'N/A'} m/s | "
            f"Battery: {battery if battery is not None else 'N/A'} V | "
            f"GPS: {gps_text}"
        )

    # ======================================================
    # ANOMALY TABLE
    # ======================================================

    def populate_anomalies(self, findings):
        self.anomaly_table.setRowCount(0)

        for row, finding in enumerate(findings):
            self.anomaly_table.insertRow(row)

            timestamp = number(finding.get("timestamp_s"))

            values = [
                finding.get("severity", ""),
                finding.get("category", ""),
                (
                    f"{timestamp:.2f}"
                    if timestamp is not None
                    else "N/A"
                ),
                finding.get("details", "")
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))

                self.anomaly_table.setItem(
                    row,
                    column,
                    item
                )

        self.anomaly_table.resizeRowsToContents()

    # ======================================================
    # FLIGHT COMPARISON
    # ======================================================

    def compare_flights(self):
        other_id = self.compare_combo.currentData()

        if other_id is None or self.current_flight_id is None:
            QMessageBox.information(
                self,
                "Flight Comparison",
                "Select two imported flights."
            )
            return

        if other_id == self.current_flight_id:
            QMessageBox.warning(
                self,
                "Flight Comparison",
                "Choose a different flight for comparison."
            )
            return

        try:
            other_records = (
                self.db.get_flight_telemetry(other_id) or []
            )

            other_records = [
                dict(record) for record in other_records
            ]

            first = self.calculate_metrics(self.records)
            second = self.calculate_metrics(other_records)

            other_flight = next(
                (
                    flight for flight in self.flights
                    if flight.get("id") == other_id
                ),
                {}
            )

            other_name = other_flight.get(
                "file_name",
                f"Flight {other_id}"
            )

            def display(value, suffix, decimals=2):
                if value is None:
                    return "N/A"
                return f"{value:.{decimals}f} {suffix}"

            report = (
                f"CURRENT FLIGHT: #{self.current_flight_id} "
                f"({self.current_flight_name})\n"
                f"COMPARISON FLIGHT: #{other_id} ({other_name})\n\n"
                f"Telemetry records: "
                f'{first["telemetry_records"]} vs '
                f'{second["telemetry_records"]}\n'
                f"GPS records: "
                f'{first["gps_records"]} vs '
                f'{second["gps_records"]}\n'
                f"Distance: "
                f'{display(first["distance_m"] / 1000, "km", 3)} vs '
                f'{display(second["distance_m"] / 1000, "km", 3)}\n'
                f"Maximum altitude: "
                f'{display(first["max_altitude_m"], "m")} vs '
                f'{display(second["max_altitude_m"], "m")}\n'
                f"Maximum speed: "
                f'{display(first["max_speed_m_s"], "m/s")} vs '
                f'{display(second["max_speed_m_s"], "m/s")}\n'
                f"Duration: "
                f'{display(first["duration_s"], "s")} vs '
                f'{display(second["duration_s"], "s")}'
            )

            self.comparison_result.setText(report)

        except Exception as error:
            QMessageBox.critical(
                self,
                "Comparison Error",
                str(error)
            )

    # ======================================================
    # REPORT DATA
    # ======================================================

    def build_report_data(self):
        metrics = self.calculate_metrics(self.records)

        return {
            "application": "DroneGuard X",
            "module": "Advanced Flight Visualization",
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "flight": {
                "id": self.current_flight_id,
                "file_name": self.current_flight_name
            },
            "risk_level": self.current_result.get(
                "risk_level",
                "UNKNOWN"
            ),
            "risk_score": self.current_result.get(
                "risk_score"
            ),
            "metrics": metrics,
            "geofences_loaded": len(self.geofences),
            "findings": self.findings,
            "telemetry": self.records,
            "notice": (
                "Automated findings are indicators for investigation, "
                "not proof of malicious activity or GPS spoofing."
            )
        }

    # ======================================================
    # JSON EXPORT
    # ======================================================

    def export_json(self):
        if not self.records or self.current_flight_id is None:
            QMessageBox.information(
                self,
                "Export",
                "Load a flight before exporting."
            )
            return

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        default_name = (
            f"flight_visualization_{self.current_flight_id}.json"
        )

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Flight Visualization Report",
            str(REPORTS_DIR / default_name),
            "JSON Files (*.json)"
        )

        if not path:
            return

        try:
            with open(path, "w", encoding="utf-8") as file:
                json.dump(
                    self.build_report_data(),
                    file,
                    indent=4,
                    default=str
                )

            QMessageBox.information(
                self,
                "Export Complete",
                f"JSON report saved successfully:\n{path}"
            )

        except (OSError, TypeError, ValueError) as error:
            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )

    # ======================================================
    # CSV EXPORT
    # ======================================================

    def export_csv(self):
        if not self.records or self.current_flight_id is None:
            QMessageBox.information(
                self,
                "Export",
                "Load a flight before exporting."
            )
            return

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        default_name = (
            f"flight_telemetry_{self.current_flight_id}.csv"
        )

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Flight Telemetry",
            str(REPORTS_DIR / default_name),
            "CSV Files (*.csv)"
        )

        if not path:
            return

        columns = [
            "id",
            "flight_id",
            "timestamp_s",
            "latitude",
            "longitude",
            "altitude_m",
            "speed_m_s",
            "battery_voltage_v"
        ]

        try:
            with open(
                path,
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=columns,
                    extrasaction="ignore"
                )

                writer.writeheader()

                for record in self.records:
                    writer.writerow(record)

            QMessageBox.information(
                self,
                "Export Complete",
                f"Telemetry CSV saved successfully:\n{path}"
            )

        except OSError as error:
            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )

    # ======================================================
    # REFRESH
    # ======================================================

    def refresh(self):
        self.load_flights()
