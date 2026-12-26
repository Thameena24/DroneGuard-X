
import hashlib
import math
import shutil
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QFrame, QLabel,
    QPushButton, QVBoxLayout, QHBoxLayout,
    QStackedWidget, QGridLayout, QSpacerItem,
    QSizePolicy, QFileDialog, QMessageBox,
    QTableWidget, QTableWidgetItem,
    QHeaderView, QApplication, QScrollArea
)

from app.database import DatabaseManager
from app.forensics.telemetry import parse_flight_log
from app.forensics.flight_analyzer import analyze_flight

from app.ui.evidence_vault import EvidenceVaultPage
from app.ui.forensic_reports import ForensicReportsPage
from app.ui.cybersecurity_page import CybersecurityPage
from app.ui.settings_page import SettingsPage
from app.ui.flight_visualization import FlightVisualizationPage
from app.ui.network_security_page import NetworkSecurityPage
from app.ui.advanced_forensics_page import AdvancedForensicsPage
from app.ui.threat_intelligence_page import ThreatIntelligencePage
from app.ui.firmware_security_page import FirmwareSecurityPage
from app.ui.security_operations_dashboard import SecurityOperationsDashboard
from app.ui.incident_response_page import IncidentResponsePage


# ==========================================================
# PROJECT PATHS
# ==========================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

EVIDENCE_DIR = PROJECT_ROOT / "evidence"
REPORTS_DIR = PROJECT_ROOT / "reports"

EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


# ==========================================================
# MAIN WINDOW
# ==========================================================

class MainWindow(QMainWindow):

    def __init__(self):
        super().__init__()

        self.db = DatabaseManager()

        self.metric_labels = {}
        self.flight_stats = {}
        self.nav_buttons = []
        self.scroll_areas = []

        self.latest_flight_id = None

        self.evidence_vault = None
        self.evidence_vault_error = None
        self.forensic_reports = None
        self.cybersecurity_page = None
        self.settings_page = None
        self.flight_visualization_page = None
        self.network_security_page = None
        self.advanced_forensics_page = None
        self.threat_intelligence_page = None
        self.firmware_security_page = None
        self.operations_dashboard = None
        self.incident_response_page = None

        self.setWindowTitle(
            "DroneGuard X | Drone Cybersecurity & Forensics"
        )

        self.resize(1450, 850)
        self.setMinimumSize(1050, 680)

        self.build_interface()
        self.refresh_dashboard()
        self.refresh_flight_table()

    # ======================================================
    # SCROLL SYSTEM
    # ======================================================

    def create_scrollable_page(self, page):

        scroll = QScrollArea()
        scroll.setObjectName("PageScrollArea")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        scroll.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )

        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )

        scroll.setAlignment(Qt.AlignmentFlag.AlignTop)

        page.setMinimumWidth(0)
        page.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Preferred
        )

        scroll.setWidget(page)

        scroll.setStyleSheet("""
            QScrollArea#PageScrollArea {
                background: transparent;
                border: none;
            }

            QScrollBar:vertical {
                background: #111820;
                width: 10px;
                margin: 3px;
                border-radius: 5px;
            }

            QScrollBar::handle:vertical {
                background: #394B5B;
                min-height: 35px;
                border-radius: 5px;
            }

            QScrollBar::handle:vertical:hover {
                background: #45F0A5;
            }

            QScrollBar::add-line:vertical,
            QScrollBar::sub-line:vertical {
                height: 0px;
                border: none;
            }

            QScrollBar::add-page:vertical,
            QScrollBar::sub-page:vertical {
                background: transparent;
            }

            QScrollBar:horizontal {
                height: 0px;
                border: none;
            }
        """)

        scroll.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding
        )

        self.scroll_areas.append(scroll)
        return scroll

    # ======================================================
    # INTERFACE
    # ======================================================

    def build_interface(self):

        central = QWidget()

        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self.setCentralWidget(central)

        main_layout.addWidget(self.create_sidebar())

        self.pages = QStackedWidget()
        self.pages.setObjectName("MainPages")

        main_layout.addWidget(self.pages, 1)

        # Page 0 - Unified Security Operations Dashboard

        self.operations_dashboard = SecurityOperationsDashboard(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.operations_dashboard
            )
        )

        # Page 1 - Flight Forensics

        self.pages.addWidget(
            self.create_scrollable_page(
                self.create_flight_forensics()
            )
        )

        # Page 2 - Flight Visualization

        self.flight_visualization_page = FlightVisualizationPage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.flight_visualization_page
            )
        )

        # Page 3 - Network Security

        self.network_security_page = NetworkSecurityPage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.network_security_page
            )
        )

        # Page 4 - Cybersecurity

        self.cybersecurity_page = CybersecurityPage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.cybersecurity_page
            )
        )

        # Page 5 - Evidence Vault

        self.evidence_vault = self.create_evidence_vault_page()

        self.pages.addWidget(
            self.create_scrollable_page(
                self.evidence_vault
            )
        )

        # Page 6 - Forensic Reports

        self.forensic_reports = ForensicReportsPage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.forensic_reports
            )
        )

        # Page 7 - Settings

        self.settings_page = SettingsPage(
            self.db,
            PROJECT_ROOT,
            EVIDENCE_DIR,
            REPORTS_DIR
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.settings_page
            )
        )

        # Page 8 - Advanced Flight Forensics

        self.advanced_forensics_page = AdvancedForensicsPage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.advanced_forensics_page
            )
        )

        # Page 9 - Threat Intelligence

        self.threat_intelligence_page = ThreatIntelligencePage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.threat_intelligence_page
            )
        )

        # Page 10 - Firmware Security

        self.firmware_security_page = FirmwareSecurityPage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.firmware_security_page
            )
        )

        # Page 11 - Incident Response Command Center

        self.incident_response_page = IncidentResponsePage(
            self.db
        )

        self.pages.addWidget(
            self.create_scrollable_page(
                self.incident_response_page
            )
        )

        self.pages.setCurrentIndex(0)

    # ======================================================
    # SIDEBAR
    # ======================================================

    def create_sidebar(self):

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(225)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(15, 24, 15, 18)
        layout.setSpacing(10)

        brand = QLabel("DRONEGUARD X")
        brand.setObjectName("Brand")
        layout.addWidget(brand)

        subtitle = QLabel("CYBERSECURITY INTELLIGENCE")
        subtitle.setObjectName("Subtitle")
        layout.addWidget(subtitle)

        layout.addSpacing(22)

        items = [
            "Overview",
            "Flight Forensics",
            "Flight Visualization",
            "Network Security",
            "Cybersecurity",
            "Evidence Vault",
            "Forensic Reports",
            "Settings",
            "Advanced Flight Forensics",
            "Threat Intelligence",
            "Firmware Security",
            "Incident Response"
        ]

        for index, name in enumerate(items):

            button = QPushButton(name)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setCursor(
                Qt.CursorShape.PointingHandCursor
            )

            button.clicked.connect(
                lambda checked=False, i=index:
                self.change_page(i)
            )

            self.nav_buttons.append(button)
            layout.addWidget(button)

        layout.addItem(
            QSpacerItem(
                20,
                20,
                QSizePolicy.Policy.Minimum,
                QSizePolicy.Policy.Expanding
            )
        )

        system_status = QLabel(
            "SYSTEM STATUS\n\n"
            "● LOCAL ENVIRONMENT\n"
            "● DATABASE READY\n"
            "● OFFLINE ANALYSIS"
        )

        system_status.setStyleSheet("""
            color: #45F0A5;
            font-size: 10px;
            padding: 8px;
            line-height: 1.5;
        """)

        layout.addWidget(system_status)

        self.nav_buttons[0].setChecked(True)

        return sidebar

    # ======================================================
    # EVIDENCE VAULT
    # ======================================================

    def create_evidence_vault_page(self):

        try:
            return EvidenceVaultPage(
                self.db,
                EVIDENCE_DIR
            )

        except Exception as error:

            self.evidence_vault_error = str(error)

            page = QWidget()
            layout = QVBoxLayout(page)

            title = QLabel("EVIDENCE VAULT")
            title.setObjectName("PageTitle")

            message = QLabel(
                "The Evidence Vault could not be initialized."
            )
            message.setObjectName("SectionTitle")

            details = QLabel(
                "Check the Evidence Vault database methods.\n\n"
                f"Details: {error}"
            )

            details.setWordWrap(True)
            details.setStyleSheet(
                "color: #A9B7C2; font-size: 12px;"
            )

            layout.addWidget(title)
            layout.addWidget(message)
            layout.addWidget(details)
            layout.addStretch()

            return page

    def refresh_evidence_vault(self):

        if self.evidence_vault is None:
            return

        method = getattr(
            self.evidence_vault,
            "refresh_evidence",
            None
        )

        if callable(method):
            try:
                method()

            except Exception as error:
                QMessageBox.warning(
                    self,
                    "Evidence Vault",
                    str(error)
                )

    # ======================================================
    # FLIGHT FORENSICS PAGE
    # ======================================================

    def create_flight_forensics(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(28, 26, 28, 28)
        layout.setSpacing(16)

        heading = QLabel("Flight Log Forensics")
        heading.setObjectName("PageTitle")

        subtitle = QLabel(
            "Import, reconstruct and inspect drone telemetry."
        )
        subtitle.setObjectName("Subtitle")

        layout.addWidget(heading)
        layout.addWidget(subtitle)

        controls = QHBoxLayout()

        self.import_button = QPushButton(
            "＋  Import Flight Log"
        )

        self.import_button.setObjectName("PrimaryButton")
        self.import_button.clicked.connect(
            self.import_flight
        )

        refresh_button = QPushButton("Refresh History")
        refresh_button.setObjectName("SecondaryButton")
        refresh_button.clicked.connect(
            self.refresh_flight_table
        )

        controls.addWidget(self.import_button)
        controls.addWidget(refresh_button)
        controls.addStretch()

        layout.addLayout(controls)

        self.flight_status = QLabel(
            "No flight investigation selected."
        )

        self.flight_status.setObjectName("Subtitle")
        layout.addWidget(self.flight_status)

        stats_frame = QFrame()
        stats_frame.setObjectName("ContentCard")

        stats_layout = QGridLayout(stats_frame)
        stats_layout.setContentsMargins(18, 16, 18, 16)
        stats_layout.setSpacing(14)

        stat_names = [
            "Records",
            "Duration",
            "Distance",
            "Maximum altitude",
            "Maximum speed",
            "GPS records"
        ]

        for index, name in enumerate(stat_names):

            wrapper = QWidget()
            cell = QVBoxLayout(wrapper)

            cell.setContentsMargins(7, 6, 7, 6)
            cell.setSpacing(5)

            label = QLabel(name)
            label.setObjectName("MetricTitle")

            value = QLabel("--")
            value.setObjectName("MetricValue")

            cell.addWidget(label)
            cell.addWidget(value)

            stats_layout.addWidget(
                wrapper,
                index // 3,
                index % 3
            )

            self.flight_stats[name] = value

        layout.addWidget(stats_frame)

        history_heading = QLabel(
            "RECENT FLIGHT INVESTIGATIONS"
        )
        history_heading.setObjectName("SectionTitle")

        layout.addWidget(history_heading)

        self.flight_table = QTableWidget(0, 6)

        self.flight_table.setHorizontalHeaderLabels([
            "ID",
            "File",
            "Format",
            "Records",
            "Distance (m)",
            "SHA-256"
        ])

        self.configure_table(self.flight_table)
        self.flight_table.setMinimumHeight(220)

        self.flight_table.itemSelectionChanged.connect(
            self.load_selected_flight
        )

        layout.addWidget(self.flight_table)

        preview_heading = QLabel("TELEMETRY PREVIEW")
        preview_heading.setObjectName("SectionTitle")

        layout.addWidget(preview_heading)

        self.telemetry_table = QTableWidget(0, 6)

        self.telemetry_table.setHorizontalHeaderLabels([
            "Time (s)",
            "Latitude",
            "Longitude",
            "Altitude (m)",
            "Speed (m/s)",
            "Battery (V)"
        ])

        self.configure_table(self.telemetry_table)
        self.telemetry_table.setMinimumHeight(260)

        layout.addWidget(self.telemetry_table)
        layout.addStretch()

        return page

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

        table.setWordWrap(False)
        table.setSortingEnabled(True)

        table.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Preferred
        )

    # ======================================================
    # NAVIGATION
    # ======================================================

    def change_page(self, index):

        if index < 0 or index >= self.pages.count():
            return

        self.pages.setCurrentIndex(index)

        for i, button in enumerate(self.nav_buttons):
            button.setChecked(i == index)

        if index < len(self.scroll_areas):
            self.scroll_areas[index].verticalScrollBar().setValue(0)

        refresh_map = {
            0: self.refresh_dashboard,
            1: self.refresh_flight_table,
            2: self.refresh_flight_visualization,
            3: self.refresh_network_security,
            4: self.refresh_cybersecurity,
            5: self.refresh_evidence_vault,
            6: self.refresh_forensic_reports,
            7: self.refresh_settings,
            8: self.refresh_advanced_forensics,
            9: self.refresh_threat_intelligence,
            10: self.refresh_firmware_security,
            11: self.refresh_incident_response
        }

        method = refresh_map.get(index)

        if method:
            method()

    # ======================================================
    # SAFE PAGE REFRESH
    # ======================================================

    def safe_refresh(self, page, method_name, title):

        if page is None:
            return

        method = getattr(page, method_name, None)

        if not callable(method):
            return

        try:
            method()

        except Exception as error:
            QMessageBox.warning(
                self,
                title,
                str(error)
            )

    def refresh_flight_visualization(self):
        self.safe_refresh(
            self.flight_visualization_page,
            "refresh",
            "Flight Visualization"
        )

    def refresh_network_security(self):
        self.safe_refresh(
            self.network_security_page,
            "refresh",
            "Network Security"
        )

    def refresh_cybersecurity(self):
        self.safe_refresh(
            self.cybersecurity_page,
            "run_assessment",
            "Cybersecurity Assessment"
        )

    def refresh_settings(self):
        self.safe_refresh(
            self.settings_page,
            "refresh_settings",
            "Settings"
        )

    def refresh_forensic_reports(self):
        self.safe_refresh(
            self.forensic_reports,
            "refresh_reports",
            "Forensic Reports"
        )

    def refresh_advanced_forensics(self):
        self.safe_refresh(
            self.advanced_forensics_page,
            "refresh",
            "Advanced Flight Forensics"
        )

    def refresh_threat_intelligence(self):
        self.safe_refresh(
            self.threat_intelligence_page,
            "refresh",
            "Threat Intelligence"
        )

    def refresh_firmware_security(self):
        self.safe_refresh(
            self.firmware_security_page,
            "refresh",
            "Firmware Security"
        )

    def refresh_incident_response(self):
        self.safe_refresh(
            self.incident_response_page,
            "refresh",
            "Incident Response"
        )

    # ======================================================
    # HASHING
    # ======================================================

    def calculate_hash(self, file_path):

        digest = hashlib.sha256()

        with open(file_path, "rb") as file:
            for chunk in iter(
                lambda: file.read(1024 * 1024),
                b""
            ):
                digest.update(chunk)

        return digest.hexdigest()

    @staticmethod
    def format_number(value, decimals=6):

        if value is None:
            return "--"

        try:
            number = float(value)

            if not math.isfinite(number):
                return "--"

            return f"{number:.{decimals}f}"

        except (TypeError, ValueError):
            return "--"

    # ======================================================
    # FLIGHT IMPORT
    # ======================================================

    def import_flight(self):

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Drone Flight Log",
            "",
            "Flight Logs (*.csv *.ulg);;"
            "CSV Files (*.csv);;"
            "PX4 ULog Files (*.ulg)"
        )

        if not file_path:
            return

        source = Path(file_path)

        if hasattr(self, "import_button"):
            self.import_button.setEnabled(False)

        try:

            self.flight_status.setText(
                "Acquiring evidence and analyzing telemetry..."
            )

            QApplication.processEvents()

            original_hash = self.calculate_hash(source)

            destination = (
                EVIDENCE_DIR /
                f"{original_hash[:16]}_{source.name}"
            )

            if destination.exists():

                if self.calculate_hash(destination) != original_hash:
                    raise RuntimeError(
                        "Existing evidence copy failed hash verification."
                    )

            else:
                shutil.copy2(source, destination)

            copied_hash = self.calculate_hash(destination)

            if copied_hash != original_hash:
                raise RuntimeError(
                    "Evidence integrity verification failed."
                )

            telemetry = parse_flight_log(source)

            if telemetry is None or telemetry.empty:
                raise ValueError(
                    "The selected flight log contains no telemetry records."
                )

            statistics = analyze_flight(telemetry)

            flight_id = self.db.save_flight(
                file_name=source.name,
                file_path=str(destination),
                file_hash=original_hash,
                file_size=source.stat().st_size,
                source_format=source.suffix.upper().replace(".", ""),
                statistics=statistics,
                telemetry=telemetry
            )

            self.latest_flight_id = flight_id

            self.display_flight_statistics(statistics)
            self.display_telemetry(telemetry)

            self.flight_status.setText(
                f"Imported: {source.name} | "
                f"Flight ID: {flight_id} | SHA-256 verified"
            )

            self.refresh_flight_table()
            self.refresh_dashboard()
            self.refresh_forensic_reports()
            self.refresh_flight_visualization()
            self.refresh_advanced_forensics()
            self.refresh_incident_response()

            QMessageBox.information(
                self,
                "Import Successful",
                f"Flight ID: {flight_id}\n"
                f"Records: {statistics['records']}\n"
                f"Distance: {statistics['distance_m']} m\n"
                f"Duration: {statistics['duration_s']} s\n\n"
                f"SHA-256:\n{original_hash}"
            )

        except Exception as error:

            self.flight_status.setText(
                "Flight import failed."
            )

            QMessageBox.critical(
                self,
                "Import Error",
                str(error)
            )

        finally:

            if hasattr(self, "import_button"):
                self.import_button.setEnabled(True)

    # ======================================================
    # DISPLAY FLIGHT STATISTICS
    # ======================================================

    def display_flight_statistics(self, stats):

        values = {
            "Records": stats.get("records", 0),

            "Duration": (
                f"{self.format_number(stats.get('duration_s'), 2)} s"
            ),

            "Distance": (
                f"{self.format_number(stats.get('distance_m'), 2)} m"
            ),

            "Maximum altitude": (
                f"{self.format_number(stats.get('max_altitude_m'), 2)} m"
                if stats.get("max_altitude_m") is not None
                else "N/A"
            ),

            "Maximum speed": (
                f"{self.format_number(stats.get('max_speed_m_s'), 2)} m/s"
                if stats.get("max_speed_m_s") is not None
                else "N/A"
            ),

            "GPS records": stats.get("gps_records", 0)
        }

        for key, value in values.items():
            if key in self.flight_stats:
                self.flight_stats[key].setText(str(value))

    # ======================================================
    # TELEMETRY DISPLAY
    # ======================================================

    def display_telemetry(self, dataframe):

        self.telemetry_table.setSortingEnabled(False)
        self.telemetry_table.setRowCount(0)

        columns = [
            "timestamp_s",
            "latitude",
            "longitude",
            "altitude_m",
            "speed_m_s",
            "battery_voltage_v"
        ]

        for row_index, (_, row) in enumerate(
            dataframe.head(100).iterrows()
        ):

            self.telemetry_table.insertRow(row_index)

            for col_index, column in enumerate(columns):

                value = row.get(column)

                self.telemetry_table.setItem(
                    row_index,
                    col_index,
                    QTableWidgetItem(
                        self.format_number(value)
                    )
                )

        self.telemetry_table.setSortingEnabled(True)

    # ======================================================
    # SELECTED FLIGHT
    # ======================================================

    def load_selected_flight(self):

        row = self.flight_table.currentRow()

        if row < 0:
            return

        item = self.flight_table.item(row, 0)

        if item is None:
            return

        try:

            flight_id = int(
                item.data(Qt.ItemDataRole.UserRole)
                or item.text()
            )

            flights = self.db.get_flights()

            flight = next(
                (
                    record for record in flights
                    if record["id"] == flight_id
                ),
                None
            )

            if flight is None:
                return

            telemetry = self.db.get_flight_telemetry(flight_id)

            stats = {
                "records": flight["record_count"],
                "duration_s": flight["duration_s"],
                "distance_m": flight["distance_m"],
                "max_altitude_m": flight["max_altitude_m"],
                "max_speed_m_s": flight["max_speed_m_s"],
                "gps_records": flight["gps_records"]
            }

            self.display_flight_statistics(stats)

            self.telemetry_table.setSortingEnabled(False)
            self.telemetry_table.setRowCount(0)

            columns = [
                "timestamp_s",
                "latitude",
                "longitude",
                "altitude_m",
                "speed_m_s",
                "battery_voltage_v"
            ]

            for row_index, record in enumerate(telemetry):

                self.telemetry_table.insertRow(row_index)

                for col_index, column in enumerate(columns):

                    value = record.get(column)

                    self.telemetry_table.setItem(
                        row_index,
                        col_index,
                        QTableWidgetItem(
                            self.format_number(value)
                        )
                    )

            self.telemetry_table.setSortingEnabled(True)

            self.latest_flight_id = flight_id

            self.flight_status.setText(
                f"Viewing Flight #{flight_id} | "
                f"{flight['file_name']} | "
                f"SHA-256: {flight['file_hash'][:16]}..."
            )

        except Exception as error:

            QMessageBox.warning(
                self,
                "Flight Retrieval Error",
                str(error)
            )

    # ======================================================
    # FLIGHT HISTORY
    # ======================================================

    def refresh_flight_table(self):

        if not hasattr(self, "flight_table"):
            return

        try:

            flights = self.db.get_flights()

            self.flight_table.setSortingEnabled(False)
            self.flight_table.setRowCount(0)

            for row_index, flight in enumerate(flights):

                self.flight_table.insertRow(row_index)

                values = [
                    flight["id"],
                    flight["file_name"],
                    flight["source_format"],
                    flight["record_count"],
                    self.format_number(
                        flight["distance_m"],
                        2
                    ),
                    flight["file_hash"][:16] + "..."
                ]

                for col_index, value in enumerate(values):

                    item = QTableWidgetItem(str(value))

                    if col_index == 0:
                        item.setData(
                            Qt.ItemDataRole.UserRole,
                            flight["id"]
                        )

                    self.flight_table.setItem(
                        row_index,
                        col_index,
                        item
                    )

            self.flight_table.setSortingEnabled(True)

            if flights:

                selected_row = 0

                if self.latest_flight_id is not None:

                    for index, flight in enumerate(flights):

                        if flight["id"] == self.latest_flight_id:
                            selected_row = index
                            break

                self.flight_table.selectRow(selected_row)

            else:

                self.telemetry_table.setRowCount(0)

                for label in self.flight_stats.values():
                    label.setText("--")

                self.flight_status.setText(
                    "No flight investigations recorded."
                )

        except Exception as error:

            QMessageBox.warning(
                self,
                "Flight History Error",
                str(error)
            )

    # ======================================================
    # UNIFIED DASHBOARD REFRESH
    # ======================================================

    def refresh_dashboard(self):

        if self.operations_dashboard is None:
            return

        self.safe_refresh(
            self.operations_dashboard,
            "refresh",
            "Security Operations Dashboard"
        )
