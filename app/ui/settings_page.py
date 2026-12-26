from pathlib import Path

from PySide6.QtCore import QUrl, Qt
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QGridLayout, QMessageBox
)


class SettingsPage(QWidget):
    def __init__(self, db, project_root, evidence_dir, reports_dir):
        super().__init__()

        self.db = db
        self.project_root = Path(project_root)
        self.evidence_dir = Path(evidence_dir)
        self.reports_dir = Path(reports_dir)

        self.value_labels = {}
        self.build_ui()
        self.refresh_settings()

    def build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 22, 25, 22)
        layout.setSpacing(15)

        title = QLabel("Application Settings")
        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "DroneGuard X configuration, storage and system information."
        )
        subtitle.setObjectName("Subtitle")

        layout.addWidget(title)
        layout.addWidget(subtitle)

        system_card = QFrame()
        system_card.setObjectName("ContentCard")
        system_layout = QVBoxLayout(system_card)
        system_layout.setContentsMargins(20, 18, 20, 18)
        system_layout.setSpacing(12)

        heading = QLabel("SYSTEM INFORMATION")
        heading.setObjectName("SectionTitle")
        system_layout.addWidget(heading)

        info_grid = QGridLayout()
        info_grid.setHorizontalSpacing(25)
        info_grid.setVerticalSpacing(14)

        fields = [
            ("Application", "application", "DroneGuard X"),
            ("Database", "database", "SQLite"),
            ("Database status", "database_status", "Checking..."),
            ("Flight records", "flights", "0"),
            ("Evidence records", "evidence", "0"),
            ("Security findings", "findings", "0"),
        ]

        for index, (caption, key, default) in enumerate(fields):
            label = QLabel(caption)
            label.setObjectName("MetricTitle")

            value = QLabel(default)
            value.setWordWrap(True)
            value.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )

            info_grid.addWidget(label, index, 0)
            info_grid.addWidget(value, index, 1)
            self.value_labels[key] = value

        system_layout.addLayout(info_grid)
        layout.addWidget(system_card)

        storage_card = QFrame()
        storage_card.setObjectName("ContentCard")
        storage_layout = QVBoxLayout(storage_card)
        storage_layout.setContentsMargins(20, 18, 20, 18)
        storage_layout.setSpacing(12)

        storage_heading = QLabel("STORAGE LOCATIONS")
        storage_heading.setObjectName("SectionTitle")
        storage_layout.addWidget(storage_heading)

        self.add_storage_row(
            storage_layout, "Project folder", self.project_root
        )
        self.add_storage_row(
            storage_layout, "Evidence folder", self.evidence_dir
        )
        self.add_storage_row(
            storage_layout, "Reports folder", self.reports_dir
        )

        layout.addWidget(storage_card)

        actions = QHBoxLayout()

        refresh_button = QPushButton("REFRESH SYSTEM STATUS")
        refresh_button.setObjectName("PrimaryButton")
        refresh_button.clicked.connect(self.refresh_settings)

        actions.addWidget(refresh_button)
        actions.addStretch()

        layout.addLayout(actions)

        about = QLabel(
            "DRONEGUARD X\n"
            "Drone Cybersecurity & Digital Forensics\n\n"
            "Local desktop application | SQLite database\n"
            "Designed for authorized forensic investigation."
        )
        about.setObjectName("Subtitle")
        about.setWordWrap(True)
        layout.addWidget(about)

        layout.addStretch()

    def add_storage_row(self, parent_layout, caption, folder):
        row = QHBoxLayout()

        label = QLabel(caption)
        label.setObjectName("MetricTitle")

        path_label = QLabel(str(folder))
        path_label.setWordWrap(True)
        path_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        open_button = QPushButton("OPEN FOLDER")
        open_button.setObjectName("SecondaryButton")
        open_button.clicked.connect(
            lambda checked=False, path=Path(folder): self.open_folder(path)
        )

        row.addWidget(label, 1)
        row.addWidget(path_label, 3)
        row.addWidget(open_button)

        parent_layout.addLayout(row)

    def open_folder(self, folder):
        try:
            folder.mkdir(parents=True, exist_ok=True)

            opened = QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(folder.resolve()))
            )

            if not opened:
                QMessageBox.warning(
                    self,
                    "Open Folder",
                    f"Could not open this folder:\n{folder}"
                )

        except Exception as error:
            QMessageBox.warning(
                self, "Folder Error", str(error)
            )

    def refresh_settings(self):
        try:
            stats = self.db.get_dashboard_stats()

            self.value_labels["application"].setText("DroneGuard X")
            self.value_labels["database"].setText("SQLite")
            self.value_labels["database_status"].setText("Connected")

            self.value_labels["flights"].setText(
                str(len(self.db.get_flights() or []))
            )

            self.value_labels["evidence"].setText(
                str(len(self.db.get_evidence() or []))
            )

            self.value_labels["findings"].setText(
                str(stats.get("findings", 0))
            )

        except Exception as error:
            self.value_labels["database_status"].setText("Unavailable")

            QMessageBox.warning(
                self,
                "Settings Refresh",
                f"Could not retrieve all system information:\n{error}"
            )
