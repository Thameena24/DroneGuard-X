
import csv
import hashlib
import json
import shutil
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QFileDialog,
    QMessageBox,
    QFrame,
    QAbstractItemView,
    QLineEdit,
    QSplitter,
    QGroupBox,
)


class EvidenceVaultPage(QWidget):

    def __init__(self, database, evidence_dir):
        super().__init__()

        self.db = database
        self.evidence_dir = Path(evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

        self.evidence_records = []

        self.build_ui()
        self.refresh_evidence()

    # =========================================================
    # UI
    # =========================================================

    def build_ui(self):

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(13)

        title = QLabel("Digital Evidence & Chain-of-Custody Intelligence")
        title.setObjectName("PageTitle")
        title.setWordWrap(True)

        subtitle = QLabel(
            "Secure evidence acquisition, SHA-256 integrity monitoring, "
            "tamper detection and forensic custody verification."
        )
        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(subtitle)

        # ---------------- Summary cards ----------------

        summary = QHBoxLayout()
        summary.setSpacing(12)

        self.total_label = self.create_metric(
            summary, "REGISTERED EVIDENCE", "0"
        )
        self.verified_label = self.create_metric(
            summary, "LAST INTEGRITY RESULT", "Not checked"
        )
        self.custody_label = self.create_metric(
            summary, "CUSTODY EVENTS", "0"
        )
        self.storage_label = self.create_metric(
            summary, "VAULT STORAGE", "0 B"
        )

        layout.addLayout(summary)

        # ---------------- Action buttons ----------------

        actions = QHBoxLayout()
        actions.setSpacing(8)

        self.add_button = QPushButton("＋  Add Evidence")
        self.add_button.setObjectName("PrimaryButton")
        self.add_button.clicked.connect(self.add_evidence)

        self.verify_button = QPushButton("Verify File")
        self.verify_button.setObjectName("SecondaryButton")
        self.verify_button.clicked.connect(self.verify_selected)

        self.chain_button = QPushButton("Verify Custody Chain")
        self.chain_button.setObjectName("SecondaryButton")
        self.chain_button.clicked.connect(
            self.verify_custody_selected
        )

        self.export_button = QPushButton("Export Evidence Dossier")
        self.export_button.setObjectName("SecondaryButton")
        self.export_button.clicked.connect(self.export_dossier)

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setObjectName("SecondaryButton")
        self.refresh_button.clicked.connect(self.refresh_evidence)

        for button in (
            self.add_button,
            self.verify_button,
            self.chain_button,
            self.export_button,
            self.refresh_button,
        ):
            actions.addWidget(button)

        actions.addStretch()
        layout.addLayout(actions)

        self.status_label = QLabel(
            "Vault ready | Local evidence storage | SHA-256 enabled"
        )
        self.status_label.setObjectName("Subtitle")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        # ---------------- Search ----------------

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText(
            "Search by evidence name, ID, type or SHA-256..."
        )
        self.search_input.textChanged.connect(self.filter_evidence)
        layout.addWidget(self.search_input)

        # ---------------- Evidence table ----------------

        evidence_heading = QLabel("REGISTERED DIGITAL EVIDENCE")
        evidence_heading.setObjectName("SectionTitle")
        layout.addWidget(evidence_heading)

        self.evidence_table = QTableWidget(0, 6)
        self.evidence_table.setHorizontalHeaderLabels([
            "ID",
            "File Name",
            "Type",
            "Size",
            "SHA-256",
            "Acquired"
        ])

        self.configure_table(self.evidence_table)
        self.evidence_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.evidence_table.itemSelectionChanged.connect(
            self.load_selected_evidence
        )

        layout.addWidget(self.evidence_table, 4)

        # ---------------- Details and custody ----------------

        lower_splitter = QSplitter(Qt.Orientation.Horizontal)

        details_group = QGroupBox("EVIDENCE INTELLIGENCE")
        details_layout = QVBoxLayout(details_group)

        self.details_label = QLabel(
            "Select an evidence record to inspect its information."
        )
        self.details_label.setWordWrap(True)
        self.details_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        details_layout.addWidget(self.details_label)

        custody_group = QGroupBox("CHAIN-OF-CUSTODY HISTORY")
        custody_layout = QVBoxLayout(custody_group)

        self.custody_table = QTableWidget(0, 4)
        self.custody_table.setHorizontalHeaderLabels([
            "Timestamp",
            "Action",
            "Details",
            "Event SHA-256"
        ])

        self.configure_table(self.custody_table)
        self.custody_table.setMinimumHeight(170)

        custody_layout.addWidget(self.custody_table)

        lower_splitter.addWidget(details_group)
        lower_splitter.addWidget(custody_group)
        lower_splitter.setStretchFactor(0, 1)
        lower_splitter.setStretchFactor(1, 2)

        layout.addWidget(lower_splitter, 3)

    def create_metric(self, parent_layout, heading, value):

        card = QFrame()
        card.setObjectName("Panel")

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(14, 12, 14, 12)

        heading_label = QLabel(heading)
        heading_label.setObjectName("Subtitle")
        heading_label.setWordWrap(True)

        value_label = QLabel(value)
        value_label.setObjectName("MetricValue")
        value_label.setWordWrap(True)

        card_layout.addWidget(heading_label)
        card_layout.addWidget(value_label)

        parent_layout.addWidget(card)

        return value_label

    @staticmethod
    def configure_table(table):

        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.verticalHeader().setVisible(False)

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        table.setSortingEnabled(False)

    # =========================================================
    # HASHING AND FORMATTING
    # =========================================================

    @staticmethod
    def calculate_hash(file_path):

        path = Path(file_path)

        if not path.is_file():
            raise FileNotFoundError(
                f"Evidence file not found: {path}"
            )

        digest = hashlib.sha256()

        with path.open("rb") as file:
            for chunk in iter(
                lambda: file.read(1024 * 1024), b""
            ):
                digest.update(chunk)

        return digest.hexdigest()

    @staticmethod
    def format_size(size):

        size = int(size or 0)

        if size < 1024:
            return f"{size} B"

        if size < 1024 ** 2:
            return f"{size / 1024:.2f} KB"

        if size < 1024 ** 3:
            return f"{size / (1024 ** 2):.2f} MB"

        return f"{size / (1024 ** 3):.2f} GB"

    @staticmethod
    def record_value(record, key, default=None):

        try:
            return record[key]
        except (KeyError, IndexError, TypeError):
            return default

    # =========================================================
    # EVIDENCE ACQUISITION
    # =========================================================

    def add_evidence(self):

        paths, _ = QFileDialog.getOpenFileNames(
            self,
            "Acquire Digital Evidence",
            "",
            "All Files (*)"
        )

        if not paths:
            return

        added = 0
        duplicates = 0
        errors = []

        try:
            existing_hashes = {
                self.record_value(item, "file_hash")
                for item in self.db.get_evidence()
            }
        except Exception as error:
            QMessageBox.critical(
                self,
                "Database Error",
                str(error)
            )
            return

        self.add_button.setEnabled(False)
        self.status_label.setText(
            "Acquiring evidence and validating copied files..."
        )

        try:
            for file_path in paths:

                source = Path(file_path)

                try:
                    if not source.is_file():
                        raise FileNotFoundError(
                            "Selected file does not exist."
                        )

                    original_hash = self.calculate_hash(source)
                    is_duplicate = original_hash in existing_hashes

                    destination = (
                        self.evidence_dir /
                        f"{original_hash[:16]}_{source.name}"
                    )

                    # Preserve the original source file.
                    if source.resolve() != destination.resolve():

                        if not destination.exists():
                            shutil.copy2(source, destination)

                    copied_hash = self.calculate_hash(destination)

                    if copied_hash != original_hash:
                        raise RuntimeError(
                            "Acquired copy failed SHA-256 verification."
                        )

                    self.db.register_evidence(
                        file_name=source.name,
                        file_path=str(destination),
                        file_hash=original_hash,
                        file_size=destination.stat().st_size,
                        evidence_type=(
                            source.suffix.upper().lstrip(".") or "FILE"
                        )
                    )

                    if is_duplicate:
                        duplicates += 1
                    else:
                        added += 1
                        existing_hashes.add(original_hash)

                except Exception as error:
                    errors.append(
                        f"{source.name}: {error}"
                    )

        finally:
            self.add_button.setEnabled(True)

        self.refresh_evidence()

        message = (
            f"New evidence registered: {added}\n"
            f"Duplicate detections: {duplicates}\n"
            f"Import errors: {len(errors)}"
        )

        if errors:
            message += "\n\n" + "\n".join(errors)

        QMessageBox.information(
            self,
            "Evidence Acquisition Results",
            message
        )

        self.status_label.setText(
            f"Acquisition completed | {added} new | "
            f"{duplicates} duplicate(s) | {len(errors)} error(s)"
        )

    # =========================================================
    # REFRESH AND FILTER
    # =========================================================

    def refresh_evidence(self):

        try:
            records = self.db.get_evidence()
            self.evidence_records = list(records)

            self.evidence_table.blockSignals(True)
            self.evidence_table.setRowCount(0)

            for record in self.evidence_records:

                row = self.evidence_table.rowCount()
                self.evidence_table.insertRow(row)

                evidence_id = self.record_value(record, "id")
                file_name = self.record_value(
                    record, "file_name", "Unknown"
                )
                evidence_type = self.record_value(
                    record, "evidence_type", "FILE"
                )
                file_size = self.record_value(
                    record, "file_size", 0
                )
                file_hash = self.record_value(
                    record, "file_hash", ""
                )
                acquired_at = self.record_value(
                    record, "acquired_at", ""
                )

                values = [
                    evidence_id,
                    file_name,
                    evidence_type or "FILE",
                    self.format_size(file_size),
                    f"{file_hash[:24]}..." if file_hash else "Unavailable",
                    acquired_at or ""
                ]

                for column, value in enumerate(values):

                    item = QTableWidgetItem(str(value))

                    if column == 0:
                        item.setData(
                            Qt.ItemDataRole.UserRole,
                            evidence_id
                        )

                    if column == 4:
                        item.setToolTip(str(file_hash))

                    self.evidence_table.setItem(
                        row, column, item
                    )

            self.evidence_table.blockSignals(False)

            total = len(self.evidence_records)
            total_size = sum(
                int(self.record_value(item, "file_size", 0) or 0)
                for item in self.evidence_records
            )

            self.total_label.setText(str(total))
            self.storage_label.setText(
                self.format_size(total_size)
            )

            self.verified_label.setText("Not checked")

            self.filter_evidence(self.search_input.text())

            self.status_label.setText(
                f"Vault refreshed | {total} evidence record(s)"
            )

            if total:
                self.evidence_table.selectRow(0)
                self.load_selected_evidence()
            else:
                self.custody_table.setRowCount(0)
                self.custody_label.setText("0")
                self.details_label.setText(
                    "No evidence has been registered yet."
                )

        except Exception as error:

            self.evidence_table.blockSignals(False)

            self.status_label.setText(
                f"Unable to refresh evidence vault: {error}"
            )

    def filter_evidence(self, query):

        query = (query or "").strip().lower()

        for row in range(self.evidence_table.rowCount()):

            searchable = []

            for column in range(self.evidence_table.columnCount()):
                item = self.evidence_table.item(row, column)

                if item:
                    searchable.append(item.text().lower())
                    searchable.append(item.toolTip().lower())

            visible = (
                not query or
                any(query in value for value in searchable)
            )

            self.evidence_table.setRowHidden(row, not visible)

    # =========================================================
    # SELECTION
    # =========================================================

    def selected_evidence_id(self):

        row = self.evidence_table.currentRow()

        if row < 0:
            return None

        item = self.evidence_table.item(row, 0)

        if item is None:
            return None

        value = item.data(Qt.ItemDataRole.UserRole)

        return int(value) if value is not None else None

    def get_selected_evidence(self):

        evidence_id = self.selected_evidence_id()

        if evidence_id is None:
            return None

        return self.db.get_evidence(evidence_id)

    def load_selected_evidence(self):

        try:
            evidence = self.get_selected_evidence()

            if not evidence:
                return

            evidence_id = evidence["id"]

            file_name = evidence["file_name"]
            evidence_type = evidence["evidence_type"] or "FILE"
            file_size = evidence["file_size"] or 0
            file_path = evidence["file_path"]
            file_hash = evidence["file_hash"]

            path_exists = Path(file_path).is_file()

            self.details_label.setText(
                f"Evidence ID: {evidence_id}\n"
                f"File name: {file_name}\n"
                f"Evidence type: {evidence_type}\n"
                f"File size: {self.format_size(file_size)} "
                f"({file_size} bytes)\n"
                f"Acquired: {evidence['acquired_at']}\n"
                f"Storage path: {file_path}\n"
                f"File available: {'YES' if path_exists else 'NO'}\n\n"
                f"Registered SHA-256:\n{file_hash}"
            )

            self.load_custody(evidence_id)

        except Exception as error:
            self.status_label.setText(
                f"Unable to load evidence details: {error}"
            )

    # =========================================================
    # CUSTODY HISTORY
    # =========================================================

    def load_custody(self, evidence_id=None):

        try:
            if evidence_id is None:
                evidence_id = self.selected_evidence_id()

            if evidence_id is None:
                return

            events = self.db.get_custody_events(evidence_id)

            self.custody_table.setRowCount(0)

            for event in events:

                row = self.custody_table.rowCount()
                self.custody_table.insertRow(row)

                event_hash = self.record_value(
                    event, "event_hash", ""
                )

                values = [
                    self.record_value(event, "created_at", ""),
                    self.record_value(event, "action", ""),
                    self.record_value(event, "details", ""),
                    f"{event_hash[:24]}..." if event_hash else ""
                ]

                for column, value in enumerate(values):

                    item = QTableWidgetItem(str(value or ""))

                    if column == 3:
                        item.setToolTip(str(event_hash))

                    self.custody_table.setItem(
                        row, column, item
                    )

            self.custody_label.setText(str(len(events)))

        except Exception as error:
            self.status_label.setText(
                f"Unable to load custody history: {error}"
            )

    # =========================================================
    # FILE INTEGRITY VERIFICATION
    # =========================================================

    def verify_selected(self):

        evidence = self.get_selected_evidence()

        if not evidence:
            QMessageBox.warning(
                self,
                "Select Evidence",
                "Select an evidence record first."
            )
            return

        self.verify_button.setEnabled(False)

        try:
            result = self.db.verify_evidence(evidence["id"])

            self.load_selected_evidence()

            if result.get("valid"):

                self.verified_label.setText("VERIFIED")

                QMessageBox.information(
                    self,
                    "Integrity Verification Passed",
                    f"{result.get('message', 'Evidence integrity verified.')}"
                    f"\n\nCurrent SHA-256:\n"
                    f"{result.get('current_hash', 'Unavailable')}"
                )

                self.status_label.setText(
                    "Integrity check passed | SHA-256 matches registered hash."
                )

            else:

                self.verified_label.setText("TAMPER DETECTED")

                QMessageBox.critical(
                    self,
                    "Integrity Verification Failed",
                    f"{result.get('message', 'Evidence integrity check failed.')}"
                    f"\n\nRegistered SHA-256:\n"
                    f"{result.get('stored_hash', 'Unavailable')}"
                    f"\n\nCurrent SHA-256:\n"
                    f"{result.get('current_hash') or 'Unavailable'}"
                )

                self.status_label.setText(
                    "WARNING | Evidence integrity verification failed."
                )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Verification Error",
                str(error)
            )

        finally:
            self.verify_button.setEnabled(True)

    # =========================================================
    # CHAIN-OF-CUSTODY VERIFICATION
    # =========================================================

    def verify_custody_selected(self):

        evidence = self.get_selected_evidence()

        if not evidence:
            QMessageBox.warning(
                self,
                "Select Evidence",
                "Select an evidence record first."
            )
            return

        self.chain_button.setEnabled(False)

        try:
            result = self.db.verify_custody_chain(evidence["id"])

            self.load_selected_evidence()

            if result.get("valid"):

                QMessageBox.information(
                    self,
                    "Custody Chain Verified",
                    f"{result.get('message', 'Custody chain is valid.')}"
                    f"\n\nEvents checked: "
                    f"{result.get('event_count', 0)}"
                )

                self.status_label.setText(
                    "Custody verification passed | Event hashes and links valid."
                )

            else:

                QMessageBox.critical(
                    self,
                    "Custody Chain Verification Failed",
                    f"{result.get('message', 'Custody chain validation failed.')}"
                    f"\n\nThe evidence history requires investigation."
                )

                self.status_label.setText(
                    "WARNING | Custody chain verification failed."
                )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Custody Verification Error",
                str(error)
            )

        finally:
            self.chain_button.setEnabled(True)

    # =========================================================
    # FORENSIC EVIDENCE DOSSIER EXPORT
    # =========================================================

    def export_dossier(self):

        evidence = self.get_selected_evidence()

        if not evidence:
            QMessageBox.warning(
                self,
                "Select Evidence",
                "Select an evidence record before exporting."
            )
            return

        default_name = (
            f"evidence_dossier_{evidence['id']}.json"
        )

        output_path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Forensic Evidence Dossier",
            default_name,
            "JSON Forensic Dossier (*.json);;CSV Custody Report (*.csv)"
        )

        if not output_path:
            return

        try:
            events = self.db.get_custody_events(evidence["id"])

            suffix = Path(output_path).suffix.lower()

            if not suffix:
                suffix = (
                    ".csv" if "CSV" in selected_filter else ".json"
                )
                output_path += suffix

            if suffix == ".csv":
                self.export_custody_csv(
                    output_path, evidence, events
                )
            else:
                self.export_dossier_json(
                    output_path, evidence, events
                )

            self.status_label.setText(
                f"Forensic dossier exported: {output_path}"
            )

            QMessageBox.information(
                self,
                "Export Complete",
                f"Forensic evidence dossier saved successfully:\n\n"
                f"{output_path}"
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Export Failed",
                str(error)
            )

    def export_dossier_json(self, output_path, evidence, events):

        file_path = Path(evidence["file_path"])

        current_hash = None
        file_available = file_path.is_file()

        if file_available:
            current_hash = self.calculate_hash(file_path)

        stored_hash = evidence["file_hash"]

        dossier = {
            "report_title": "DroneGuard X - Digital Evidence Dossier",
            "generated_at": datetime.now().astimezone().isoformat(),
            "evidence": {
                "id": evidence["id"],
                "file_name": evidence["file_name"],
                "evidence_type": evidence["evidence_type"],
                "file_size": evidence["file_size"],
                "file_path": evidence["file_path"],
                "acquired_at": evidence["acquired_at"],
                "registered_sha256": stored_hash,
                "current_sha256": current_hash,
                "file_available": file_available,
                "integrity_matches": (
                    current_hash == stored_hash
                    if current_hash is not None else False
                )
            },
            "chain_of_custody": [
                {
                    "id": self.record_value(event, "id"),
                    "action": self.record_value(event, "action"),
                    "details": self.record_value(event, "details"),
                    "previous_hash": self.record_value(
                        event, "previous_hash"
                    ),
                    "event_hash": self.record_value(
                        event, "event_hash"
                    ),
                    "created_at": self.record_value(
                        event, "created_at"
                    )
                }
                for event in events
            ],
            "event_count": len(events),
            "verification_note": (
                "This dossier records the evidence state at export time. "
                "Run the in-app custody-chain verification separately "
                "to validate the complete event chain."
            )
        }

        with open(output_path, "w", encoding="utf-8") as file:
            json.dump(
                dossier,
                file,
                indent=4,
                ensure_ascii=False
            )

    def export_custody_csv(self, output_path, evidence, events):

        with open(
            output_path,
            "w",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Evidence ID",
                "File Name",
                "Registered SHA-256",
                "Event ID",
                "Timestamp",
                "Action",
                "Details",
                "Previous Hash",
                "Event Hash"
            ])

            for event in events:

                writer.writerow([
                    evidence["id"],
                    evidence["file_name"],
                    evidence["file_hash"],
                    self.record_value(event, "id", ""),
                    self.record_value(event, "created_at", ""),
                    self.record_value(event, "action", ""),
                    self.record_value(event, "details", ""),
                    self.record_value(event, "previous_hash", ""),
                    self.record_value(event, "event_hash", "")
                ])
