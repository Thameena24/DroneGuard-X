# 🚁 DroneGuard X
### Drone Cybersecurity • Digital Forensics • Flight Intelligence

<p align="center">

**SECURE THE FLIGHT. INVESTIGATE THE SIGNAL. PRESERVE THE EVIDENCE.**

An integrated desktop platform for drone flight-log forensics, cybersecurity analysis, firmware inspection, threat intelligence and digital evidence management.

</p>

---

## ◈ THE MISSION

Drones are no longer just flying machines. They are connected systems that generate telemetry, communicate through networks, run firmware and produce valuable digital evidence.

**DroneGuard X** brings drone cybersecurity and digital forensics into one unified desktop environment.

Designed with Python and PySide6, it combines flight intelligence, offline forensic analysis, security assessment and evidence integrity verification in a single application.

Rather than switching between disconnected tools, investigators can examine flight activity, inspect suspicious indicators, analyse firmware and preserve evidence through a structured workflow.

---

## ◈ THE PLATFORM

| Capability | Description |
|---|---|
| Flight Forensics | Analyse drone flight logs and telemetry |
| Flight Visualization | Reconstruct routes and examine flight behaviour |
| Advanced Forensics | Identify unusual telemetry patterns and anomalies |
| Network Security | Inspect authorised network targets and captured traffic |
| Cybersecurity | Perform security-focused analysis |
| Firmware Security | Examine firmware files for potentially insecure configurations |
| Threat Intelligence | Manage indicators and investigate security correlations |
| Incident Response | Record incidents, investigation notes and response activity |
| Evidence Vault | Preserve file hashes and verify evidence integrity |
| Forensic Reports | Generate investigation reports |
| Security Dashboard | View security metrics and recent activity |

---

## ◈ CORE INTELLIGENCE MODULES

### 01 — Flight Forensics
Examine drone flight-log files and extract meaningful telemetry information.

- CSV and supported PX4 ULog analysis.
- Flight metrics and telemetry extraction.
- Flight duration, distance, altitude and speed analysis.
- GPS and sensor-related observations.

### 02 — Flight Visualization
Turn raw telemetry into an understandable flight picture.

- GPS route reconstruction.
- Altitude, speed and battery visualizations.
- Geofence and anomaly markers.
- Flight comparison and playback controls.

### 03 — Advanced Flight Forensics
Investigate suspicious or unusual flight behaviour.

- GPS irregularity detection.
- Telemetry anomaly identification.
- Battery voltage pattern analysis.
- Speed and altitude anomaly checks.
- Geofence-based observations.
- Risk-based findings.

### 04 — Network Security
Investigate network activity within authorised environments.

- TCP connectivity and port inspection.
- Classic Ethernet PCAP traffic analysis.
- TCP, UDP and ICMP observations.
- DNS and endpoint observations.
- MAVLink traffic inspection where supported.
- Network findings and investigation exports.

### 05 — Firmware Security
Perform offline static inspection of firmware files.

- SHA-256 fingerprinting.
- File identification and entropy analysis.
- Printable string extraction.
- Potentially insecure configuration indicators.
- Hardcoded credential and key-pattern checks.
- Security findings and risk assessment.

### 06 — Threat Intelligence & Incident Response
Connect security observations into an investigation workflow.

- Threat indicator management.
- Indicator matching and correlation.
- Security incident tracking.
- Incident timelines and response notes.
- Evidence linking.
- JSON and CSV exports.

### 07 — Evidence Vault
Maintain the integrity and traceability of digital evidence.

- Evidence registration.
- SHA-256 hash calculation.
- File integrity verification.
- Duplicate evidence detection.
- Hash-linked chain-of-custody records.
- Custody verification.

### 08 — Forensic Reports
Generate structured investigation outputs for documentation and review.

### 09 — Security Operations Dashboard
View key platform metrics, investigation activity and security findings in one place.

---

## ◈ TECHNOLOGY STACK

| Technology | Purpose |
|---|---|
| Python | Core application |
| PySide6 | Desktop interface |
| SQLite | Local data storage |
| Scapy | Network packet analysis |
| pymavlink | MAVLink log and message support |
| SHA-256 | Evidence integrity verification |
| Matplotlib / Qt painting | Data visualization, where implemented |
| CSV / JSON / PDF | Investigation exports |

---

## ◈ SYSTEM ARCHITECTURE

```text
                 DRONEGUARD X
                      |
          +-----------+-----------+
          |           |           |
       FLIGHT      SECURITY    FORENSICS
     INTELLIGENCE  ANALYSIS    MANAGEMENT
          |           |           |
     Telemetry     Network     Evidence Vault
     Visualization Firmware   Chain of Custody
     Anomalies     Threats     Reports
          |           |           |
          +-----------+-----------+
                      |
                SQLITE DATABASE
                      |
             LOCAL INVESTIGATION DATA
```

---

## ◈ INSTALLATION

### Requirements

- Windows 10 or Windows 11.
- Python installation.
- Git (optional).
- Internet connection for initial dependency installation.

### 1. Clone the repository

```bash
git clone https://github.com/YOUR-USERNAME/DroneGuard-X.git
```

### 2. Enter the project directory

```bash
cd DroneGuard-X
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the environment

PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 6. Launch DroneGuard X

```bash
python main.py
```

---

## ◈ DATA & EVIDENCE INTEGRITY

DroneGuard X uses a local SQLite database to maintain investigation records.

Evidence registration uses SHA-256 hashing to support file-integrity verification. Chain-of-custody records use linked hashes to help identify modifications to the recorded custody history.

**Important:** Hash verification supports integrity checking; it does not independently establish the authenticity, ownership or legal admissibility of evidence.

Local databases, evidence files, flight logs and generated reports should be protected and backed up separately.

---

## ◈ SECURITY & RESPONSIBLE USE

DroneGuard X is intended for:

- Educational cybersecurity research.
- Authorised drone security assessments.
- Digital forensic investigation.
- Offline flight-log analysis.
- Defensive network inspection.
- Firmware security research.

Only inspect systems and networks for which you have explicit permission.

Some findings are heuristic indicators rather than confirmed attacks. GPS anomalies, suspicious strings and risk scores require investigation and contextual validation.

**Technical limitations:**
- Network packet analysis currently supports classic Ethernet PCAP, not PCAPNG.
- MAVLink functionality depends on the availability of its optional dependency.
- Firmware inspection is static analysis, not dynamic firmware execution or a complete malware verdict.
- Offline analysis does not provide continuous RF monitoring or live drone threat detection.

---

## ◈ PROJECT STRUCTURE

```text
DroneGuard-X/
│
├── app/
│   ├── forensics/
│   └── ui/
│
├── tools/
│   └── validate_droneguard.py
│
├── main.py
├── requirements.txt
├── README.md
├── DroneGuardX.spec
└── .gitignore
```

---

## ◈ PROJECT VALIDATION

The project includes a validation utility:

```bash
python tools/validate_droneguard.py
```

The developer-reported validation run completed with:

- 63 checks passed.
- 0 warnings.
- 0 failures.

The application modules and workflows were also tested by the developer.

---

## ◈ PROJECT VISION

DroneGuard X aims to make drone-focused cybersecurity investigation more accessible by bringing flight intelligence, security analysis and digital evidence handling into one desktop platform.

The long-term vision is a unified environment where drone telemetry, network observations, firmware indicators and forensic evidence can be examined together.

**One platform. Multiple investigation capabilities. Stronger digital trust.**

---

## ◈ CONTRIBUTIONS

Contributions, technical suggestions, bug reports and feature discussions are welcome.

When reporting an issue, include:
- Operating system.
- Python version.
- Relevant error message.
- Steps to reproduce the issue.

Do not upload private flight logs, evidence files, credentials or sensitive investigation records.

---

## ◈ DEVELOPER

**Created and developed by Thameena M**

DroneGuard X — Drone Cybersecurity & Digital Forensics Platform.

---

<p align="center">

**DRONEGUARD X**

*Protecting the intelligence behind every flight.*

</p>
