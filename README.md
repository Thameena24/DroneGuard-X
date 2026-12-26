DroneGuard_X
DroneGuard_X is a Python/PySide6 desktop application for authorized drone-flight forensics and telemetry review.
Sample data
`sample_flight_log.csv` contains simulated telemetry for testing the flight-log import workflow. It is synthetic data, not a real drone recording.
CSV columns: `timestamp_s`, `latitude`, `longitude`, `altitude_m`, `speed_m_s`, `battery_voltage_v`.
Install and run
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py
```
Import `sample_flight_log.csv` from the Flight Forensics page.