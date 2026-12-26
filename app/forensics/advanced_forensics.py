import math
import statistics


# =========================================================
# DRONEGUARD X - ADVANCED FLIGHT FORENSICS ENGINE
# =========================================================

EARTH_RADIUS_M = 6_371_000

# These are investigation thresholds, not universal drone limits.
THRESHOLDS = {
    "unusual_speed_m_s": 45.0,
    "extreme_gps_rate_m_s": 60.0,
    "unusual_vertical_rate_m_s": 15.0,
    "sudden_voltage_drop_v": 1.0,
    "minimum_gap_seconds": 5.0,
}


# =========================================================
# DATA HELPERS
# =========================================================

def _number(value):
    try:
        if value is None:
            return None

        result = float(value)

        if not math.isfinite(result):
            return None

        return result

    except (TypeError, ValueError):
        return None


def _records(telemetry):
    if telemetry is None:
        return []

    if hasattr(telemetry, "to_dict"):
        try:
            telemetry = telemetry.to_dict(orient="records")
        except TypeError:
            pass

    if isinstance(telemetry, dict):
        telemetry = [telemetry]

    result = []

    try:
        for row in telemetry:
            if isinstance(row, dict):
                result.append(dict(row))
            elif hasattr(row, "keys"):
                result.append(dict(row))
            else:
                result.append({})
    except TypeError:
        return []

    return result


def haversine(lat1, lon1, lat2, lon2):
    """Calculate the distance between two GPS coordinates in metres."""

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

    a = min(1.0, max(0.0, a))

    return EARTH_RADIUS_M * 2 * math.atan2(
        math.sqrt(a),
        math.sqrt(1 - a)
    )


def _valid_coordinates(latitude, longitude):
    return (
        latitude is not None
        and longitude is not None
        and -90 <= latitude <= 90
        and -180 <= longitude <= 180
    )


def _risk_level(score, record_count):
    if record_count < 2:
        return "INSUFFICIENT DATA"

    if score >= 70:
        return "CRITICAL"

    if score >= 40:
        return "HIGH"

    if score >= 15:
        return "MEDIUM"

    return "LOW"


# =========================================================
# MAIN ANALYSIS
# =========================================================

def _analyze(telemetry, geofences=None):

    rows = _records(telemetry)
    geofences = geofences if isinstance(geofences, list) else []

    findings = []
    anomalies = []
    timeline = []

    metrics = {
        "records": len(rows),
        "gps_valid": 0,
        "gps_invalid": 0,
        "gps_jumps": 0,
        "gps_freezes": 0,
        "telemetry_gaps": 0,
        "timestamp_errors": 0,
        "altitude_events": 0,
        "speed_events": 0,
        "battery_events": 0,
        "geofence_events": 0,
        "max_altitude_m": None,
        "max_speed_m_s": None,
        "min_voltage_v": None,
        "duration_s": 0,
        "distance_m": 0,
    }

    # -----------------------------------------------------
    # FINDING REGISTRATION
    # -----------------------------------------------------

    def add_finding(
        severity,
        category,
        check,
        status,
        description,
        timestamp=None,
        value="N/A"
    ):
        finding = {
            "severity": severity,
            "category": category,
            "check": check,
            "status": status,
            "details": description,
            "timestamp_s": timestamp,
        }

        findings.append(finding)

        anomalies.append({
            "timestamp": timestamp,
            "category": category,
            "severity": severity,
            "description": description,
            "value": value,
        })

        timeline.append({
            "timestamp_s": timestamp,
            "severity": severity,
            "event": check,
            "details": description,
        })

    # -----------------------------------------------------
    # EMPTY TELEMETRY
    # -----------------------------------------------------

    if not rows:
        return {
            "risk": "Insufficient Data",
            "score": 0,
            "metrics": metrics,
            "anomalies": [],
            "findings": [],
            "timeline": [],
            "record_count": 0,
            "gps_coverage_percent": 0,
            "anomaly_count": 0,
            "risk_score": 0,
            "risk_level": "INSUFFICIENT DATA",
            "summary": "No telemetry records are available.",
        }

    # -----------------------------------------------------
    # NORMALIZE TELEMETRY
    # -----------------------------------------------------

    prepared = []

    for row in rows:
        timestamp = _number(row.get("timestamp_s"))
        latitude = _number(row.get("latitude"))
        longitude = _number(row.get("longitude"))
        altitude = _number(row.get("altitude_m"))
        speed = _number(row.get("speed_m_s"))
        voltage = _number(row.get("battery_voltage_v"))

        gps_valid = _valid_coordinates(latitude, longitude)

        if gps_valid:
            metrics["gps_valid"] += 1
        else:
            metrics["gps_invalid"] += 1

            add_finding(
                "Medium",
                "GPS",
                "GPS coordinate validation",
                "INVALID",
                "Missing or invalid GPS coordinates.",
                timestamp,
            )

        if altitude is not None:
            previous = metrics["max_altitude_m"]
            metrics["max_altitude_m"] = (
                altitude if previous is None
                else max(previous, altitude)
            )

        if speed is not None:
            previous = metrics["max_speed_m_s"]
            metrics["max_speed_m_s"] = (
                speed if previous is None
                else max(previous, speed)
            )

        if voltage is not None:
            previous = metrics["min_voltage_v"]
            metrics["min_voltage_v"] = (
                voltage if previous is None
                else min(previous, voltage)
            )

        prepared.append({
            "timestamp": timestamp,
            "latitude": latitude if gps_valid else None,
            "longitude": longitude if gps_valid else None,
            "altitude": altitude,
            "speed": speed,
            "voltage": voltage,
        })

    record_count = len(prepared)

    gps_coverage = (
        metrics["gps_valid"] / record_count * 100
        if record_count else 0
    )

    # -----------------------------------------------------
    # FLIGHT DURATION
    # -----------------------------------------------------

    valid_times = [
        row["timestamp"]
        for row in prepared
        if row["timestamp"] is not None
    ]

    if len(valid_times) >= 2:
        metrics["duration_s"] = max(valid_times) - min(valid_times)

    # -----------------------------------------------------
    # TELEMETRY INTERVAL BASELINE
    # -----------------------------------------------------

    intervals = []

    for index in range(1, record_count):
        old_time = prepared[index - 1]["timestamp"]
        new_time = prepared[index]["timestamp"]

        if (
            old_time is not None
            and new_time is not None
            and new_time > old_time
        ):
            intervals.append(new_time - old_time)

    typical_interval = (
        statistics.median(intervals)
        if intervals else None
    )

    gap_threshold = (
        max(
            THRESHOLDS["minimum_gap_seconds"],
            typical_interval * 3
        )
        if typical_interval is not None
        else THRESHOLDS["minimum_gap_seconds"]
    )

    # -----------------------------------------------------
    # INDIVIDUAL RECORD CHECKS
    # -----------------------------------------------------

    for current in prepared:

        timestamp = current["timestamp"]
        speed = current["speed"]
        voltage = current["voltage"]

        # SPEED VALIDATION
        if speed is not None:

            if speed < 0:
                metrics["speed_events"] += 1

                add_finding(
                    "Medium",
                    "FLIGHT SPEED",
                    "Speed validation",
                    "INVALID VALUE",
                    "Negative speed value recorded.",
                    timestamp,
                    f"{speed:.2f} m/s",
                )

            elif speed > THRESHOLDS["unusual_speed_m_s"]:
                metrics["speed_events"] += 1

                add_finding(
                    "High",
                    "FLIGHT SPEED",
                    "Speed threshold analysis",
                    "REVIEW REQUIRED",
                    "Recorded speed exceeds the configured "
                    "investigation threshold.",
                    timestamp,
                    f"{speed:.2f} m/s",
                )

        # BATTERY VALIDATION
        if voltage is not None and voltage <= 0:
            metrics["battery_events"] += 1

            add_finding(
                "High",
                "BATTERY",
                "Voltage validation",
                "INVALID VALUE",
                "Zero or negative battery voltage recorded.",
                timestamp,
                f"{voltage:.2f} V",
            )

        # GEOFENCE ANALYSIS
        if current["latitude"] is not None:

            for zone in geofences:
                if not isinstance(zone, dict):
                    continue

                zone_lat = _number(zone.get("latitude"))
                zone_lon = _number(zone.get("longitude"))
                radius = _number(zone.get("radius_m"))

                if (
                    not _valid_coordinates(zone_lat, zone_lon)
                    or radius is None
                    or radius <= 0
                ):
                    continue

                distance = haversine(
                    current["latitude"],
                    current["longitude"],
                    zone_lat,
                    zone_lon,
                )

                if distance <= radius:
                    metrics["geofence_events"] += 1

                    zone_name = str(
                        zone.get("name", "Restricted zone")
                    )

                    add_finding(
                        "High",
                        "GEOFENCE",
                        "Configured zone intersection",
                        "ZONE INTERSECTION",
                        f"Telemetry point is inside configured "
                        f"zone '{zone_name}'.",
                        timestamp,
                        f"{distance:.2f} m from zone centre",
                    )

    # -----------------------------------------------------
    # CONSECUTIVE RECORD ANALYSIS
    # -----------------------------------------------------

    for index in range(1, record_count):

        previous = prepared[index - 1]
        current = prepared[index]

        old_time = previous["timestamp"]
        new_time = current["timestamp"]

        if old_time is None or new_time is None:
            continue

        elapsed = new_time - old_time

        # TIMESTAMP VALIDATION
        if elapsed <= 0:
            metrics["timestamp_errors"] += 1

            add_finding(
                "Medium",
                "TIMESTAMP",
                "Timestamp sequence validation",
                "INVALID SEQUENCE",
                "Duplicate or non-increasing telemetry timestamp.",
                new_time,
                f"{elapsed:.3f} seconds",
            )

            continue

        # TELEMETRY GAP
        if elapsed > gap_threshold:
            metrics["telemetry_gaps"] += 1

            add_finding(
                "Medium",
                "TELEMETRY",
                "Telemetry continuity",
                "GAP DETECTED",
                "Unusually large interval between consecutive "
                "telemetry records.",
                new_time,
                f"{elapsed:.2f} seconds",
            )

        # GPS DISPLACEMENT
        if (
            previous["latitude"] is not None
            and current["latitude"] is not None
        ):
            distance = haversine(
                previous["latitude"],
                previous["longitude"],
                current["latitude"],
                current["longitude"],
            )

            metrics["distance_m"] += distance

            gps_rate = distance / elapsed

            if gps_rate > THRESHOLDS["extreme_gps_rate_m_s"]:
                metrics["gps_jumps"] += 1

                add_finding(
                    "High",
                    "GPS INTEGRITY",
                    "GPS displacement analysis",
                    "UNUSUAL DISPLACEMENT",
                    "GPS displacement rate exceeds the configured "
                    "investigation threshold. Review for sensor "
                    "errors, data corruption or possible spoofing.",
                    new_time,
                    f"{gps_rate:.2f} m/s",
                )

            # POSSIBLE LOCATION FREEZE
            recorded_speed = current["speed"]

            if (
                distance < 0.5
                and elapsed >= 2.0
                and recorded_speed is not None
                and recorded_speed >= 5.0
            ):
                metrics["gps_freezes"] += 1

                add_finding(
                    "Medium",
                    "GPS INTEGRITY",
                    "Position continuity analysis",
                    "POSSIBLE LOCATION FREEZE",
                    "Position remained nearly unchanged while "
                    "recorded speed was elevated. Review GPS and "
                    "sensor consistency.",
                    new_time,
                    f"{distance:.2f} m displacement",
                )

        # ALTITUDE RATE
        old_altitude = previous["altitude"]
        new_altitude = current["altitude"]

        if old_altitude is not None and new_altitude is not None:
            vertical_rate = abs(new_altitude - old_altitude) / elapsed

            if vertical_rate > THRESHOLDS["unusual_vertical_rate_m_s"]:
                metrics["altitude_events"] += 1

                add_finding(
                    "High",
                    "ALTITUDE",
                    "Vertical rate analysis",
                    "UNUSUAL CHANGE",
                    "Altitude changed faster than the configured "
                    "investigation threshold.",
                    new_time,
                    f"{vertical_rate:.2f} m/s",
                )

        # BATTERY VOLTAGE DROP
        old_voltage = previous["voltage"]
        new_voltage = current["voltage"]

        if old_voltage is not None and new_voltage is not None:
            drop = old_voltage - new_voltage

            if drop > THRESHOLDS["sudden_voltage_drop_v"]:
                metrics["battery_events"] += 1

                add_finding(
                    "Medium",
                    "BATTERY",
                    "Voltage stability analysis",
                    "SUDDEN DROP",
                    "Battery voltage dropped sharply between "
                    "consecutive records.",
                    new_time,
                    f"{drop:.2f} V",
                )

    # -----------------------------------------------------
    # RISK SCORING
    # -----------------------------------------------------

    weights = {
        "INFO": 0,
        "LOW": 5,
        "MEDIUM": 15,
        "HIGH": 25,
        "CRITICAL": 35,
        "REVIEW": 5,
    }

    raw_score = sum(
        weights.get(
            str(item["severity"]).upper(),
            5
        )
        for item in findings
    )

    score = min(100, raw_score)
    risk = _risk_level(score, record_count)

    # -----------------------------------------------------
    # SUMMARY
    # -----------------------------------------------------

    if record_count < 2:
        summary = (
            "Insufficient telemetry records for full flight "
            "behaviour analysis."
        )
    elif not findings:
        summary = (
            f"Assessment completed across {record_count} records. "
            "No anomalies were identified by the configured checks."
        )
    else:
        summary = (
            f"Assessment completed across {record_count} records. "
            f"{len(findings)} potential findings identified. "
            f"Risk classification: {risk}."
        )

    # -----------------------------------------------------
    # UNIFIED RETURN STRUCTURE
    # -----------------------------------------------------

    return {
        "risk": risk,
        "score": score,
        "metrics": metrics,
        "anomalies": anomalies,
        "summary": summary,

        "findings": findings,
        "timeline": timeline,
        "record_count": record_count,
        "gps_coverage_percent": gps_coverage,
        "anomaly_count": len(findings),
        "risk_score": score,
        "risk_level": risk,
    }


# =========================================================
# PUBLIC COMPATIBILITY INTERFACES
# =========================================================

def analyze_advanced_flight(telemetry, *args, **kwargs):
    geofences = kwargs.get("geofences")

    if geofences is None and args:
        geofences = args[0]

    return _analyze(telemetry, geofences)


def analyze_telemetry(telemetry, geofences=None, *args, **kwargs):
    return _analyze(telemetry, geofences)


# =========================================================
# NETWORK EVENT ANALYSIS
# =========================================================

def analyze_network_events(events):
    """
    Analyse already-collected network event records.

    This function does not perform network scanning or connect
    to external systems.
    """

    rows = _records(events)

    findings = []

    review_ports = {
        21, 23, 445, 1433, 3306, 3389, 5900
    }

    for row in rows:
        port = _number(
            row.get("destination_port", row.get("port"))
        )

        protocol = str(row.get("protocol", "UNKNOWN")).upper()
        destination = str(
            row.get("destination", row.get("remote_address", "Unknown"))
        )

        if port is None:
            continue

        port = int(port)

        if port in review_ports:
            findings.append({
                "severity": "REVIEW",
                "category": "NETWORK",
                "check": "Sensitive service port review",
                "status": "REVIEW REQUIRED",
                "details": (
                    f"Recorded network event references port {port} "
                    f"at {destination} using {protocol}. "
                    "Verify whether this service is expected."
                ),
                "timestamp_s": _number(row.get("timestamp_s")),
            })

    return {
        "event_count": len(rows),
        "findings": findings,
        "finding_count": len(findings),
        "message": (
            "Recorded network events analysed. "
            "This is not a live network scan."
        ),
    }