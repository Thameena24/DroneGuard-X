
import math


# ---------------------------------------------------------
# DRONEGUARD X - FLIGHT FORENSIC INTELLIGENCE
# Stage 7.1: Rule-Based Flight Anomaly Detection
# ---------------------------------------------------------

EARTH_RADIUS_M = 6371000

# Configurable investigation thresholds.
MAX_SPEED_M_S = 35.0
SUDDEN_SPEED_CHANGE_M_S = 15.0
ALTITUDE_CHANGE_M = 15.0
ALTITUDE_CHANGE_RATE_M_S = 8.0
BATTERY_DROP_V = 1.0
GPS_JUMP_SPEED_M_S = 35.0
MISSING_DATA_PERCENT = 25.0


def haversine_distance(lat1, lon1, lat2, lon2):
    lat1, lon1, lat2, lon2 = map(
        math.radians,
        [lat1, lon1, lat2, lon2]
    )

    dlat = lat2 - lat1
    dlon = lon2 - lon1

    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(lat1)
        * math.cos(lat2)
        * math.sin(dlon / 2) ** 2
    )

    a = min(1.0, max(0.0, a))

    return (
        2 * EARTH_RADIUS_M
        * math.asin(math.sqrt(a))
    )


def safe_number(value):
    try:
        number = float(value)

        if math.isfinite(number):
            return number

    except (TypeError, ValueError):
        pass

    return None


def get_column(df, column):
    import pandas as pd

    if column not in df.columns:
        return pd.Series(
            [float("nan")] * len(df),
            index=df.index,
            dtype="float64"
        )

    return pd.to_numeric(
        df[column],
        errors="coerce"
    )


def analyze_flight(df):
    if df is None or df.empty:
        raise ValueError("No telemetry available.")

    import pandas as pd

    data = df.copy()

    # Normalize telemetry columns.
    columns = [
        "timestamp_s",
        "latitude",
        "longitude",
        "altitude_m",
        "speed_m_s",
        "battery_voltage_v",
        "battery_remaining"
    ]

    for column in columns:
        data[column] = get_column(data, column)

    data = data.reset_index(drop=True)

    # -----------------------------------------------------
    # BASIC FLIGHT STATISTICS
    # -----------------------------------------------------

    timestamps = data["timestamp_s"].dropna()

    duration = (
        float(timestamps.max() - timestamps.min())
        if not timestamps.empty else 0.0
    )

    altitude = data["altitude_m"].dropna()
    speed = data["speed_m_s"].dropna()
    battery = data["battery_voltage_v"].dropna()
    remaining = data["battery_remaining"].dropna()

    # -----------------------------------------------------
    # GPS VALIDATION
    # -----------------------------------------------------

    gps_present = (
        data["latitude"].notna()
        & data["longitude"].notna()
    )

    gps_valid = (
        gps_present
        & data["latitude"].between(-90, 90)
        & data["longitude"].between(-180, 180)
    )

    gps = data[gps_valid].copy()

    distance = 0.0

    for i in range(1, len(gps)):
        previous = gps.iloc[i - 1]
        current = gps.iloc[i]

        distance += haversine_distance(
            previous["latitude"],
            previous["longitude"],
            current["latitude"],
            current["longitude"]
        )

    # -----------------------------------------------------
    # ANOMALY DETECTION
    # -----------------------------------------------------

    findings = []

    def add_finding(
        category,
        severity,
        title,
        description,
        count,
        evidence
    ):
        if count <= 0:
            return

        findings.append({
            "category": category,
            "severity": severity,
            "title": title,
            "description": description,
            "count": int(count),
            "evidence": evidence[:5]
        })

    # 1. Invalid GPS coordinates.
    invalid_gps = gps_present & ~gps_valid
    invalid_count = int(invalid_gps.sum())

    add_finding(
        "GPS",
        "High",
        "Invalid GPS Coordinates",
        "One or more telemetry records contain GPS coordinates "
        "outside valid latitude or longitude ranges.",
        invalid_count,
        [
            {
                "record": int(i),
                "latitude": safe_number(data.iloc[i]["latitude"]),
                "longitude": safe_number(data.iloc[i]["longitude"])
            }
            for i in data.index[invalid_gps][:5]
        ]
    )

    # 2. Missing GPS information.
    missing_gps_count = int((~gps_present).sum())

    missing_gps_percent = (
        missing_gps_count / len(data) * 100
    )

    if missing_gps_percent >= MISSING_DATA_PERCENT:
        add_finding(
            "GPS",
            "Low",
            "Missing GPS Telemetry",
            "A significant portion of flight records does not "
            "contain GPS coordinates.",
            missing_gps_count,
            [{
                "missing_records": missing_gps_count,
                "total_records": len(data),
                "missing_percentage": round(
                    missing_gps_percent, 2
                )
            }]
        )

    # 3. Reported speed anomalies.
    excessive_speed = speed[speed > MAX_SPEED_M_S]

    add_finding(
        "Speed",
        "High",
        "Unusually High Reported Speed",
        f"Reported speed exceeded the configured "
        f"{MAX_SPEED_M_S} m/s investigation threshold.",
        len(excessive_speed),
        [
            {
                "record": int(i),
                "speed_m_s": round(float(value), 2)
            }
            for i, value in excessive_speed.head(5).items()
        ]
    )

    # 4. Sudden speed changes.
    speed_changes = []

    for i in range(1, len(data)):
        previous = safe_number(data.iloc[i - 1]["speed_m_s"])
        current = safe_number(data.iloc[i]["speed_m_s"])

        if previous is None or current is None:
            continue

        change = abs(current - previous)

        if change > SUDDEN_SPEED_CHANGE_M_S:
            speed_changes.append({
                "record": i,
                "previous_speed_m_s": round(previous, 2),
                "current_speed_m_s": round(current, 2),
                "change_m_s": round(change, 2)
            })

    add_finding(
        "Speed",
        "Medium",
        "Sudden Speed Variation",
        "A large change in consecutive reported speed values "
        "was detected.",
        len(speed_changes),
        speed_changes
    )

    # 5. Sudden altitude changes.
    altitude_changes = []

    for i in range(1, len(data)):
        previous_alt = safe_number(data.iloc[i - 1]["altitude_m"])
        current_alt = safe_number(data.iloc[i]["altitude_m"])

        previous_time = safe_number(data.iloc[i - 1]["timestamp_s"])
        current_time = safe_number(data.iloc[i]["timestamp_s"])

        if (
            previous_alt is None
            or current_alt is None
            or previous_time is None
            or current_time is None
        ):
            continue

        time_difference = current_time - previous_time

        if time_difference <= 0:
            continue

        change = abs(current_alt - previous_alt)
        rate = change / time_difference

        if (
            change > ALTITUDE_CHANGE_M
            and rate > ALTITUDE_CHANGE_RATE_M_S
        ):
            altitude_changes.append({
                "record": i,
                "previous_altitude_m": round(previous_alt, 2),
                "current_altitude_m": round(current_alt, 2),
                "change_m": round(change, 2),
                "rate_m_s": round(rate, 2)
            })

    add_finding(
        "Altitude",
        "Medium",
        "Sudden Altitude Variation",
        "A significant altitude change over a short interval "
        "was detected in the telemetry.",
        len(altitude_changes),
        altitude_changes
    )

    # 6. GPS position jumps.
    gps_jumps = []

    for i in range(1, len(gps)):
        previous = gps.iloc[i - 1]
        current = gps.iloc[i]

        previous_time = safe_number(previous["timestamp_s"])
        current_time = safe_number(current["timestamp_s"])

        if previous_time is None or current_time is None:
            continue

        time_difference = current_time - previous_time

        if time_difference <= 0:
            continue

        jump_distance = haversine_distance(
            previous["latitude"],
            previous["longitude"],
            current["latitude"],
            current["longitude"]
        )

        implied_speed = jump_distance / time_difference

        if implied_speed > GPS_JUMP_SPEED_M_S:
            gps_jumps.append({
                "record": int(current.name),
                "distance_m": round(jump_distance, 2),
                "time_difference_s": round(time_difference, 2),
                "implied_speed_m_s": round(implied_speed, 2)
            })

    add_finding(
        "GPS",
        "High",
        "Unusual GPS Position Jump",
        "Consecutive GPS positions imply movement above the "
        "configured investigation threshold. This may indicate "
        "a telemetry anomaly and requires manual verification.",
        len(gps_jumps),
        gps_jumps
    )

    # 7. Battery voltage drops.
    battery_drops = []

    for i in range(1, len(data)):
        previous = safe_number(
            data.iloc[i - 1]["battery_voltage_v"]
        )

        current = safe_number(
            data.iloc[i]["battery_voltage_v"]
        )

        if previous is None or current is None:
            continue

        drop = previous - current

        if drop > BATTERY_DROP_V:
            battery_drops.append({
                "record": i,
                "previous_voltage_v": round(previous, 2),
                "current_voltage_v": round(current, 2),
                "voltage_drop_v": round(drop, 2)
            })

    add_finding(
        "Battery",
        "Medium",
        "Sudden Battery Voltage Drop",
        "A voltage decrease above the configured threshold "
        "was detected between consecutive records.",
        len(battery_drops),
        battery_drops
    )

    # 8. Missing telemetry.
    missing_telemetry = {}

    for column in [
        "timestamp_s",
        "altitude_m",
        "speed_m_s",
        "battery_voltage_v"
    ]:
        missing_count = int(data[column].isna().sum())

        if missing_count:
            missing_telemetry[column] = missing_count

    total_missing = sum(missing_telemetry.values())

    if total_missing:
        add_finding(
            "Telemetry",
            "Low",
            "Missing Telemetry Values",
            "Some records contain missing or non-numeric "
            "telemetry values.",
            total_missing,
            [{
                "missing_by_field": missing_telemetry
            }]
        )

    # -----------------------------------------------------
    # RISK ASSESSMENT
    # -----------------------------------------------------

    severity_weights = {
        "Critical": 30,
        "High": 18,
        "Medium": 10,
        "Low": 4
    }

    risk_score = min(
        100,
        sum(
            severity_weights.get(item["severity"], 0)
            for item in findings
        )
    )

    if risk_score >= 70:
        risk_level = "Critical"
    elif risk_score >= 40:
        risk_level = "High"
    elif risk_score >= 15:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    # -----------------------------------------------------
    # FINAL ANALYSIS RESULT
    # -----------------------------------------------------

    return {
        "records": len(data),

        "duration_s": round(duration, 2),

        "distance_m": round(distance, 2),

        "max_altitude_m": (
            round(float(altitude.max()), 2)
            if not altitude.empty else None
        ),

        "min_altitude_m": (
            round(float(altitude.min()), 2)
            if not altitude.empty else None
        ),

        "max_speed_m_s": (
            round(float(speed.max()), 2)
            if not speed.empty else None
        ),

        "average_speed_m_s": (
            round(float(speed.mean()), 2)
            if not speed.empty else None
        ),

        "minimum_battery_voltage_v": (
            round(float(battery.min()), 2)
            if not battery.empty else None
        ),

        "last_battery_remaining": (
            round(float(remaining.iloc[-1]), 3)
            if not remaining.empty else None
        ),

        "gps_records": len(gps),

        # Stage 7.1 intelligence results.
        "findings": findings,
        "anomaly_count": sum(
            item["count"] for item in findings
        ),
        "finding_categories": len(findings),
        "risk_score": risk_score,
        "risk_level": risk_level
    }
