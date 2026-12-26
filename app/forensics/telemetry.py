
from pathlib import Path

import math
import numpy as np
import pandas as pd


OUTPUT_COLUMNS = [
    "timestamp_s",
    "latitude",
    "longitude",
    "altitude_m",
    "speed_m_s",
    "battery_voltage_v",
    "battery_remaining"
]


ALIASES = {
    "timestamp_s": [
        "timestamp_s", "time_s", "time",
        "timestamp", "time_usec",
        "timestamp_us", "timestamp_sample"
    ],
    "latitude": [
        "latitude", "lat", "gps_lat", "gps_latitude"
    ],
    "longitude": [
        "longitude", "lon", "lng",
        "gps_lon", "gps_longitude"
    ],
    "altitude_m": [
        "altitude_m", "altitude", "alt",
        "relative_altitude", "relative_altitude_m",
        "height_m"
    ],
    "speed_m_s": [
        "speed_m_s", "speed", "velocity",
        "ground_speed", "vel_m_s"
    ],
    "battery_voltage_v": [
        "battery_voltage_v", "battery_voltage",
        "voltage_v", "voltage", "battery_v"
    ],
    "battery_remaining": [
        "battery_remaining", "remaining",
        "battery_percent", "remaining_percent"
    ]
}


EARTH_RADIUS_M = 6371000

# Configurable investigation thresholds.
GPS_GAP_THRESHOLD_S = 5.0
GPS_JUMP_SPEED_M_S = 35.0
SPEED_MISMATCH_THRESHOLD_M_S = 15.0
GPS_STATIONARY_THRESHOLD_M = 1.0


# ---------------------------------------------------------
# BASIC UTILITIES
# ---------------------------------------------------------

def safe_number(value):
    try:
        number = float(value)

        if math.isfinite(number):
            return number

    except (TypeError, ValueError):
        pass

    return None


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


# ---------------------------------------------------------
# TIMESTAMP NORMALIZATION
# ---------------------------------------------------------

def normalize_timestamp(values):

    values = pd.to_numeric(
        values,
        errors="coerce"
    )

    valid = values.dropna()

    if valid.empty:
        raise ValueError("No valid timestamps found.")

    first = valid.min()

    if first > 1e14:
        values = values / 1_000_000

    elif first > 1e11:
        values = values / 1000

    values = values - values.dropna().min()

    return values


# ---------------------------------------------------------
# CSV NORMALIZATION
# ---------------------------------------------------------

def normalize_csv(file_path):

    df = pd.read_csv(file_path)

    if df.empty:
        raise ValueError(
            "The CSV file contains no records."
        )

    df.columns = [
        str(col).strip().lower().replace(" ", "_")
        for col in df.columns
    ]

    result = pd.DataFrame(index=df.index)

    for target, aliases in ALIASES.items():

        source = next(
            (
                name for name in aliases
                if name in df.columns
            ),
            None
        )

        if source is not None:
            result[target] = pd.to_numeric(
                df[source],
                errors="coerce"
            )
        else:
            result[target] = np.nan

    if result["timestamp_s"].isna().all():

        result["timestamp_s"] = np.arange(
            len(result),
            dtype=float
        )

    else:

        result["timestamp_s"] = normalize_timestamp(
            result["timestamp_s"]
        )

    for column, limit in [
        ("latitude", 90),
        ("longitude", 180)
    ]:

        mask = result[column].abs() > limit

        result.loc[mask, column] /= 1e7

    valid_battery = result[
        "battery_remaining"
    ].dropna()

    if not valid_battery.empty:

        if valid_battery.max() > 1:
            result["battery_remaining"] /= 100

    result = result.replace(
        [np.inf, -np.inf],
        np.nan
    )

    if not result[
        [
            "latitude",
            "longitude",
            "altitude_m",
            "speed_m_s",
            "battery_voltage_v",
            "battery_remaining"
        ]
    ].notna().any().any():

        raise ValueError(
            "No recognizable telemetry columns found."
        )

    return clean_telemetry(result)


# ---------------------------------------------------------
# PX4 ULOG SUPPORT
# ---------------------------------------------------------

def get_topic(ulog, topic_name):

    for dataset in ulog.data_list:

        if dataset.name == topic_name:
            return pd.DataFrame(dataset.data)

    return None


def get_topic_time(df):

    if (
        df is None
        or df.empty
        or "timestamp" not in df
    ):
        return None

    result = df.copy()

    result["timestamp_s"] = (
        pd.to_numeric(
            result["timestamp"],
            errors="coerce"
        ) / 1_000_000
    )

    return result


def normalize_ulog(file_path):

    try:
        from pyulog import ULog

    except ImportError as exc:

        raise RuntimeError(
            "pyulog is required. Run: pip install pyulog"
        ) from exc

    ulog = ULog(str(file_path))

    gps = get_topic_time(
        get_topic(
            ulog,
            "vehicle_gps_position"
        )
    )

    local = get_topic_time(
        get_topic(
            ulog,
            "vehicle_local_position"
        )
    )

    battery = get_topic_time(
        get_topic(
            ulog,
            "battery_status"
        )
    )

    if gps is not None and not gps.empty:

        result = pd.DataFrame({
            "timestamp_s": gps["timestamp_s"],

            "latitude": pd.to_numeric(
                gps.get("lat"),
                errors="coerce"
            ) / 1e7,

            "longitude": pd.to_numeric(
                gps.get("lon"),
                errors="coerce"
            ) / 1e7,

            "altitude_m": pd.to_numeric(
                gps.get("alt"),
                errors="coerce"
            ) / 1000,

            "speed_m_s": pd.to_numeric(
                gps.get("vel_m_s"),
                errors="coerce"
            )
        })

    elif local is not None and not local.empty:

        result = pd.DataFrame({
            "timestamp_s": local["timestamp_s"],

            "latitude": np.nan,

            "longitude": np.nan,

            "altitude_m": -pd.to_numeric(
                local.get("z"),
                errors="coerce"
            ),

            "speed_m_s": np.sqrt(
                pd.to_numeric(
                    local.get("vx"),
                    errors="coerce"
                ) ** 2
                + pd.to_numeric(
                    local.get("vy"),
                    errors="coerce"
                ) ** 2
                + pd.to_numeric(
                    local.get("vz"),
                    errors="coerce"
                ) ** 2
            )
        })

    else:

        raise ValueError(
            "No supported GPS or local-position topic found."
        )

    result = result.sort_values(
        "timestamp_s"
    )

    if battery is not None and not battery.empty:

        battery_data = pd.DataFrame({
            "timestamp_s": battery["timestamp_s"],

            "battery_voltage_v": pd.to_numeric(
                battery.get("voltage_v"),
                errors="coerce"
            ),

            "battery_remaining": pd.to_numeric(
                battery.get("remaining"),
                errors="coerce"
            )
        }).sort_values("timestamp_s")

        result = pd.merge_asof(
            result,
            battery_data,
            on="timestamp_s",
            direction="nearest",
            tolerance=1.0
        )

    result["timestamp_s"] -= (
        result["timestamp_s"].min()
    )

    return clean_telemetry(result)


# ---------------------------------------------------------
# TELEMETRY CLEANING
# ---------------------------------------------------------

def clean_telemetry(df):

    result = df.copy()

    for column in OUTPUT_COLUMNS:

        if column not in result.columns:
            result[column] = np.nan

    result = result[OUTPUT_COLUMNS]

    for column in OUTPUT_COLUMNS:

        result[column] = pd.to_numeric(
            result[column],
            errors="coerce"
        )

    result = result.replace(
        [np.inf, -np.inf],
        np.nan
    )

    result = result.dropna(
        subset=["timestamp_s"]
    )

    result = result.sort_values(
        "timestamp_s"
    )

    result = result.drop_duplicates(
        subset=["timestamp_s"],
        keep="first"
    )

    result = result.reset_index(drop=True)

    if result.empty:
        raise ValueError(
            "No usable telemetry records found."
        )

    invalid_gps = (
        result["latitude"].notna()
        & result["longitude"].notna()
        & (
            (result["latitude"].abs() > 90)
            | (result["longitude"].abs() > 180)
        )
    )

    result.loc[
        invalid_gps,
        ["latitude", "longitude"]
    ] = np.nan

    return result


# ---------------------------------------------------------
# STAGE 7.2 - GPS INVESTIGATION ENGINE
# ---------------------------------------------------------

def analyze_gps_indicators(
    df,
    gap_threshold_s=GPS_GAP_THRESHOLD_S,
    jump_speed_m_s=GPS_JUMP_SPEED_M_S,
    speed_mismatch_m_s=SPEED_MISMATCH_THRESHOLD_M_S
):

    if df is None or df.empty:
        raise ValueError(
            "No telemetry available for GPS analysis."
        )

    data = clean_telemetry(df)

    findings = []

    def add_finding(
        category,
        severity,
        title,
        description,
        evidence
    ):

        if not evidence:
            return

        findings.append({
            "category": category,
            "severity": severity,
            "title": title,
            "description": description,
            "count": len(evidence),
            "evidence": evidence[:5]
        })

    gps_present = (
        data["latitude"].notna()
        & data["longitude"].notna()
    )

    gps = data[gps_present].copy()

    # 1. GPS coverage.
    missing_count = int((~gps_present).sum())

    if missing_count:

        add_finding(
            "GPS Coverage",
            "Low",
            "GPS Data Gaps",
            "Some telemetry records do not contain "
            "GPS coordinates.",
            [{
                "missing_records": missing_count,
                "total_records": len(data)
            }]
        )

    # 2. GPS time gaps.
    gap_events = []

    for i in range(1, len(gps)):

        previous = gps.iloc[i - 1]
        current = gps.iloc[i]

        time_gap = (
            float(current["timestamp_s"])
            - float(previous["timestamp_s"])
        )

        if time_gap > gap_threshold_s:

            gap_events.append({
                "record": int(current.name),
                "gap_seconds": round(time_gap, 2),
                "previous_timestamp_s": round(
                    float(previous["timestamp_s"]), 2
                ),
                "current_timestamp_s": round(
                    float(current["timestamp_s"]), 2
                )
            })

    add_finding(
        "GPS Coverage",
        "Medium",
        "GPS Signal Interruption Indicator",
        "A time gap between consecutive valid GPS records "
        "exceeded the configured threshold.",
        gap_events
    )

    # 3. GPS-derived speed and reported speed comparison.
    speed_mismatches = []

    for i in range(1, len(gps)):

        previous = gps.iloc[i - 1]
        current = gps.iloc[i]

        time_gap = (
            float(current["timestamp_s"])
            - float(previous["timestamp_s"])
        )

        if time_gap <= 0:
            continue

        distance = haversine_distance(
            previous["latitude"],
            previous["longitude"],
            current["latitude"],
            current["longitude"]
        )

        gps_speed = distance / time_gap

        reported_speed = safe_number(
            current["speed_m_s"]
        )

        if reported_speed is None:
            continue

        difference = abs(
            gps_speed - reported_speed
        )

        if difference > speed_mismatch_m_s:

            speed_mismatches.append({
                "record": int(current.name),
                "gps_derived_speed_m_s": round(
                    gps_speed, 2
                ),
                "reported_speed_m_s": round(
                    reported_speed, 2
                ),
                "difference_m_s": round(
                    difference, 2
                )
            })

    add_finding(
        "GPS Consistency",
        "Medium",
        "GPS and Reported Speed Mismatch",
        "Movement calculated from GPS coordinates differs "
        "significantly from the reported telemetry speed.",
        speed_mismatches
    )

    # 4. Unusually large GPS position jumps.
    jump_events = []

    for i in range(1, len(gps)):

        previous = gps.iloc[i - 1]
        current = gps.iloc[i]

        time_gap = (
            float(current["timestamp_s"])
            - float(previous["timestamp_s"])
        )

        if time_gap <= 0:
            continue

        distance = haversine_distance(
            previous["latitude"],
            previous["longitude"],
            current["latitude"],
            current["longitude"]
        )

        derived_speed = distance / time_gap

        if derived_speed > jump_speed_m_s:

            jump_events.append({
                "record": int(current.name),
                "distance_m": round(distance, 2),
                "time_gap_s": round(time_gap, 2),
                "derived_speed_m_s": round(
                    derived_speed, 2
                )
            })

    add_finding(
        "GPS Consistency",
        "High",
        "Unusual GPS Position Jump",
        "Consecutive GPS coordinates imply movement "
        "above the configured investigation threshold.",
        jump_events
    )

    # 5. Repeated GPS positions while reported speed is high.
    stationary_events = []

    for i in range(1, len(gps)):

        previous = gps.iloc[i - 1]
        current = gps.iloc[i]

        distance = haversine_distance(
            previous["latitude"],
            previous["longitude"],
            current["latitude"],
            current["longitude"]
        )

        reported_speed = safe_number(
            current["speed_m_s"]
        )

        if (
            distance < GPS_STATIONARY_THRESHOLD_M
            and reported_speed is not None
            and reported_speed > 5.0
        ):

            stationary_events.append({
                "record": int(current.name),
                "gps_distance_m": round(distance, 3),
                "reported_speed_m_s": round(
                    reported_speed, 2
                )
            })

    add_finding(
        "GPS Consistency",
        "Medium",
        "Stationary GPS with Reported Movement",
        "GPS coordinates show very little movement while "
        "reported speed indicates movement.",
        stationary_events
    )

    # 6. Final GPS assessment.
    score = 0

    for finding in findings:

        weights = {
            "High": 18,
            "Medium": 10,
            "Low": 4
        }

        score += (
            weights.get(finding["severity"], 0)
        )

    score = min(score, 100)

    if score >= 40:
        assessment = "High"
    elif score >= 15:
        assessment = "Medium"
    else:
        assessment = "Low"

    return {
        "gps_records": len(gps),
        "total_records": len(data),
        "gps_coverage_percent": round(
            len(gps) / len(data) * 100, 2
        ),
        "finding_categories": len(findings),
        "anomaly_count": sum(
            item["count"] for item in findings
        ),
        "risk_score": score,
        "risk_level": assessment,
        "findings": findings,
        "assessment_note": (
            "These are telemetry-based GPS anomaly indicators. "
            "They do not independently confirm GPS spoofing."
        )
    }


# ---------------------------------------------------------
# MAIN FILE PARSER
# ---------------------------------------------------------

def parse_flight_log(file_path):

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(file_path)

    extension = path.suffix.lower()

    if extension == ".csv":
        return normalize_csv(path)

    if extension == ".ulg":
        return normalize_ulog(path)

    raise ValueError(
        "Unsupported format. Select CSV or PX4 ULog."
    )
