
import csv
import ipaddress
import json
import math
import socket
import struct
import threading

from collections import Counter
from concurrent.futures import (
    ThreadPoolExecutor,
    as_completed
)
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, QPointF
from PySide6.QtGui import (
    QColor, QPainter, QPen, QBrush, QFont
)
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QLineEdit, QCheckBox,
    QFrame, QTableWidget, QTableWidgetItem,
    QHeaderView, QFileDialog, QMessageBox,
    QProgressBar, QComboBox, QAbstractItemView
)


# ============================================================
# CONFIGURATION
# ============================================================

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS",
    502: "Modbus",
    554: "RTSP",
    1883: "MQTT",
    8883: "MQTT TLS",
    14550: "MAVLink UDP",
    14551: "MAVLink UDP",
    5760: "MAVLink TCP",
    8080: "HTTP Alternate"
}

RISKY_PORTS = {
    21, 23, 502, 1883, 14550, 14551, 5760
}

PORT_RISK = {
    21: (
        "High",
        "FTP may transmit credentials without encryption."
    ),
    23: (
        "High",
        "Telnet is an unencrypted remote-access protocol."
    ),
    502: (
        "High",
        "Modbus exposure should be restricted and reviewed."
    ),
    1883: (
        "Medium",
        "MQTT may lack transport encryption."
    ),
    14550: (
        "Medium",
        "MAVLink endpoint exposure should be reviewed."
    ),
    14551: (
        "Medium",
        "MAVLink endpoint exposure should be reviewed."
    ),
    5760: (
        "Medium",
        "MAVLink TCP endpoint exposure should be reviewed."
    )
}

SEVERITY_WEIGHTS = {
    "Critical": 30,
    "High": 20,
    "Medium": 10,
    "Low": 4,
    "Informational": 0
}


# ============================================================
# GENERAL HELPERS
# ============================================================

def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def safe_float(value, default=0.0):
    try:
        result = float(value)

        if math.isfinite(result):
            return result

    except (TypeError, ValueError, OverflowError):
        pass

    return default


def assess_risk(findings):
    score = 0

    for finding in findings:
        severity = finding.get("severity", "Low")
        score += SEVERITY_WEIGHTS.get(severity, 4)

    score = min(score, 100)

    if score >= 70:
        level = "Critical"
    elif score >= 45:
        level = "High"
    elif score >= 20:
        level = "Medium"
    else:
        level = "Low"

    return score, level


def assess_device_risk(open_ports):
    findings = []

    for item in open_ports:
        port = item["port"]

        if port in PORT_RISK:
            severity, explanation = PORT_RISK[port]

            findings.append({
                "severity": severity,
                "category": "Exposed Service",
                "description": (
                    f"TCP/{port} ({item['service']}): "
                    f"{explanation}"
                )
            })

    score, level = assess_risk(findings)

    return {
        "risk_score": score,
        "risk_level": level,
        "findings": findings
    }


def service_name(port):
    return COMMON_PORTS.get(
        safe_int(port),
        "Unknown"
    )


def add_finding(
    findings,
    severity,
    category,
    description
):
    findings.append({
        "severity": severity,
        "category": category,
        "description": description
    })


# ============================================================
# NETWORK TOPOLOGY
# ============================================================

class NetworkTopologyWidget(QWidget):

    def __init__(self, parent=None):
        super().__init__(parent)

        self.devices = []

        self.setMinimumHeight(280)
        self.setMaximumHeight(360)

    def set_devices(self, devices):
        self.devices = devices or []
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)

        painter.setRenderHint(
            QPainter.RenderHint.Antialiasing
        )

        painter.fillRect(
            self.rect(),
            QColor("#10121c")
        )

        width = self.width()
        height = self.height()

        center = QPointF(
            width / 2,
            height / 2
        )

        painter.setPen(
            QPen(QColor("#383b55"), 1)
        )

        painter.setBrush(
            QBrush(QColor("#22253a"))
        )

        painter.drawEllipse(
            center,
            38,
            38
        )

        painter.setPen(QColor("#ffffff"))

        painter.setFont(
            QFont("Arial", 9, QFont.Weight.Bold)
        )

        painter.drawText(
            int(center.x() - 29),
            int(center.y() + 5),
            "NETWORK"
        )

        if not self.devices:
            painter.setPen(QColor("#9297ad"))

            painter.drawText(
                self.rect(),
                Qt.AlignmentFlag.AlignCenter,
                "Run an authorized scan to visualize devices."
            )

            painter.end()
            return

        display_devices = self.devices[:12]
        count = len(display_devices)

        radius_x = min(width * 0.36, 320)
        radius_y = min(height * 0.36, 110)

        for index, device in enumerate(display_devices):

            angle = (
                2 * math.pi * index / count
            ) - math.pi / 2

            x = (
                center.x()
                + radius_x * math.cos(angle)
            )

            y = (
                center.y()
                + radius_y * math.sin(angle)
            )

            position = QPointF(x, y)

            level = device.get(
                "risk_level",
                "Low"
            )

            colors = {
                "Critical": QColor("#ff4d6d"),
                "High": QColor("#ff784f"),
                "Medium": QColor("#e8b44f"),
                "Low": QColor("#46c89b")
            }

            node_color = colors.get(
                level,
                QColor("#46c89b")
            )

            painter.setPen(
                QPen(QColor("#555a77"), 1)
            )

            painter.drawLine(
                center,
                position
            )

            painter.setPen(
                QPen(node_color, 2)
            )

            painter.setBrush(
                QBrush(QColor("#202438"))
            )

            painter.drawEllipse(
                position,
                22,
                22
            )

            painter.setPen(QColor("#ffffff"))

            painter.setFont(
                QFont("Arial", 8, QFont.Weight.Bold)
            )

            painter.drawText(
                int(x - 17),
                int(y + 4),
                "HOST"
            )

            painter.setPen(QColor("#d9dcef"))

            painter.setFont(
                QFont("Arial", 8)
            )

            painter.drawText(
                int(x - 48),
                int(y + 38),
                device.get("host", "")
            )

            painter.setPen(node_color)

            painter.drawText(
                int(x - 48),
                int(y + 52),
                level.upper()
            )

        if len(self.devices) > 12:
            painter.setPen(QColor("#9297ad"))

            painter.drawText(
                12,
                height - 12,
                f"Showing 12 of {len(self.devices)} devices"
            )

        painter.end()


# ============================================================
# PCAP HELPERS
# ============================================================

def decode_dns_name(data, offset):
    """
    Safely decode a DNS name with compression pointers.
    Returns (name, new_offset).
    """

    labels = []
    position = offset
    end_offset = None
    visited = set()

    while position < len(data):

        length = data[position]

        if length == 0:
            position += 1

            if end_offset is None:
                end_offset = position

            break

        if (length & 0xC0) == 0xC0:

            if position + 1 >= len(data):
                break

            pointer = (
                ((length & 0x3F) << 8)
                | data[position + 1]
            )

            if pointer in visited:
                break

            visited.add(pointer)

            if end_offset is None:
                end_offset = position + 2

            position = pointer
            continue

        if length & 0xC0:
            break

        position += 1

        if position + length > len(data):
            break

        label = data[
            position:position + length
        ]

        labels.append(
            label.decode(
                "ascii",
                errors="replace"
            )
        )

        position += length

    return ".".join(labels), (
        end_offset if end_offset is not None else position
    )


def inspect_dns_payload(payload):
    if len(payload) < 12:
        return None

    try:
        transaction_id, flags, questions, answers, _, _ = (
            struct.unpack("!HHHHHH", payload[:12])
        )

        if questions == 0:
            return None

        name, offset = decode_dns_name(
            payload,
            12
        )

        if offset + 4 > len(payload):
            return None

        query_type, query_class = struct.unpack(
            "!HH",
            payload[offset:offset + 4]
        )

        types = {
            1: "A",
            28: "AAAA",
            5: "CNAME",
            15: "MX",
            16: "TXT",
            33: "SRV"
        }

        return {
            "transaction_id": transaction_id,
            "response": bool(flags & 0x8000),
            "query_name": name,
            "query_type": types.get(
                query_type,
                str(query_type)
            ),
            "query_class": query_class,
            "questions": questions,
            "answers": answers
        }

    except (ValueError, struct.error):
        return None


# ============================================================
# OFFLINE PCAP ANALYSIS
# ============================================================

def inspect_pcap(file_path):

    protocols = Counter()
    ports = Counter()
    endpoints = Counter()
    conversations = Counter()
    tcp_flags = Counter()
    dns_queries = Counter()
    packet_sizes = Counter()

    suspicious = []

    packet_count = 0
    syn_count = 0
    ack_count = 0
    rst_count = 0
    fin_count = 0
    udp_count = 0
    tcp_count = 0
    ipv4_count = 0
    fragmented_count = 0
    dns_count = 0
    mavlink_port_count = 0

    total_bytes = 0
    maximum_packet_size = 0

    with open(file_path, "rb") as file:

        header = file.read(24)

        if len(header) != 24:
            raise ValueError("Invalid PCAP header.")

        magic = header[:4]

        formats = {
            b"\xd4\xc3\xb2\xa1": "<",
            b"\xa1\xb2\xc3\xd4": ">",
            b"\x4d\x3c\xb2\xa1": "<",
            b"\xa1\xb2\x3c\x4d": ">"
        }

        if magic not in formats:
            raise ValueError(
                "Unsupported capture format. "
                "Classic Ethernet PCAP is required. "
                "PCAPNG is not supported by this parser."
            )

        endian = formats[magic]

        link_type = struct.unpack(
            endian + "I",
            header[20:24]
        )[0]

        if link_type != 1:
            raise ValueError(
                "Only Ethernet PCAP captures are supported."
            )

        while True:

            packet_header = file.read(16)

            if not packet_header:
                break

            if len(packet_header) != 16:
                break

            _, _, captured_length, original_length = (
                struct.unpack(
                    endian + "IIII",
                    packet_header
                )
            )

            if captured_length > 10_000_000:
                raise ValueError(
                    "Unusually large PCAP packet."
                )

            packet = file.read(captured_length)

            if len(packet) != captured_length:
                break

            packet_count += 1

            total_bytes += captured_length

            maximum_packet_size = max(
                maximum_packet_size,
                captured_length
            )

            packet_sizes[
                min(captured_length // 100, 100)
            ] += 1

            if len(packet) < 14:
                continue

            ether_type = struct.unpack(
                "!H",
                packet[12:14]
            )[0]

            ip_start = 14

            # VLAN support
            while ether_type in (0x8100, 0x88A8):

                if len(packet) < ip_start + 4:
                    break

                ether_type = struct.unpack(
                    "!H",
                    packet[ip_start + 2:ip_start + 4]
                )[0]

                ip_start += 4

            if ether_type != 0x0800:
                protocols["Non-IPv4"] += 1
                continue

            if len(packet) < ip_start + 20:
                continue

            version_ihl = packet[ip_start]

            version = version_ihl >> 4
            ihl = (version_ihl & 0x0F) * 4

            if version != 4 or ihl < 20:
                continue

            if len(packet) < ip_start + ihl:
                continue

            ipv4_count += 1

            protocol = packet[ip_start + 9]

            source = socket.inet_ntoa(
                packet[ip_start + 12:ip_start + 16]
            )

            destination = socket.inet_ntoa(
                packet[ip_start + 16:ip_start + 20]
            )

            endpoints[source] += 1
            endpoints[destination] += 1

            fragment_field = struct.unpack(
                "!H",
                packet[ip_start + 6:ip_start + 8]
            )[0]

            if fragment_field & 0x3FFF:
                fragmented_count += 1

            if fragment_field & 0x1FFF:
                continue

            transport_start = ip_start + ihl

            source_port = None
            destination_port = None

            if protocol == 6:

                protocols["TCP"] += 1
                tcp_count += 1

                if len(packet) < transport_start + 20:
                    continue

                source_port, destination_port = (
                    struct.unpack(
                        "!HH",
                        packet[
                            transport_start:
                            transport_start + 4
                        ]
                    )
                )

                flags = packet[
                    transport_start + 13
                ]

                names = []

                if flags & 0x02:
                    names.append("SYN")
                    syn_count += 1

                if flags & 0x10:
                    names.append("ACK")
                    ack_count += 1

                if flags & 0x04:
                    names.append("RST")
                    rst_count += 1

                if flags & 0x01:
                    names.append("FIN")
                    fin_count += 1

                if flags & 0x08:
                    names.append("PSH")

                if flags & 0x20:
                    names.append("URG")

                label = "+".join(names) or "NONE"
                tcp_flags[label] += 1

                tcp_header_length = (
                    (packet[transport_start + 12] >> 4) * 4
                )

                if tcp_header_length < 20:
                    continue

                payload_start = (
                    transport_start + tcp_header_length
                )

            elif protocol == 17:

                protocols["UDP"] += 1
                udp_count += 1

                if len(packet) < transport_start + 8:
                    continue

                source_port, destination_port = (
                    struct.unpack(
                        "!HH",
                        packet[
                            transport_start:
                            transport_start + 4
                        ]
                    )
                )

                payload_start = transport_start + 8

                if (
                    source_port in (53, 5353)
                    or destination_port in (53, 5353)
                ):

                    dns_count += 1

                    dns = inspect_dns_payload(
                        packet[payload_start:]
                    )

                    if dns:
                        dns_queries[
                            dns["query_name"] or "(root)"
                        ] += 1

                if (
                    source_port in (14550, 14551)
                    or destination_port in (14550, 14551)
                ):
                    mavlink_port_count += 1

            elif protocol == 1:

                protocols["ICMP"] += 1
                continue

            else:

                protocols["Other"] += 1
                continue

            ports[source_port] += 1
            ports[destination_port] += 1

            if (
                source_port in (14550, 14551, 5760)
                or destination_port in (14550, 14551, 5760)
            ):
                mavlink_port_count += 1

            conversation_key = (
                f"{source}:{source_port} -> "
                f"{destination}:{destination_port}"
            )

            conversations[conversation_key] += 1

    if packet_count == 0:
        add_finding(
            suspicious,
            "Low",
            "Capture",
            "The capture contains no readable packets."
        )

    if syn_count > 100:
        add_finding(
            suspicious,
            "Medium",
            "TCP Behaviour",
            (
                f"{syn_count} TCP SYN packets were observed. "
                "Review connection patterns and destination distribution."
            )
        )

    if rst_count > 100:
        add_finding(
            suspicious,
            "Low",
            "TCP Behaviour",
            (
                f"{rst_count} TCP reset flags were observed. "
                "Review repeated connection failures."
            )
        )

    if fragmented_count > 100:
        add_finding(
            suspicious,
            "Low",
            "IP Fragmentation",
            (
                f"{fragmented_count} fragmented IPv4 packets "
                "were observed."
            )
        )

    for port in RISKY_PORTS:

        if ports[port]:
            add_finding(
                suspicious,
                "Medium",
                "Service Exposure",
                (
                    f"Traffic involving potentially sensitive "
                    f"port {port} ({service_name(port)}) was observed."
                )
            )

    if mavlink_port_count:
        add_finding(
            suspicious,
            "Informational",
            "Drone Communication",
            (
                f"{mavlink_port_count} packet observations involved "
                "common MAVLink ports. This does not confirm that "
                "the payload contains valid MAVLink messages."
            )
        )

    traffic_summary = {
        "total_packets": packet_count,
        "ipv4_packets": ipv4_count,
        "tcp_packets": tcp_count,
        "udp_packets": udp_count,
        "icmp_packets": protocols.get("ICMP", 0),
        "total_bytes": total_bytes,
        "maximum_packet_size": maximum_packet_size,
        "tcp_syn": syn_count,
        "tcp_ack": ack_count,
        "tcp_rst": rst_count,
        "tcp_fin": fin_count,
        "fragmented_packets": fragmented_count,
        "dns_observations": dns_count,
        "mavlink_port_observations": mavlink_port_count,
        "unique_endpoints": len(endpoints),
        "unique_conversations": len(conversations)
    }

    return {
        "analysis_type": "PCAP",
        "packet_count": packet_count,
        "protocols": dict(protocols),
        "ports": dict(ports.most_common(30)),
        "endpoints": dict(endpoints.most_common(30)),
        "conversations": dict(
            conversations.most_common(30)
        ),
        "tcp_flags": dict(tcp_flags),
        "dns_queries": dict(
            dns_queries.most_common(50)
        ),
        "traffic_summary": traffic_summary,
        "syn_count": syn_count,
        "findings": suspicious
    }


# ============================================================
# OFFLINE MAVLINK ANALYSIS
# ============================================================

def inspect_mavlink(file_path):

    try:
        from pymavlink import mavutil

    except ImportError:
        raise RuntimeError(
            "MAVLink parser is not installed.\n\n"
            "Install it using:\n"
            "pip install pymavlink"
        )

    connection = mavutil.mavlink_connection(
        str(file_path),
        robust_parsing=True
    )

    message_counts = Counter()
    system_ids = Counter()
    component_ids = Counter()
    sequence_gaps = Counter()

    findings = []

    total = 0
    bad_data_count = 0
    command_count = 0
    heartbeat_count = 0

    previous_sequences = {}

    while total < 500000:

        message = connection.recv_match(
            blocking=False
        )

        if message is None:
            break

        message_type = message.get_type()

        if message_type == "BAD_DATA":
            bad_data_count += 1
            continue

        total += 1

        message_counts[message_type] += 1

        system_id = message.get_srcSystem()
        component_id = message.get_srcComponent()

        system_ids[system_id] += 1
        component_ids[component_id] += 1

        if message_type == "HEARTBEAT":
            heartbeat_count += 1

        if message_type in (
            "COMMAND_LONG",
            "COMMAND_INT"
        ):
            command_count += 1

        try:
            sequence = message.get_seq()

            source_key = (
                system_id,
                component_id
            )

            previous = previous_sequences.get(
                source_key
            )

            if previous is not None:

                difference = (
                    sequence - previous
                ) % 256

                if 1 < difference < 128:
                    sequence_gaps[source_key] += (
                        difference - 1
                    )

            previous_sequences[source_key] = sequence

        except (AttributeError, TypeError):
            pass

    if total == 0:
        add_finding(
            findings,
            "Low",
            "MAVLink",
            "No valid MAVLink messages were decoded."
        )

    if len(system_ids) > 1:
        add_finding(
            findings,
            "Medium",
            "MAVLink Identity",
            (
                "Multiple MAVLink system IDs were observed. "
                "Verify that all source systems are expected."
            )
        )

    if len(component_ids) > 3:
        add_finding(
            findings,
            "Low",
            "MAVLink Identity",
            (
                f"{len(component_ids)} component IDs were observed. "
                "Review the expected vehicle and component configuration."
            )
        )

    if command_count > 100:
        add_finding(
            findings,
            "Medium",
            "MAVLink Commands",
            (
                f"{command_count} command messages were observed. "
                "Review the command timeline and expected activity."
            )
        )

    total_sequence_gaps = sum(
        sequence_gaps.values()
    )

    if total_sequence_gaps > 0:
        add_finding(
            findings,
            "Low",
            "MAVLink Sequence",
            (
                f"{total_sequence_gaps} possible sequence gaps "
                "were observed. Packet loss, capture loss, or "
                "reordering may explain these gaps."
            )
        )

    if bad_data_count:
        add_finding(
            findings,
            "Low",
            "MAVLink Parsing",
            (
                f"{bad_data_count} unrecognized or malformed "
                "data segments were encountered."
            )
        )

    return {
        "analysis_type": "MAVLink",
        "message_count": total,
        "message_types": dict(
            message_counts.most_common(50)
        ),
        "system_ids": dict(system_ids),
        "component_ids": dict(component_ids),
        "sequence_gaps": {
            f"{system}:{component}": count
            for (system, component), count
            in sequence_gaps.items()
        },
        "bad_data_count": bad_data_count,
        "command_count": command_count,
        "heartbeat_count": heartbeat_count,
        "traffic_summary": {
            "total_messages": total,
            "unique_systems": len(system_ids),
            "unique_components": len(component_ids),
            "heartbeat_messages": heartbeat_count,
            "command_messages": command_count,
            "sequence_gaps": total_sequence_gaps,
            "bad_data_segments": bad_data_count
        },
        "findings": findings
    }


# ============================================================
# AUTHORIZED NETWORK SCAN WORKER
# ============================================================

class NetworkScanWorker(QThread):

    progress = Signal(int)
    completed = Signal(dict)
    failed = Signal(str)

    def __init__(self, network):
        super().__init__()

        self.network = network

        self.cancel_requested = threading.Event()

    def cancel(self):
        self.cancel_requested.set()

    @staticmethod
    def check_port(host, port, service):

        try:
            with socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            ) as sock:

                sock.settimeout(0.45)

                result = sock.connect_ex(
                    (host, port)
                )

                if result == 0:
                    return {
                        "host": host,
                        "port": port,
                        "service": service
                    }

        except OSError:
            pass

        return None

    def run(self):

        try:
            network = ipaddress.ip_network(
                self.network,
                strict=False
            )

            if network.version != 4:
                raise ValueError(
                    "Only IPv4 networks are supported."
                )

            if network.num_addresses > 256:
                raise ValueError(
                    "Network exceeds the /24 scan limit."
                )

            hosts = list(network.hosts())

            if not hosts:
                hosts = [network.network_address]

            jobs = [
                (str(host), port, service)
                for host in hosts
                for port, service in COMMON_PORTS.items()
            ]

            total = len(jobs)
            completed_count = 0

            results_by_host = {}

            with ThreadPoolExecutor(
                max_workers=32
            ) as executor:

                futures = {
                    executor.submit(
                        self.check_port,
                        host,
                        port,
                        service
                    )
                    for host, port, service in jobs
                }

                for future in as_completed(futures):

                    if self.cancel_requested.is_set():

                        for item in futures:
                            item.cancel()

                        break

                    try:
                        result = future.result()

                        if result:

                            host = result["host"]

                            results_by_host.setdefault(
                                host,
                                []
                            ).append({
                                "port": result["port"],
                                "service": result["service"]
                            })

                    except Exception:
                        pass

                    completed_count += 1

                    if total:
                        self.progress.emit(
                            int(
                                completed_count
                                * 100 / total
                            )
                        )

            if self.cancel_requested.is_set():

                self.completed.emit({
                    "cancelled": True,
                    "network": str(network)
                })

                return

            hosts_result = []
            all_findings = []

            for host, open_ports in sorted(
                results_by_host.items(),
                key=lambda item: ipaddress.ip_address(
                    item[0]
                )
            ):

                device_assessment = assess_device_risk(
                    open_ports
                )

                device = {
                    "host": host,
                    "ports": sorted(
                        open_ports,
                        key=lambda item: item["port"]
                    ),
                    "risk_score": device_assessment[
                        "risk_score"
                    ],
                    "risk_level": device_assessment[
                        "risk_level"
                    ],
                    "device_type": self.classify_device(
                        open_ports
                    )
                }

                hosts_result.append(device)

                for finding in device_assessment["findings"]:

                    all_findings.append({
                        **finding,
                        "description": (
                            f"{host}: "
                            f"{finding['description']}"
                        )
                    })

            if not hosts_result:

                add_finding(
                    all_findings,
                    "Low",
                    "Network Inventory",
                    (
                        "No open services were detected on the "
                        "selected common TCP ports. This does not "
                        "prove that devices are absent."
                    )
                )

            self.completed.emit({
                "cancelled": False,
                "hosts": hosts_result,
                "findings": all_findings,
                "ports_checked": list(COMMON_PORTS.keys()),
                "host_count": len(hosts_result),
                "network": str(network),
                "traffic_summary": {
                    "total_hosts_checked": len(hosts),
                    "devices_with_open_services": len(
                        hosts_result
                    ),
                    "ports_checked_per_host": len(
                        COMMON_PORTS
                    ),
                    "total_port_checks": total
                }
            })

        except Exception as error:
            self.failed.emit(str(error))

    @staticmethod
    def classify_device(open_ports):

        ports = {
            item["port"]
            for item in open_ports
        }

        if ports.intersection({
            14550, 14551, 5760
        }):
            return "Possible Drone / MAVLink"

        if ports.intersection({
            554, 80, 443
        }):
            return "Possible Camera / Web Device"

        if ports.intersection({
            1883, 8883
        }):
            return "Possible IoT / MQTT Device"

        if 502 in ports:
            return "Possible Industrial Controller"

        if ports.intersection({
            21, 22, 23
        }):
            return "Remote Access Service"

        return "Unclassified Device"


# ============================================================
# MAIN NETWORK SECURITY PAGE
# ============================================================

class NetworkSecurityPage(QWidget):

    def __init__(self, db):

        super().__init__()

        self.db = db

        self.worker = None
        self.last_result = None

        self.initialize_database()
        self.build_ui()
        self.refresh_history()

    # ========================================================
    # DATABASE
    # ========================================================

    def initialize_database(self):

        with self.db.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT,
                    target TEXT,
                    risk_score INTEGER,
                    risk_level TEXT,
                    result_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    severity TEXT,
                    category TEXT,
                    description TEXT,
                    FOREIGN KEY(scan_id)
                        REFERENCES network_scans(id)
                        ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_network_findings_scan
                ON network_findings(scan_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_network_scans_created
                ON network_scans(created_at)
            """)

    # ========================================================
    # USER INTERFACE
    # ========================================================

    def build_ui(self):

        root = QVBoxLayout(self)

        root.setContentsMargins(
            24, 22, 24, 28
        )

        root.setSpacing(15)

        title = QLabel(
            "Advanced Network Intelligence Center"
        )

        title.setObjectName("PageTitle")

        subtitle = QLabel(
            "Drone communication security, device discovery, "
            "traffic intelligence and protocol forensics."
        )

        subtitle.setObjectName("Subtitle")
        subtitle.setWordWrap(True)

        root.addWidget(title)
        root.addWidget(subtitle)

        self.build_scan_section(root)
        self.build_offline_section(root)
        self.build_metrics(root)
        self.build_topology(root)
        self.build_device_table(root)
        self.build_results_section(root)
        self.build_traffic_section(root)
        self.build_findings_section(root)
        self.build_footer(root)
        self.build_history_section(root)

    # ========================================================
    # SCAN SECTION
    # ========================================================

    def build_scan_section(self, root):

        frame = QFrame()
        frame.setObjectName("ContentCard")

        layout = QVBoxLayout(frame)
        layout.setSpacing(10)

        heading = QLabel(
            "AUTHORIZED NETWORK DISCOVERY"
        )

        heading.setObjectName("SectionTitle")

        layout.addWidget(heading)

        description = QLabel(
            "Identify responding devices and common TCP services "
            "on a network you own or are authorized to assess."
        )

        description.setObjectName("Subtitle")
        description.setWordWrap(True)

        layout.addWidget(description)

        input_row = QHBoxLayout()

        self.target_input = QLineEdit()

        self.target_input.setPlaceholderText(
            "Example: 192.168.1.0/24 or 192.168.1.10"
        )

        self.authorization = QCheckBox(
            "I confirm that I own or have permission to scan this network."
        )

        input_row.addWidget(
            self.target_input,
            2
        )

        input_row.addWidget(
            self.authorization,
            3
        )

        layout.addLayout(input_row)

        button_row = QHBoxLayout()

        self.scan_button = QPushButton(
            "START AUTHORIZED SCAN"
        )

        self.scan_button.setObjectName(
            "PrimaryButton"
        )

        self.scan_button.clicked.connect(
            self.start_scan
        )

        self.cancel_button = QPushButton(
            "CANCEL SCAN"
        )

        self.cancel_button.setObjectName(
            "SecondaryButton"
        )

        self.cancel_button.setEnabled(False)

        self.cancel_button.clicked.connect(
            self.cancel_scan
        )

        button_row.addWidget(self.scan_button)
        button_row.addWidget(self.cancel_button)
        button_row.addStretch()

        layout.addLayout(button_row)

        self.progress = QProgressBar()
        self.progress.setValue(0)

        layout.addWidget(self.progress)

        root.addWidget(frame)

    # ========================================================
    # OFFLINE ANALYSIS
    # ========================================================

    def build_offline_section(self, root):

        frame = QFrame()
        frame.setObjectName("ContentCard")

        layout = QVBoxLayout(frame)

        heading = QLabel(
            "OFFLINE PROTOCOL FORENSICS"
        )

        heading.setObjectName("SectionTitle")

        layout.addWidget(heading)

        description = QLabel(
            "Inspect packet captures and MAVLink logs without "
            "transmitting traffic to external systems."
        )

        description.setObjectName("Subtitle")
        description.setWordWrap(True)

        layout.addWidget(description)

        buttons = QHBoxLayout()

        pcap_button = QPushButton(
            "ANALYZE PCAP FILE"
        )

        pcap_button.setObjectName(
            "SecondaryButton"
        )

        pcap_button.clicked.connect(
            lambda: self.analyze_file("pcap")
        )

        mavlink_button = QPushButton(
            "ANALYZE MAVLINK LOG"
        )

        mavlink_button.setObjectName(
            "SecondaryButton"
        )

        mavlink_button.clicked.connect(
            lambda: self.analyze_file("mavlink")
        )

        buttons.addWidget(pcap_button)
        buttons.addWidget(mavlink_button)
        buttons.addStretch()

        layout.addLayout(buttons)

        root.addWidget(frame)

    # ========================================================
    # METRICS
    # ========================================================

    def build_metrics(self, root):

        metrics = QGridLayout()
        metrics.setSpacing(10)

        self.host_metric = self.add_metric(
            metrics, 0, 0, "Discovered devices"
        )

        self.finding_metric = self.add_metric(
            metrics, 0, 1, "Security indicators"
        )

        self.risk_metric = self.add_metric(
            metrics, 0, 2, "Risk score"
        )

        self.level_metric = self.add_metric(
            metrics, 0, 3, "Risk level"
        )

        self.packet_metric = self.add_metric(
            metrics, 1, 0, "Packets / Messages"
        )

        self.endpoint_metric = self.add_metric(
            metrics, 1, 1, "Unique endpoints"
        )

        self.activity_metric = self.add_metric(
            metrics, 1, 2, "TCP SYN / Commands"
        )

        root.addLayout(metrics)

    def add_metric(self, layout, row, column, title):

        card = QFrame()
        card.setObjectName("MetricCard")

        box = QVBoxLayout(card)

        heading = QLabel(title.upper())
        heading.setObjectName("MetricTitle")

        value = QLabel("--")
        value.setObjectName("MetricValue")

        box.addWidget(heading)
        box.addWidget(value)

        layout.addWidget(
            card,
            row,
            column
        )

        return value

    # ========================================================
    # TOPOLOGY
    # ========================================================

    def build_topology(self, root):

        heading = QLabel(
            "NETWORK TOPOLOGY"
        )

        heading.setObjectName("SectionTitle")

        root.addWidget(heading)

        frame = QFrame()
        frame.setObjectName("ContentCard")

        layout = QVBoxLayout(frame)

        self.topology = NetworkTopologyWidget()

        layout.addWidget(self.topology)

        root.addWidget(frame)

    # ========================================================
    # DEVICE INVENTORY
    # ========================================================

    def build_device_table(self, root):

        heading = QLabel(
            "DISCOVERED DEVICE INVENTORY"
        )

        heading.setObjectName("SectionTitle")

        root.addWidget(heading)

        self.device_table = QTableWidget(0, 5)

        self.device_table.setHorizontalHeaderLabels([
            "IP Address",
            "Device Classification",
            "Open TCP Ports",
            "Device Risk",
            "Risk Score"
        ])

        self.configure_table(
            self.device_table
        )

        self.device_table.setMinimumHeight(200)

        root.addWidget(self.device_table)

    # ========================================================
    # SERVICE RESULTS
    # ========================================================

    def build_results_section(self, root):

        heading = QLabel(
            "SERVICE & PROTOCOL INTELLIGENCE"
        )

        heading.setObjectName("SectionTitle")

        root.addWidget(heading)

        self.results_table = QTableWidget(0, 4)

        self.results_table.setHorizontalHeaderLabels([
            "Host / Source",
            "Port / Category",
            "Service / Severity",
            "Details"
        ])

        self.configure_table(
            self.results_table
        )

        self.results_table.setMinimumHeight(200)

        root.addWidget(self.results_table)

    # ========================================================
    # TRAFFIC INTELLIGENCE
    # ========================================================

    def build_traffic_section(self, root):

        heading = QLabel(
            "TRAFFIC & COMMUNICATION INTELLIGENCE"
        )

        heading.setObjectName("SectionTitle")

        root.addWidget(heading)

        self.traffic_table = QTableWidget(0, 3)

        self.traffic_table.setHorizontalHeaderLabels([
            "Indicator",
            "Observed Value",
            "Interpretation"
        ])

        self.configure_table(
            self.traffic_table
        )

        self.traffic_table.setMinimumHeight(180)

        root.addWidget(self.traffic_table)

    # ========================================================
    # FINDINGS
    # ========================================================

    def build_findings_section(self, root):

        heading = QLabel(
            "SECURITY FINDINGS"
        )

        heading.setObjectName("SectionTitle")

        root.addWidget(heading)

        self.findings_table = QTableWidget(0, 3)

        self.findings_table.setHorizontalHeaderLabels([
            "Severity",
            "Category",
            "Description"
        ])

        self.configure_table(
            self.findings_table
        )

        self.findings_table.setMinimumHeight(180)

        root.addWidget(self.findings_table)

    # ========================================================
    # FOOTER
    # ========================================================

    def build_footer(self, root):

        self.status_label = QLabel(
            "Ready. Network discovery requires explicit authorization."
        )

        self.status_label.setObjectName("Subtitle")
        self.status_label.setWordWrap(True)

        root.addWidget(self.status_label)

        footer = QHBoxLayout()

        json_button = QPushButton(
            "EXPORT JSON"
        )

        json_button.setObjectName(
            "SecondaryButton"
        )

        json_button.clicked.connect(
            lambda: self.export_report("json")
        )

        csv_button = QPushButton(
            "EXPORT CSV"
        )

        csv_button.setObjectName(
            "SecondaryButton"
        )

        csv_button.clicked.connect(
            lambda: self.export_report("csv")
        )

        refresh_button = QPushButton(
            "REFRESH HISTORY"
        )

        refresh_button.setObjectName(
            "SecondaryButton"
        )

        refresh_button.clicked.connect(
            self.refresh_history
        )

        footer.addWidget(json_button)
        footer.addWidget(csv_button)
        footer.addWidget(refresh_button)
        footer.addStretch()

        root.addLayout(footer)

    # ========================================================
    # HISTORY
    # ========================================================

    def build_history_section(self, root):

        heading = QLabel(
            "RECENT SECURITY INVESTIGATIONS"
        )

        heading.setObjectName("SectionTitle")

        root.addWidget(heading)

        description = QLabel(
            "Double-click a previous investigation to reopen its results."
        )

        description.setObjectName("Subtitle")

        root.addWidget(description)

        self.history_table = QTableWidget(0, 5)

        self.history_table.setHorizontalHeaderLabels([
            "ID",
            "Type",
            "Target / File",
            "Risk",
            "Created"
        ])

        self.configure_table(
            self.history_table
        )

        self.history_table.setMinimumHeight(200)

        self.history_table.cellDoubleClicked.connect(
            self.load_history_record
        )

        root.addWidget(self.history_table)

    # ========================================================
    # TABLE CONFIGURATION
    # ========================================================

    @staticmethod
    def configure_table(table):

        table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        table.setAlternatingRowColors(True)

        table.setWordWrap(True)

        table.verticalHeader().setVisible(False)

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

    # ========================================================
    # AUTHORIZED SCAN
    # ========================================================

    def start_scan(self):

        if self.worker and self.worker.isRunning():
            return

        if not self.authorization.isChecked():

            QMessageBox.warning(
                self,
                "Authorization Required",
                "Confirm that you own or are authorized to "
                "scan the selected network."
            )

            return

        target = self.target_input.text().strip()

        if not target:

            QMessageBox.warning(
                self,
                "Target Required",
                "Enter an IPv4 address or network."
            )

            return

        try:

            network = ipaddress.ip_network(
                target,
                strict=False
            )

            if network.version != 4:
                raise ValueError(
                    "Only IPv4 is supported."
                )

            if network.num_addresses > 256:
                raise ValueError(
                    "The maximum allowed network size is /24."
                )

        except ValueError as error:

            QMessageBox.warning(
                self,
                "Invalid Target",
                str(error)
            )

            return

        self.scan_button.setEnabled(False)
        self.cancel_button.setEnabled(True)

        self.progress.setValue(0)

        self.status_label.setText(
            f"Scanning authorized target: {network}"
        )

        self.worker = NetworkScanWorker(
            str(network)
        )

        self.worker.progress.connect(
            self.progress.setValue
        )

        self.worker.completed.connect(
            self.scan_completed
        )

        self.worker.failed.connect(
            self.scan_failed
        )

        self.worker.start()

    def cancel_scan(self):

        if self.worker and self.worker.isRunning():

            self.worker.cancel()

            self.cancel_button.setEnabled(False)

            self.status_label.setText(
                "Cancellation requested. "
                "Waiting for active checks to finish..."
            )

    def scan_completed(self, result):

        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)

        if result.get("cancelled"):

            self.status_label.setText(
                "Scan cancelled. Partial results were not saved."
            )

            return

        target = result.get(
            "network",
            self.target_input.text().strip()
        )

        result["target"] = target

        result["created_at"] = datetime.now().isoformat(
            timespec="seconds"
        )

        result["analysis_type"] = "NETWORK"

        result["host_count"] = len(
            result.get("hosts", [])
        )

        self.save_result(
            "NETWORK",
            target,
            result
        )

        self.display_result(result)

        self.status_label.setText(
            f"Scan completed. "
            f"{result['host_count']} device(s) reported "
            f"open services."
        )

        self.refresh_history()

    def scan_failed(self, message):

        self.scan_button.setEnabled(True)
        self.cancel_button.setEnabled(False)

        self.status_label.setText(
            "Network scan failed."
        )

        QMessageBox.critical(
            self,
            "Network Scan Error",
            message
        )

    # ========================================================
    # OFFLINE FILE ANALYSIS
    # ========================================================

    def analyze_file(self, analysis_type):

        if analysis_type == "pcap":

            filters = (
                "PCAP Files (*.pcap *.cap)"
            )

        else:

            filters = (
                "MAVLink Logs (*.tlog *.bin *.log)"
            )

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Offline Capture",
            "",
            filters
        )

        if not file_path:
            return

        try:

            if analysis_type == "pcap":
                result = inspect_pcap(file_path)

            else:
                result = inspect_mavlink(file_path)

            result["target"] = Path(
                file_path
            ).name

            result["file_path"] = str(
                file_path
            )

            result["created_at"] = datetime.now().isoformat(
                timespec="seconds"
            )

            self.save_result(
                result["analysis_type"],
                Path(file_path).name,
                result
            )

            self.display_result(result)

            self.status_label.setText(
                f"Offline {analysis_type.upper()} analysis completed."
            )

            self.refresh_history()

        except Exception as error:

            QMessageBox.critical(
                self,
                "Offline Analysis Error",
                str(error)
            )

    # ========================================================
    # SAVE RESULTS
    # ========================================================

    def save_result(self, scan_type, target, result):

        findings = result.get(
            "findings",
            []
        )

        score, level = assess_risk(
            findings
        )

        result["risk_score"] = score
        result["risk_level"] = level

        with self.db.connect() as conn:

            cursor = conn.execute("""
                INSERT INTO network_scans (
                    scan_type,
                    target,
                    risk_score,
                    risk_level,
                    result_json
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                scan_type,
                target,
                score,
                level,
                json.dumps(
                    result,
                    ensure_ascii=False
                )
            ))

            scan_id = cursor.lastrowid

            for finding in findings:

                conn.execute("""
                    INSERT INTO network_findings (
                        scan_id,
                        severity,
                        category,
                        description
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    scan_id,
                    finding.get(
                        "severity",
                        "Low"
                    ),
                    finding.get(
                        "category",
                        "General"
                    ),
                    finding.get(
                        "description",
                        ""
                    )
                ))

            conn.execute("""
                INSERT INTO audit_events (
                    action,
                    details
                )
                VALUES (?, ?)
            """, (
                "NETWORK_SECURITY_ANALYSIS",
                (
                    f"Scan ID: {scan_id} | "
                    f"Type: {scan_type} | "
                    f"Target: {target} | "
                    f"Risk: {level}"
                )
            ))

        result["scan_id"] = scan_id

        self.last_result = result

    # ========================================================
    # DISPLAY RESULTS
    # ========================================================

    def display_result(self, result):

        self.last_result = result

        findings = result.get(
            "findings",
            []
        )

        hosts = result.get(
            "hosts",
            []
        )

        score, level = assess_risk(
            findings
        )

        summary = result.get(
            "traffic_summary",
            {}
        )

        self.host_metric.setText(
            str(
                result.get(
                    "host_count",
                    len(hosts)
                )
            )
        )

        self.finding_metric.setText(
            str(len(findings))
        )

        self.risk_metric.setText(
            f"{score}/100"
        )

        self.level_metric.setText(
            level.upper()
        )

        self.packet_metric.setText(
            str(
                summary.get(
                    "total_packets",
                    summary.get(
                        "total_messages",
                        result.get(
                            "packet_count",
                            result.get("message_count", 0)
                        )
                    )
                )
            )
        )

        self.endpoint_metric.setText(
            str(
                summary.get(
                    "unique_endpoints",
                    summary.get(
                        "unique_systems",
                        len(result.get("endpoints", {}))
                    )
                )
            )
        )

        self.activity_metric.setText(
            str(
                summary.get(
                    "tcp_syn",
                    summary.get(
                        "command_messages",
                        result.get("syn_count", 0)
                    )
                )
            )
        )

        self.device_table.setRowCount(0)
        self.results_table.setRowCount(0)
        self.traffic_table.setRowCount(0)
        self.findings_table.setRowCount(0)

        self.topology.set_devices(hosts)

        # Device inventory
        for host in hosts:

            open_ports = host.get(
                "ports",
                []
            )

            port_text = ", ".join(
                str(item["port"])
                for item in open_ports
            )

            self.add_table_row(
                self.device_table,
                [
                    host.get("host", ""),
                    host.get(
                        "device_type",
                        "Unclassified"
                    ),
                    port_text or "None",
                    host.get("risk_level", "Low"),
                    f"{host.get('risk_score', 0)}/100"
                ]
            )

        # Network service results
        for host in hosts:

            for port in host.get("ports", []):

                self.add_table_row(
                    self.results_table,
                    [
                        host.get("host", ""),
                        str(port["port"]),
                        port["service"],
                        "TCP service detected"
                    ]
                )

        # PCAP protocol results
        for protocol, count in result.get(
            "protocols",
            {}
        ).items():

            self.add_table_row(
                self.results_table,
                [
                    "PCAP",
                    protocol,
                    str(count),
                    "Packets observed"
                ]
            )

        for port, count in result.get(
            "ports",
            {}
        ).items():

            self.add_table_row(
                self.results_table,
                [
                    "PCAP",
                    str(port),
                    service_name(port),
                    f"{count} port observations"
                ]
            )

        # MAVLink message results
        for message_type, count in result.get(
            "message_types",
            {}
        ).items():

            self.add_table_row(
                self.results_table,
                [
                    "MAVLink",
                    message_type,
                    str(count),
                    "Messages decoded"
                ]
            )

        # Traffic intelligence
        self.populate_traffic(
            result
        )

        # Findings
        for finding in findings:

            self.add_table_row(
                self.findings_table,
                [
                    finding.get(
                        "severity",
                        "Low"
                    ),
                    finding.get(
                        "category",
                        "General"
                    ),
                    finding.get(
                        "description",
                        ""
                    )
                ]
            )

        if (
            not hosts
            and not result.get("protocols")
            and not result.get("message_types")
        ):

            self.add_table_row(
                self.results_table,
                [
                    result.get(
                        "analysis_type",
                        "Analysis"
                    ),
                    "--",
                    "--",
                    "No detailed service or protocol records."
                ]
            )

    # ========================================================
    # TRAFFIC DISPLAY
    # ========================================================

    def populate_traffic(self, result):

        self.traffic_table.setRowCount(0)

        summary = result.get(
            "traffic_summary",
            {}
        )

        descriptions = {
            "total_hosts_checked": "Hosts included in discovery.",
            "devices_with_open_services": "Hosts reporting open scanned services.",
            "total_port_checks": "Total TCP service checks attempted.",
            "total_packets": "Packets read from the capture.",
            "ipv4_packets": "IPv4 packets successfully inspected.",
            "tcp_packets": "TCP packet count.",
            "udp_packets": "UDP packet count.",
            "icmp_packets": "ICMP packet count.",
            "total_bytes": "Captured bytes processed.",
            "tcp_syn": "TCP SYN flags observed.",
            "tcp_ack": "TCP ACK flags observed.",
            "tcp_rst": "TCP reset flags observed.",
            "tcp_fin": "TCP FIN flags observed.",
            "fragmented_packets": "Fragmented IPv4 packets observed.",
            "dns_observations": "DNS packet observations.",
            "mavlink_port_observations": "Packets involving common MAVLink ports; not payload validation.",
            "unique_endpoints": "Distinct IPv4 addresses observed.",
            "unique_conversations": "Distinct source/destination transport pairs.",
            "total_messages": "Valid MAVLink messages decoded.",
            "unique_systems": "Distinct MAVLink source system IDs.",
            "unique_components": "Distinct MAVLink component IDs.",
            "heartbeat_messages": "HEARTBEAT messages decoded.",
            "command_messages": "COMMAND_LONG and COMMAND_INT messages.",
            "sequence_gaps": "Possible message sequence gaps.",
            "bad_data_segments": "Unrecognized or malformed data segments."
        }

        for key, value in summary.items():

            self.add_table_row(
                self.traffic_table,
                [
                    key.replace("_", " ").title(),
                    value,
                    descriptions.get(
                        key,
                        "Observed during offline analysis."
                    )
                ]
            )

        # TCP flags
        for flag, count in result.get(
            "tcp_flags",
            {}
        ).items():

            self.add_table_row(
                self.traffic_table,
                [
                    "TCP Flag: " + flag,
                    count,
                    "TCP flag combination observed."
                ]
            )

        # DNS
        for name, count in result.get(
            "dns_queries",
            {}
        ).items():

            self.add_table_row(
                self.traffic_table,
                [
                    "DNS Name",
                    name,
                    f"{count} observation(s)"
                ]
            )

        # Top conversations
        for conversation, count in result.get(
            "conversations",
            {}
        ).items():

            self.add_table_row(
                self.traffic_table,
                [
                    "Conversation",
                    conversation,
                    f"{count} packet(s)"
                ]
            )

    # ========================================================
    # TABLE ROW HELPER
    # ========================================================

    @staticmethod
    def add_table_row(table, values):

        row = table.rowCount()

        table.insertRow(row)

        for column, value in enumerate(values):

            item = QTableWidgetItem(
                str(value)
            )

            item.setToolTip(
                str(value)
            )

            table.setItem(
                row,
                column,
                item
            )

        table.resizeRowsToContents()

    # ========================================================
    # HISTORY
    # ========================================================

    def refresh_history(self):

        self.history_table.setRowCount(0)

        with self.db.connect() as conn:

            rows = conn.execute("""
                SELECT
                    id,
                    scan_type,
                    target,
                    risk_level,
                    created_at
                FROM network_scans
                ORDER BY id DESC
                LIMIT 100
            """).fetchall()

        for record in rows:

            self.add_table_row(
                self.history_table,
                [
                    record["id"],
                    record["scan_type"],
                    record["target"],
                    record["risk_level"],
                    record["created_at"]
                ]
            )

    def load_history_record(
        self,
        row,
        column
    ):

        item = self.history_table.item(
            row,
            0
        )

        if item is None:
            return

        scan_id = safe_int(
            item.text(),
            -1
        )

        if scan_id < 0:
            return

        try:

            with self.db.connect() as conn:

                record = conn.execute("""
                    SELECT result_json
                    FROM network_scans
                    WHERE id = ?
                """, (scan_id,)).fetchone()

            if not record:
                return

            result = json.loads(
                record["result_json"]
            )

            result["scan_id"] = scan_id

            self.display_result(
                result
            )

            self.status_label.setText(
                f"Previous investigation #{scan_id} loaded."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "History Error",
                str(error)
            )

    # ========================================================
    # REPORT EXPORT
    # ========================================================

    def export_report(self, export_type):

        if not self.last_result:

            QMessageBox.information(
                self,
                "No Report",
                "Run a network or offline protocol analysis first."
            )

            return

        if export_type == "json":

            file_path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Network JSON Report",
                "droneguard_network_report.json",
                "JSON Report (*.json)"
            )

            if not file_path:
                return

            if not file_path.lower().endswith(".json"):
                file_path += ".json"

            try:

                with open(
                    file_path,
                    "w",
                    encoding="utf-8"
                ) as file:

                    json.dump(
                        self.last_result,
                        file,
                        indent=4,
                        ensure_ascii=False
                    )

            except Exception as error:

                QMessageBox.critical(
                    self,
                    "Export Error",
                    str(error)
                )

                return

        else:

            file_path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Network CSV Report",
                "droneguard_network_report.csv",
                "CSV Report (*.csv)"
            )

            if not file_path:
                return

            if not file_path.lower().endswith(".csv"):
                file_path += ".csv"

            try:

                with open(
                    file_path,
                    "w",
                    newline="",
                    encoding="utf-8-sig"
                ) as file:

                    writer = csv.writer(file)

                    writer.writerow([
                        "Record Type",
                        "Host",
                        "Port / Category",
                        "Service / Severity",
                        "Risk Score",
                        "Risk Level",
                        "Details"
                    ])

                    for host in self.last_result.get(
                        "hosts",
                        []
                    ):

                        for port in host.get(
                            "ports",
                            []
                        ):

                            writer.writerow([
                                "Device",
                                host.get("host", ""),
                                port.get("port", ""),
                                port.get("service", ""),
                                host.get("risk_score", ""),
                                host.get("risk_level", ""),
                                "TCP service detected"
                            ])

                    for finding in self.last_result.get(
                        "findings",
                        []
                    ):

                        writer.writerow([
                            "Finding",
                            "",
                            finding.get("category", ""),
                            finding.get("severity", ""),
                            self.last_result.get("risk_score", ""),
                            self.last_result.get("risk_level", ""),
                            finding.get("description", "")
                        ])

                    for protocol, count in self.last_result.get(
                        "protocols",
                        {}
                    ).items():

                        writer.writerow([
                            "Protocol",
                            "PCAP",
                            protocol,
                            count,
                            "",
                            "",
                            "Packets observed"
                        ])

                    for message_type, count in self.last_result.get(
                        "message_types",
                        {}
                    ).items():

                        writer.writerow([
                            "MAVLink",
                            "MAVLink",
                            message_type,
                            count,
                            "",
                            "",
                            "Messages decoded"
                        ])

                    for key, value in self.last_result.get(
                        "traffic_summary",
                        {}
                    ).items():

                        writer.writerow([
                            "Traffic Summary",
                            "",
                            key,
                            value,
                            "",
                            "",
                            "Traffic intelligence"
                        ])

            except Exception as error:

                QMessageBox.critical(
                    self,
                    "Export Error",
                    str(error)
                )

                return

        QMessageBox.information(
            self,
            "Report Exported",
            f"Report saved successfully:\n{file_path}"
        )

    # ========================================================
    # REFRESH
    # ========================================================

    def refresh(self):

        self.refresh_history()
