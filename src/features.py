"""Canonical NSL-KDD feature schema, domain groups, attack mappings, and presets."""
from __future__ import annotations

from typing import Any

# Exact 41 NSL-KDD features in standard order
NSL_KDD_FEATURES: list[str] = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

CATEGORICAL_FEATURES: tuple[str, ...] = ("protocol_type", "service", "flag")
BINARY_FEATURES: tuple[str, ...] = (
    "land",
    "logged_in",
    "root_shell",
    "is_host_login",
    "is_guest_login",
)
RATE_FEATURES: tuple[str, ...] = (
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
)

DEFAULT_CATEGORIES: dict[str, list[str]] = {
    "protocol_type": ["tcp", "udp", "icmp"],
    "service": [
        "http", "private", "domain_u", "smtp", "ftp_data", "eco_i", "other",
        "ecr_i", "telnet", "finger", "ftp", "auth", "Z39_50", "uucp", "courier",
        "bgp", "whois", "uucp_path", "iso_tsap", "time", "imap4", "nnsp",
        "vmnet", "urp_i", "domain", "ctf", "csnet_ns", "supdup", "discard",
        "http_443", "daytime", "gopher", "efs", "systat", "link", "exec",
        "hostnames", "name", "mtp", "echo", "klogin", "login", "ldap",
        "netbios_dgm", "sunrpc", "netbios_ssn", "netstat", "netbios_ns",
        "ssh", "kshell", "nntp", "pop_3", "sql_net", "IRC", "ntp_u",
        "rje", "remote_job", "pop_2", "X11", "shell", "printer", "pm_dump",
        "tim_i", "urh_i", "red_i", "tftp_u", "http_8001", "aol", "http_2784",
        "harvest",
    ],
    "flag": ["SF", "S0", "REJ", "RSTR", "SH", "RSTO", "S1", "RSTOS0", "S3", "S2", "OTH"],
}

# Granular NSL-KDD attack labels -> 4 standard MIT Lincoln Labs / NSL-KDD attack categories
ATTACK_CATEGORY_MAP: dict[str, str] = {
    "normal": "Normal",
    "benign": "Normal",
    "safe": "Normal",
    "anomaly": "Anomaly",
    # DoS
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "apache2": "DoS", "udpstorm": "DoS",
    "processtable": "DoS", "mailbomb": "DoS", "worm": "DoS",
    # Probe
    "satan": "Probe", "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "mscan": "Probe", "saint": "Probe",
    # R2L (Remote to Local)
    "guess_passwd": "R2L", "ftp_write": "R2L", "imap": "R2L", "phf": "R2L",
    "multihop": "R2L", "warezmaster": "R2L", "warezclient": "R2L", "spy": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "snmpguess": "R2L", "snmpgetattack": "R2L",
    "httptunnel": "R2L", "sendmail": "R2L", "named": "R2L",
    # U2R (User to Root)
    "buffer_overflow": "U2R", "loadmodule": "U2R", "rootkit": "U2R", "perl": "U2R",
    "sqlattack": "U2R", "xterm": "U2R", "ps": "U2R",
}

FEATURE_GROUPS: list[dict[str, Any]] = [
    {
        "id": "basic",
        "title": "Connection Basics",
        "subtitle": "Protocol, service, TCP state flag, and byte volume",
        "fields": [
            {"name": "protocol_type", "label": "Protocol Type", "type": "select", "hint": "Transport protocol (tcp, udp, icmp)"},
            {"name": "service", "label": "Network Service", "type": "select", "hint": "Destination port service"},
            {"name": "flag", "label": "Connection Flag", "type": "select", "hint": "TCP handshake status (SF=normal, S0=SYN no reply, REJ=rejected)"},
            {"name": "duration", "label": "Duration (sec)", "type": "number", "min": 0, "step": 1, "hint": "Flow length in seconds"},
            {"name": "src_bytes", "label": "Source Bytes", "type": "number", "min": 0, "step": 1, "hint": "Bytes sent from source to destination"},
            {"name": "dst_bytes", "label": "Destination Bytes", "type": "number", "min": 0, "step": 1, "hint": "Bytes sent from destination to source"},
            {"name": "land", "label": "Land Flag", "type": "binary", "hint": "1 if source and destination IP/port match"},
            {"name": "wrong_fragment", "label": "Wrong Fragments", "type": "number", "min": 0, "step": 1, "hint": "Number of malformed IP fragments"},
            {"name": "urgent", "label": "Urgent Packets", "type": "number", "min": 0, "step": 1, "hint": "Number of TCP URG packets"},
        ],
    },
    {
        "id": "content",
        "title": "Content & Privilege",
        "subtitle": "Authentication failures, root shells, and payload indicators",
        "fields": [
            {"name": "logged_in", "label": "Logged In", "type": "binary", "hint": "1 if authentication succeeded"},
            {"name": "num_failed_logins", "label": "Failed Logins", "type": "number", "min": 0, "step": 1, "hint": "Count of failed login attempts"},
            {"name": "root_shell", "label": "Root Shell", "type": "binary", "hint": "1 if root shell was obtained"},
            {"name": "su_attempted", "label": "SU Attempted", "type": "number", "min": 0, "max": 2, "step": 1, "hint": "su root command attempted (0-2)"},
            {"name": "num_root", "label": "Root Accesses", "type": "number", "min": 0, "step": 1, "hint": "Number of root operations"},
            {"name": "num_compromised", "label": "Compromised Cond.", "type": "number", "min": 0, "step": 1, "hint": "Number of compromised conditions"},
            {"name": "hot", "label": "Hot Indicators", "type": "number", "min": 0, "step": 1, "hint": "Sensitive system/file operations"},
            {"name": "num_file_creations", "label": "File Creations", "type": "number", "min": 0, "step": 1, "hint": "File creation operations"},
            {"name": "num_shells", "label": "Shell Prompts", "type": "number", "min": 0, "step": 1, "hint": "Number of shell prompts spawned"},
            {"name": "num_access_files", "label": "Access Control Files", "type": "number", "min": 0, "step": 1, "hint": "Operations on access control files"},
            {"name": "num_outbound_cmds", "label": "Outbound Commands", "type": "number", "min": 0, "step": 1, "hint": "Outbound FTP commands"},
            {"name": "is_host_login", "label": "Host Login", "type": "binary", "hint": "1 if login belongs to host list"},
            {"name": "is_guest_login", "label": "Guest Login", "type": "binary", "hint": "1 if login is a guest account"},
        ],
    },
    {
        "id": "traffic",
        "title": "Time-Window Traffic",
        "subtitle": "2-second sliding window connection counts & error rates",
        "fields": [
            {"name": "count", "label": "Same-Host Count", "type": "number", "min": 0, "max": 511, "step": 1, "hint": "Connections to same host in past 2s"},
            {"name": "srv_count", "label": "Same-Service Count", "type": "number", "min": 0, "max": 511, "step": 1, "hint": "Connections to same service in past 2s"},
            {"name": "serror_rate", "label": "SYN Error Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% of connections with SYN errors (0.0-1.0)"},
            {"name": "srv_serror_rate", "label": "Srv SYN Error Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% same-service SYN errors"},
            {"name": "rerror_rate", "label": "REJ Error Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% of connections with REJ errors"},
            {"name": "srv_rerror_rate", "label": "Srv REJ Error Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% same-service REJ errors"},
            {"name": "same_srv_rate", "label": "Same Service Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% connections to same service"},
            {"name": "diff_srv_rate", "label": "Diff Service Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% connections to different services"},
            {"name": "srv_diff_host_rate", "label": "Srv Diff Host Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% same-service connections to diff hosts"},
        ],
    },
    {
        "id": "host",
        "title": "Destination Host Traffic",
        "subtitle": "Last-100 connection host-based behavioral aggregates",
        "fields": [
            {"name": "dst_host_count", "label": "Dst Host Count", "type": "number", "min": 0, "max": 255, "step": 1, "hint": "Connections to same destination host"},
            {"name": "dst_host_srv_count", "label": "Dst Host Srv Count", "type": "number", "min": 0, "max": 255, "step": 1, "hint": "Connections to same dest host & service"},
            {"name": "dst_host_same_srv_rate", "label": "Dst Same Srv Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% dst host connections to same service"},
            {"name": "dst_host_diff_srv_rate", "label": "Dst Diff Srv Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% dst host connections to diff services"},
            {"name": "dst_host_same_src_port_rate", "label": "Dst Same Src Port", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% connections from same source port"},
            {"name": "dst_host_srv_diff_host_rate", "label": "Dst Srv Diff Host", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% same-service from diff source hosts"},
            {"name": "dst_host_serror_rate", "label": "Dst SYN Error Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% dst host SYN error rate"},
            {"name": "dst_host_srv_serror_rate", "label": "Dst Srv SYN Error", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% dst host & service SYN error rate"},
            {"name": "dst_host_rerror_rate", "label": "Dst REJ Error Rate", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% dst host REJ error rate"},
            {"name": "dst_host_srv_rerror_rate", "label": "Dst Srv REJ Error", "type": "rate", "min": 0, "max": 1, "step": 0.01, "hint": "% dst host & service REJ error rate"},
        ],
    },
]

FEATURE_HINTS: dict[str, str] = {
    field["name"]: field["hint"]
    for group in FEATURE_GROUPS
    for field in group["fields"]
}


def default_flow_payload() -> dict[str, Any]:
    """Return a clean baseline dictionary covering all 41 NSL-KDD features."""
    return {
        "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
        "src_bytes": 0, "dst_bytes": 0, "land": 0, "wrong_fragment": 0, "urgent": 0,
        "hot": 0, "num_failed_logins": 0, "logged_in": 0, "num_compromised": 0,
        "root_shell": 0, "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
        "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
        "is_host_login": 0, "is_guest_login": 0,
        "count": 1, "srv_count": 1, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
        "dst_host_count": 1, "dst_host_srv_count": 1, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0,
    }


def _preset(overrides: dict[str, Any]) -> dict[str, Any]:
    payload = default_flow_payload()
    payload.update(overrides)
    return payload


SCENARIO_PRESETS: dict[str, dict[str, Any]] = {
    "normal_https": {
        "label": "Normal HTTP Session",
        "badge": "Normal",
        "description": "Authenticated web request with normal byte exchange and SF handshake.",
        "payload": _preset({
            "protocol_type": "tcp", "service": "http", "flag": "SF",
            "src_bytes": 245, "dst_bytes": 4820, "logged_in": 1,
            "count": 6, "srv_count": 6, "same_srv_rate": 1.0,
            "dst_host_count": 32, "dst_host_srv_count": 255,
            "dst_host_same_srv_rate": 1.0, "dst_host_same_src_port_rate": 0.03,
        }),
    },
    "dos_syn_flood": {
        "label": "Neptune SYN Flood",
        "badge": "DoS",
        "description": "High-volume half-open TCP SYN burst targeting private service (flag S0).",
        "payload": _preset({
            "protocol_type": "tcp", "service": "private", "flag": "S0",
            "src_bytes": 0, "dst_bytes": 0, "logged_in": 0,
            "count": 248, "srv_count": 18, "serror_rate": 1.0, "srv_serror_rate": 1.0,
            "same_srv_rate": 0.07, "diff_srv_rate": 0.06,
            "dst_host_count": 255, "dst_host_srv_count": 18,
            "dst_host_same_srv_rate": 0.07, "dst_host_diff_srv_rate": 0.06,
            "dst_host_serror_rate": 1.0, "dst_host_srv_serror_rate": 1.0,
        }),
    },
    "probe_portsweep": {
        "label": "Port Sweep Scan",
        "badge": "Probe",
        "description": "Rapid REJ probes across many services on destination host.",
        "payload": _preset({
            "protocol_type": "tcp", "service": "private", "flag": "REJ",
            "src_bytes": 0, "dst_bytes": 0, "logged_in": 0,
            "count": 120, "srv_count": 1, "rerror_rate": 1.0, "srv_rerror_rate": 1.0,
            "same_srv_rate": 0.01, "diff_srv_rate": 0.92,
            "dst_host_count": 255, "dst_host_srv_count": 1,
            "dst_host_same_srv_rate": 0.0, "dst_host_diff_srv_rate": 0.85,
            "dst_host_same_src_port_rate": 0.95, "dst_host_rerror_rate": 0.98,
            "dst_host_srv_rerror_rate": 1.0,
        }),
    },
    "r2l_bruteforce": {
        "label": "Telnet Brute Force",
        "badge": "R2L",
        "description": "Repeated failed authentication attempts with RSTO reset & hot indicator.",
        "payload": _preset({
            "duration": 0, "protocol_type": "tcp", "service": "telnet", "flag": "RSTO",
            "src_bytes": 125, "dst_bytes": 179, "logged_in": 0,
            "num_failed_logins": 1, "hot": 1,
            "count": 1, "srv_count": 1, "rerror_rate": 1.0, "srv_rerror_rate": 1.0,
            "same_srv_rate": 1.0, "dst_host_count": 4, "dst_host_srv_count": 4,
            "dst_host_same_srv_rate": 1.0, "dst_host_same_src_port_rate": 0.25,
            "dst_host_serror_rate": 0.25, "dst_host_srv_serror_rate": 0.25,
            "dst_host_rerror_rate": 0.75, "dst_host_srv_rerror_rate": 0.75,
        }),
    },
    "u2r_privesc": {
        "label": "Rootkit / Priv Escalation",
        "badge": "U2R",
        "description": "Authenticated session spawning root shell and creating system files.",
        "payload": _preset({
            "duration": 94, "protocol_type": "tcp", "service": "telnet", "flag": "SF",
            "src_bytes": 1620, "dst_bytes": 4210, "logged_in": 1,
            "hot": 3, "num_compromised": 2, "root_shell": 1, "su_attempted": 1,
            "num_root": 4, "num_file_creations": 3, "num_shells": 2,
            "count": 1, "srv_count": 1, "same_srv_rate": 1.0,
            "dst_host_count": 3, "dst_host_srv_count": 2,
            "dst_host_same_srv_rate": 0.67, "dst_host_same_src_port_rate": 0.33,
        }),
    },
}


def map_attack_category(raw_label: str) -> str:
    """Map raw NSL-KDD label (e.g., 'neptune', 'normal', 'benign') to high-level category."""
    cleaned = str(raw_label).strip().lower().rstrip(".")
    return ATTACK_CATEGORY_MAP.get(cleaned, "Anomaly" if cleaned not in {"0", "normal", "safe", "benign"} else "Normal")
