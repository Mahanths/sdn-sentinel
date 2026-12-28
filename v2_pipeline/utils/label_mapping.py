"""Canonical label mapping for v2 training/evaluation.

This module keeps all raw-to-canonical class mapping in one place so
training and evaluation use identical rules.
"""

from __future__ import annotations

from typing import Dict


CANONICAL_CLASSES = [
    "Benign",
    "DoS/DDoS",
    "Probe",
    "Infiltration",
    "Web Attack",
    "Other",
]


def normalize_label(raw_label: str | None, fallback_label: str = "Other") -> str:
    """Map raw dataset labels into the v2 canonical class set."""
    if raw_label is None:
        return fallback_label

    label = str(raw_label).strip().lower()
    if not label:
        return fallback_label

    if label in {"benign", "normal"}:
        return "Benign"

    if "portscan" in label or "port scan" in label:
        return "Probe"

    if "infiltration" in label or "infilteration" in label:
        return "Infiltration"

    if (
        "web attack" in label
        or "xss" in label
        or "sql injection" in label
        or "brute force -web" in label
    ):
        return "Web Attack"

    if (
        "ddos" in label
        or label.startswith("dos")
        or "slowloris" in label
        or "slowhttptest" in label
        or "goldeneye" in label
        or "hulk" in label
        or "heartbleed" in label
    ):
        return "DoS/DDoS"

    if (
        "ftp-patator" in label
        or "ssh-patator" in label
        or "brute force" in label
        or "bot" in label
        or "botnet" in label
    ):
        return "Other"

    return "Other"


def normalize_filename_hint(filename: str) -> str:
    """Map filename hint to canonical class when no label column exists."""
    name = filename.lower()
    if "portscan" in name:
        return "Probe"
    if "infilteration" in name or "infiltration" in name:
        return "Infiltration"
    if "webattacks" in name or "web_attack" in name or "web-attack" in name:
        return "Web Attack"
    if "ddos" in name or "dos" in name:
        return "DoS/DDoS"
    return "Other"


def get_label_distribution(labels: list[str]) -> Dict[str, int]:
    """Return a stable class-count dict ordered by canonical class list."""
    counts = {label: 0 for label in CANONICAL_CLASSES}
    for label in labels:
        counts[label] = counts.get(label, 0) + 1
    return {k: v for k, v in counts.items() if v > 0}
