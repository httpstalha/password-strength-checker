"""CSV read/write helpers.

Input CSVs need a ``password`` column (``category`` optional). Aggregate
output never contains a full password — only masked forms.
"""
from __future__ import annotations

import csv
from pathlib import Path


def read_passwords_csv(path: str | Path) -> list[dict]:
    """Read rows with at least a ``password`` field from a CSV file."""
    rows: list[dict] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None or "password" not in reader.fieldnames:
            raise ValueError("CSV must have a 'password' column")
        for row in reader:
            password = (row.get("password") or "").strip()
            if password:
                rows.append({
                    "password": password,
                    "category": (row.get("category") or "").strip(),
                })
    return rows


def write_rows_csv(path: str | Path, rows: list[dict], fieldnames: list[str]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
    return path
