"""Stable CSV exports with explicit null values and spreadsheet-safe text."""

import csv
import io
import json

from app.models import Asset


def csv_cell(value) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def csv_document(headers, rows) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerows([[csv_cell(value) for value in row] for row in rows])
    return output.getvalue()


def inventory_csv(assets: list[Asset]) -> str:
    headers = ["id", "name", "asset_type", "owner", "environment", "endpoint_url", "provider", "model_name", "tags", "authentication_enabled", "internet_exposed", "permissions", "created_at"]
    rows = []
    for asset in assets:
        data = asset.model_dump(mode="json")
        rows.append([data[key] for key in headers[:8]] + [
            json.dumps(data["tags"], ensure_ascii=False),
            *[json.dumps(data["security"][key]) for key in headers[9:12]],
            data["created_at"],
        ])
    return csv_document(headers, rows)
