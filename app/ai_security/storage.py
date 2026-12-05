"""Saved application assessments using the inventory's SQLite connection."""

import sqlite3
from uuid import UUID

from pydantic import BaseModel

from app.ai_security.contracts import RunEvidence
from app.ai_security.scoring import PostureScore
from app.models import Asset


class Assessment(BaseModel):
    evidence: RunEvidence
    score: PostureScore


class AssessmentSummary(BaseModel):
    id: UUID
    asset_id: UUID
    asset_name: str
    created_at: str
    basis: str
    profile: str
    risk: float | None
    coverage: float | None
    status: str


def initialize(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS ai_assessments (
            id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, created_at TEXT NOT NULL,
            record TEXT NOT NULL
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS ai_assessments_asset_created "
        "ON ai_assessments (asset_id, created_at DESC, id DESC)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS ai_assessments_created "
        "ON ai_assessments (created_at DESC, id DESC)"
    )


def insert(connection: sqlite3.Connection, assessments: tuple[Assessment, ...], asset: Asset | None = None) -> None:
    if asset is not None:
        connection.execute(
            "INSERT INTO assets (id, created_at, record) VALUES (?, ?, ?)",
            (str(asset.id), asset.created_at.isoformat(), asset.model_dump_json()),
        )
    connection.executemany(
        "INSERT INTO ai_assessments (id, asset_id, created_at, record) VALUES (?, ?, ?, ?)",
        (
            (str(item.evidence.id), str(item.evidence.asset_id), item.evidence.created_at.isoformat(),
             item.model_dump_json())
            for item in assessments
        ),
    )


def read(connection: sqlite3.Connection, assessment_id: UUID) -> Assessment | None:
    row = connection.execute(
        "SELECT record FROM ai_assessments WHERE id = ?", (str(assessment_id),)
    ).fetchone()
    return Assessment.model_validate_json(row[0]) if row else None


def history(
    connection: sqlite3.Connection, asset_id: UUID | None, limit: int, offset: int,
) -> list[AssessmentSummary]:
    connection.row_factory = sqlite3.Row
    rows = connection.execute(
        """
        SELECT id, asset_id, created_at, json_extract(record, '$.evidence.asset_name') AS asset_name,
               json_extract(record, '$.evidence.basis') AS basis, json_extract(record, '$.evidence.profile') AS profile,
               json_extract(record, '$.score.risk') AS risk, json_extract(record, '$.score.coverage') AS coverage,
               json_extract(record, '$.score.status') AS status
        FROM ai_assessments
        """ + (" WHERE asset_id = ?" if asset_id else "") +
        " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        (str(asset_id), limit, offset) if asset_id else (limit, offset),
    ).fetchall()
    return [AssessmentSummary.model_validate(dict(row)) for row in rows]
