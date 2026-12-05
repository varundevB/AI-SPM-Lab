"""Union of all accepted score-free observation transports."""

from app.ai_security.external_contract import ExternalEvidence as Phase2Evidence
from app.ai_security.phase3_contract import Phase3Evidence

ObservationEvidence = Phase2Evidence | Phase3Evidence
ExternalEvidence = ObservationEvidence
