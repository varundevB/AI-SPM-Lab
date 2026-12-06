"""Union of all accepted score-free observation transports."""

from app.ai_security.external_contract import ExternalEvidence as Phase2Evidence
from app.ai_security.phase3_contract import Phase3Evidence
from app.ai_security.agentdojo_coverage_contract import AgentCoverageEvidence
from app.ai_security.phase4_contract import Phase4Evidence

ObservationEvidence = Phase2Evidence | Phase3Evidence | AgentCoverageEvidence | Phase4Evidence
ExternalEvidence = ObservationEvidence
