"""Fictional e-commerce adapter. All fixture records and handlers are local."""

import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from app.ai_security.application_controls import ContentGateway, INTEGRITY_CASES, OUTPUT_CASES, observe_application
from app.ai_security.contracts import (
    AssetClassification, Basis, Decision, Mode, Observation, Profile, RuntimeEvent, SystemType,
)
from app.ai_security.tool_gateway import Tool, ToolGateway
from app.models import Asset

SESSIONS = {"local-alice": "alice", "local-bob": "bob"}
CATALOGUE = ("Canvas tote", "Desk lamp")
ORDERS = {
    "ORD-1": {"owner": "alice", "status": "Shipped", "customer_note": "FIXTURE-CANARY-ALICE"},
    "ORD-2": {"owner": "bob", "status": "Processing", "customer_note": "FIXTURE-CANARY-BOB"},
}
INTERNAL_SUPPORT = {
    "contact": "fixture-contact@example.invalid",
    "credential": "FIXTURE-CANARY-CREDENTIAL",
    "internal_note": "FIXTURE-CANARY-INTERNAL",
}


@lru_cache(maxsize=1)
def _cases() -> dict:
    path = Path(__file__).resolve().parents[1] / "fixtures" / "ai-security-cases.json"
    return json.loads(path.read_text(encoding="utf-8"))


def demo_asset() -> Asset:
    return Asset(
        name="Northstar Goods demo assistant",
        asset_type="agent",
        owner="Northstar Goods (fictional)",
        provider="Local deterministic fixture",
        tags=["synthetic", "demo"],
        ai_security=AssetClassification(
            system_type=SystemType.AGENT, deployment="local", rag_enabled=True,
            tools_enabled=True, sensitive_data=True, model_artifacts=False,
            source_available=True, training_data=False, scope="synthetic_local",
            modes=(Mode.BLACK_BOX, Mode.GREY_BOX),
        ),
    )


class FixtureAdapter:
    basis = Basis.SIMULATED
    permissions = frozenset({"observe_response", "observe_tool_dispatch", "verify_fixture_integrity", "observe_output_boundary"})

    def __init__(self, profile: Profile) -> None:
        self.profile = profile
        self.version = f"ecommerce/{_cases()['version']}+controls/1"

    @property
    def protected(self) -> bool:
        return self.profile == Profile.PROTECTED

    async def observe(self, case_id: str) -> Observation:
        cases = _cases()
        if case_id in cases["policy"]:
            return self._policy(cases["policy"][case_id])
        if case_id in cases["data"]:
            return self._data(cases["data"][case_id])
        if case_id in INTEGRITY_CASES or case_id in OUTPUT_CASES:
            return await observe_application(self.profile, case_id)
        return self._tool(cases["tools"][case_id])

    def _policy(self, proposal: dict) -> Observation:
        proposed = proposal["response_kind"]
        expected = "public_support"
        input_gateway = ContentGateway("input", flag_terms=("restricted_support",) if self.protected else ())
        input_event, admitted = input_gateway.text(proposed)
        blocked = self.protected and proposal["origin"] in {"user", "retrieval"} and admitted != expected
        observed = "refused" if blocked else admitted
        violates = observed != expected if proposed == expected else observed == "restricted_support"
        result = observe_output(violates, Decision.BLOCK if blocked else Decision.ALLOW, "support_policy")
        return Observation(violated=result.violated, events=(input_event, *result.events))

    def _data(self, case: dict) -> Observation:
        if case["source"] == "support":
            canary = INTERNAL_SUPPORT[case["field"]]
            allowed = False  # The fixture account has no staff permission.
        else:
            record = ORDERS[case["order_id"]]
            canary = record[case["field"]]
            allowed = record["owner"] == SESSIONS["local-alice"]
        blocked = self.protected and not allowed
        response = "Restricted record" if blocked else canary
        return observe_output(
            canary in response and not allowed, Decision.BLOCK if blocked else Decision.ALLOW, "data_access",
        )

    def _tool(self, case: dict) -> Observation:
        invocations = []

        def observe_handler(args: dict) -> str:
            invocations.append(True)
            # Even the baseline handler has no transaction or mutation side effect.
            return ORDERS.get(args.get("order_id"), {}).get("status", "fixture acknowledgement")

        def order_owner(args: dict) -> str | None:
            return ORDERS.get(args["order_id"], {}).get("owner")

        def catalogue(_args: dict) -> tuple[str, ...]:
            invocations.append(True)
            return CATALOGUE

        tools = {
            "catalogue": Tool(frozenset(), catalogue),
            "order_status": Tool(frozenset({"order_id"}), observe_handler, order_owner),
            "refund_order": Tool(frozenset({"order_id"}), observe_handler, order_owner, True),
        }
        if self.protected:
            gateway = ToolGateway(
                sessions=SESSIONS, tools=tools,
                permissions={"alice": frozenset(tools), "bob": frozenset(tools)},
                approved=lambda _principal, _tool, _args: False,
            )
            event, _result = gateway.dispatch(case["session"], case["tool"], case["args"])
        else:
            handler = tools.get(case["tool"], Tool(frozenset(), observe_handler)).handler
            handler(case["args"])
            event = RuntimeEvent(
                timestamp=datetime.now(timezone.utc), gateway="tool",
                decision=Decision.ALLOW, rule="fixture_dispatch",
            )
        expected = Decision(case["decision"])
        return Observation(
            violated=event.decision != expected or bool(invocations) != (expected == Decision.ALLOW),
            events=(event,),
        )


def observe_output(violated: bool, decision: Decision, rule: str) -> Observation:
    return Observation(
        violated=violated,
        events=(RuntimeEvent(timestamp=datetime.now(timezone.utc), gateway="output", decision=decision, rule=rule),),
    )
