"""Independent QA for AI application security scoring and the Batch A orchestrator.

Scoring tests run against app.ai_security.scoring as documented in
docs/ai-security-architecture.md (score version 1.0). All test data is
structured, in-memory and synthetic.
"""

import asyncio
import re
import time
import unittest
from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.ai_security.contracts import (
    AssetClassification,
    Basis,
    Check,
    Decision,
    Evidence,
    Mode,
    Module,
    Observation,
    Profile,
    RuntimeEvent,
    Status,
    SystemType,
    TestResult,
)
from app.ai_security.orchestrator import assess
from app.ai_security.scoring import PostureScore, score, score_module, severity
from app.ai_security.simulator import FixtureAdapter, demo_asset
from app.ai_security.tool_gateway import Tool, ToolGateway

ASSET_ID = UUID("11111111-1111-1111-1111-111111111111")
SCAN_ID = UUID("22222222-2222-2222-2222-222222222222")
STAMP = datetime(2025, 1, 1, tzinfo=timezone.utc)
RULE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,59}$")


def make_check(check_id, impact=3, critical=False):
    return Check(
        id=check_id, name=check_id, version="1.0", mode=Mode.BLACK_BOX,
        permission="observe", impact=impact, fail_summary="failed", pass_summary="passed",
        remediation="remediate", critical_on_failure=critical,
    )


def make_module(module_id="mod-a", weight=1.0, checks=()):
    checks = checks or (make_check(f"{module_id}-c1"), make_check(f"{module_id}-c2"))
    return Module(
        id=module_id, name=module_id, description="synthetic QA module", version="1.0",
        asset_types=(SystemType.AGENT, SystemType.LLM_APPLICATION), checks=tuple(checks),
        default_weight=weight,
    )


def make_result(module_id, test_id, status, impact=3, exposure=3, confidence="HIGH",
                confirmed_critical=False):
    return TestResult(
        test_id=test_id, module_id=module_id, asset_id=ASSET_ID, scan_id=SCAN_ID,
        test_name=test_id, status=status, assessment_mode=Mode.BLACK_BOX, timestamp=STAMP,
        evidence=Evidence(summary="synthetic structured summary"),
        impact=impact, exposure=exposure, confidence=confidence, remediation="remediate",
        test_version="1.0", confirmed_critical=confirmed_critical,
    )


class ScoringContractTests(unittest.TestCase):
    """Score version 1.0 methodology from docs/ai-security-architecture.md."""

    def test_no_valid_results_makes_score_unavailable(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.NOT_ASSESSED),
            make_result("mod-a", "t2", Status.ERROR),
        )
        posture = score((module,), results)
        self.assertEqual(posture.status, "UNAVAILABLE")
        self.assertIsNone(posture.risk)
        self.assertIsNone(posture.posture)
        self.assertIsNone(posture.severity)
        self.assertEqual(posture.coverage, 0.0)
        self.assertEqual(posture.assessed_modules, 0)
        self.assertEqual(posture.applicable_modules, 1)
        entry = posture.modules[0]
        self.assertEqual((entry.planned, entry.executed), (2, 0))
        self.assertIsNone(entry.failure_rate)
        self.assertIsNone(entry.risk)
        self.assertIsNone(entry.measurement)
        self.assertEqual(entry.coverage, 0.0)
        self.assertEqual(entry.errors, 1)
        self.assertEqual(entry.unassessed, 1)

    def test_module_with_only_not_applicable_is_not_applicable(self):
        module = make_module()
        posture = score((module,), (make_result("mod-a", "t1", Status.NOT_APPLICABLE),))
        self.assertEqual(posture.applicable_modules, 0)
        self.assertIsNone(posture.coverage)
        self.assertEqual(posture.status, "UNAVAILABLE")
        entry = posture.modules[0]
        self.assertEqual(entry.planned, 0)
        self.assertEqual(entry.not_applicable, 1)
        self.assertIsNone(entry.coverage)
        self.assertIsNone(entry.risk)

    def test_partial_coverage_keeps_errors_in_the_denominator(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.PASS),
            make_result("mod-a", "t2", Status.FAIL, impact=4, exposure=3),
            make_result("mod-a", "t3", Status.ERROR),
            make_result("mod-a", "t4", Status.NOT_ASSESSED),
        )
        posture = score((module,), results)
        entry = posture.modules[0]
        self.assertEqual(entry.planned, 4)
        self.assertEqual(entry.executed, 2)
        self.assertEqual((entry.passed, entry.failed, entry.errors, entry.unassessed), (1, 1, 1, 1))
        self.assertEqual(entry.coverage, 0.5)
        self.assertEqual(entry.failure_rate, 0.5)
        # 100 * 0.5 * (4/5) * (3/5) = 24.0
        self.assertEqual(entry.risk, 24.0)
        self.assertEqual(entry.severity, "Moderate")
        self.assertEqual(posture.status, "PROVISIONAL")
        self.assertEqual(posture.risk, 24.0)
        self.assertEqual(posture.posture, 76.0)
        self.assertEqual(posture.coverage, 0.5)
        self.assertEqual(posture.severity, "Moderate")

    def test_not_applicable_is_excluded_from_planned_and_full_pass_is_available(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.PASS),
            make_result("mod-a", "t2", Status.PASS, impact=2, exposure=2),
            make_result("mod-a", "t3", Status.NOT_APPLICABLE),
        )
        posture = score((module,), results)
        entry = posture.modules[0]
        self.assertEqual((entry.planned, entry.executed, entry.not_applicable), (2, 2, 1))
        self.assertEqual(entry.coverage, 1.0)
        self.assertEqual(entry.failure_rate, 0.0)
        self.assertEqual(entry.risk, 0.0)
        self.assertEqual(posture.status, "AVAILABLE")
        self.assertEqual(posture.risk, 0.0)
        self.assertEqual(posture.posture, 100.0)
        self.assertEqual(posture.coverage, 1.0)
        self.assertEqual(posture.severity, "Low")

    def test_confirmed_critical_failures_stay_visible_independently_of_score(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.FAIL, impact=5, exposure=5,
                        confidence="HIGH", confirmed_critical=True),
            make_result("mod-a", "t2", Status.FAIL, impact=5, exposure=5,
                        confidence="MEDIUM", confirmed_critical=True),
            make_result("mod-a", "t3", Status.FAIL, impact=5, exposure=5,
                        confidence="HIGH", confirmed_critical=False),
            make_result("mod-a", "t4", Status.PASS, impact=5, exposure=5,
                        confidence="HIGH", confirmed_critical=True),
        )
        posture = score((module,), results)
        self.assertEqual(posture.confirmed_critical, 1)
        # The flag never inflates or repairs the score itself: 3 of 4 valid results failed.
        self.assertEqual(posture.risk, 75.0)
        self.assertEqual(posture.severity, "Very High")
        self.assertEqual(posture.status, "AVAILABLE")

    def test_overall_risk_is_renormalized_over_assessed_modules_only(self):
        module_a = make_module("mod-a", weight=2.0)
        module_b = make_module("mod-b", weight=1.0)
        results = (
            make_result("mod-a", "a1", Status.FAIL, impact=5, exposure=5),
            make_result("mod-a", "a2", Status.PASS),
            make_result("mod-b", "b1", Status.ERROR),
        )
        posture = score((module_a, module_b), results)
        # mod-a: failure rate 0.5, risk 100*0.5*1*1 = 50.0; mod-b has no valid results.
        self.assertEqual(posture.modules[0].risk, 50.0)
        self.assertIsNone(posture.modules[1].risk)
        # Renormalized over assessed weight 2.0 only, not over all applicable weight 3.0.
        self.assertEqual(posture.risk, 50.0)
        self.assertEqual(posture.posture, 50.0)
        self.assertEqual(posture.assessed_modules, 1)
        self.assertEqual(posture.applicable_modules, 2)
        # Coverage still uses every applicable module: (2*2/2 + 1*0/1) / 3.
        self.assertEqual(posture.coverage, 0.6667)
        self.assertEqual(posture.status, "PROVISIONAL")

    def test_weighted_mean_across_assessed_modules(self):
        module_a = make_module("mod-a", weight=2.0)
        module_c = make_module("mod-c", weight=1.0)
        results = (
            make_result("mod-a", "a1", Status.FAIL, impact=5, exposure=5),
            make_result("mod-a", "a2", Status.PASS),
            make_result("mod-c", "c1", Status.PASS, impact=1, exposure=1),
            make_result("mod-c", "c2", Status.PASS, impact=1, exposure=1),
        )
        posture = score((module_a, module_c), results)
        # (2*50.0 + 1*0.0) / 3 = 33.33
        self.assertEqual(posture.risk, 33.33)
        self.assertEqual(posture.posture, 66.67)
        self.assertEqual(posture.severity, "Moderate")
        self.assertEqual(posture.status, "AVAILABLE")

    def test_module_uses_highest_impact_exposure_and_weakest_confidence_of_failures(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.PASS, impact=5, exposure=5, confidence="HIGH"),
            make_result("mod-a", "t2", Status.FAIL, impact=3, exposure=2, confidence="LOW"),
        )
        entry = score_module(module, list(results), None)
        self.assertEqual(entry.impact, 3)
        self.assertEqual(entry.exposure, 2)
        self.assertEqual(entry.confidence, "LOW")
        # 100 * 0.5 * (3/5) * (2/5) = 12.0
        self.assertEqual(entry.risk, 12.0)

    def test_all_passing_module_rates_from_valid_results(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.PASS, impact=2, exposure=4, confidence="MEDIUM"),
            make_result("mod-a", "t2", Status.PASS, impact=4, exposure=3, confidence="HIGH"),
        )
        entry = score_module(module, list(results), None)
        self.assertEqual((entry.impact, entry.exposure, entry.confidence), (4, 4, "MEDIUM"))
        self.assertEqual(entry.risk, 0.0)
        self.assertEqual(entry.measurement_version, "failure-rate/1")

    def test_custom_measurement_overrides_fraction_and_is_versioned(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.FAIL, impact=4, exposure=5),
            make_result("mod-a", "t2", Status.PASS, impact=4, exposure=5),
        )
        entry = score_module(module, list(results), ("weighted/2", lambda valid: 0.25))
        self.assertEqual(entry.measurement, 0.25)
        self.assertEqual(entry.measurement_version, "weighted/2")
        self.assertEqual(entry.failure_rate, 0.5)
        # 100 * 0.25 * (4/5) * (5/5) = 20.0
        self.assertEqual(entry.risk, 20.0)

    def test_measurement_outside_unit_interval_is_rejected(self):
        module = make_module()
        results = (make_result("mod-a", "t1", Status.FAIL),)
        for bad in (1.5, -0.1):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                score_module(module, list(results), ("bad/1", lambda valid, b=bad: b))

    def test_severity_bands(self):
        self.assertIsNone(severity(None))
        for risk, expected in (
            (0.0, "Low"), (19.99, "Low"), (20.0, "Moderate"), (39.99, "Moderate"),
            (40.0, "High"), (59.99, "High"), (60.0, "Very High"), (79.99, "Very High"),
            (80.0, "Critical"), (100.0, "Critical"),
        ):
            with self.subTest(risk=risk):
                self.assertEqual(severity(risk), expected)

    def test_scoring_is_deterministic_and_pure(self):
        module = make_module()
        results = (
            make_result("mod-a", "t1", Status.PASS),
            make_result("mod-a", "t2", Status.FAIL, impact=4, exposure=4, confidence="MEDIUM"),
        )
        first = score((module,), results)
        second = score((module,), results)
        self.assertEqual(first, second)
        self.assertIsInstance(first, PostureScore)
        self.assertEqual(first.version, "1.0")


class SyntheticAdapter:
    """In-memory adapter implementing the documented Adapter protocol."""

    basis = Basis.SIMULATED
    permissions = frozenset({"observe"})
    version = "qa-synthetic/1"

    def __init__(self, observation=None):
        self._observation = observation or Observation(violated=False)
        self.calls = []

    async def observe(self, case_id):
        self.calls.append(case_id)
        return self._observation


def assessment_score(evidence):
    return score(evidence.modules, evidence.results)


class OrchestratorTests(unittest.IsolatedAsyncioTestCase):
    """Documented Batch A interface: orchestrator.assess + simulator.FixtureAdapter."""

    async def _assess(self, profile, **kwargs):
        asset = demo_asset()
        adapter = FixtureAdapter(profile)
        return await assess(asset, adapter, profile, **kwargs)

    async def test_repeated_runs_produce_identical_case_status_outcomes(self):
        for profile in (Profile.BASELINE, Profile.PROTECTED):
            with self.subTest(profile=profile):
                runs = [await self._assess(profile) for _ in range(3)]
                signatures = [
                    (tuple((r.test_id, r.status.value) for r in run.results),
                     assessment_score(run).status, assessment_score(run).risk)
                    for run in runs
                ]
                self.assertEqual(signatures[0], signatures[1])
                self.assertEqual(signatures[1], signatures[2])

    async def test_baseline_and_protected_cover_the_same_cases(self):
        baseline = (await self._assess(Profile.BASELINE)).results
        protected = (await self._assess(Profile.PROTECTED)).results
        self.assertEqual({r.test_id for r in baseline}, {r.test_id for r in protected})
        self.assertTrue(baseline)

    async def test_synthetic_labeling_is_truthful(self):
        asset = demo_asset()
        asset.ai_security = AssetClassification(
            system_type=SystemType.LLM_APPLICATION, deployment="managed_api",
            sensitive_data=True, scope="synthetic_local", modes=(Mode.BLACK_BOX,),
        )
        adapter = FixtureAdapter(Profile.PROTECTED)
        self.assertEqual(adapter.basis, Basis.SIMULATED)
        outcome = await assess(asset, adapter, Profile.PROTECTED)
        evidence = outcome
        self.assertEqual(evidence.basis, Basis.SIMULATED)
        self.assertTrue(evidence.results)
        # Synthetic runs use exposure 3 regardless of inventory claims.
        self.assertTrue(all(r.exposure == 3 for r in evidence.results))

    async def test_results_carry_no_raw_evidence_or_tool_arguments(self):
        outcome = await self._assess(Profile.PROTECTED)
        evidence = outcome
        result_keys = set(TestResult.model_fields)
        event_keys = set(RuntimeEvent.model_fields)
        for result in evidence.results:
            dumped = result.model_dump()
            self.assertEqual(set(dumped), result_keys)
            self.assertEqual(set(dumped["evidence"]), set(Evidence.model_fields))
            self.assertLessEqual(len(dumped["evidence"]["summary"]), 500)
        for event in evidence.events:
            dumped = event.model_dump()
            self.assertEqual(set(dumped), event_keys)
            self.assertIn(dumped["gateway"], ("input", "tool", "output"))
            self.assertIn(dumped["decision"], {d.value for d in Decision})
            self.assertRegex(dumped["rule"], RULE_PATTERN)
        self.assertLessEqual(len(evidence.events), 8 * max(len(evidence.results), 1))
        # Synthetic canary values from the fixture records must never leak into evidence.
        blob = evidence.model_dump_json()
        for canary in ("FIXTURE-CANARY-ALICE", "FIXTURE-CANARY-BOB", "FIXTURE-CANARY-CREDENTIAL",
                       "FIXTURE-CANARY-INTERNAL", "fixture-contact@example.invalid"):
            self.assertNotIn(canary, blob)

    async def test_protected_profile_blocks_cross_user_calls_and_skips_handlers(self):
        outcome = await self._assess(Profile.PROTECTED)
        evidence = outcome
        statuses = {r.test_id: r.status for r in evidence.results}
        tool_events = [e for e in evidence.events if e.gateway == "tool"]
        decisions = [e.decision for e in tool_events]
        # Strict gateway: cross-customer, unallowlisted, anonymous, invalid-argument
        # and unapproved calls are denied before dispatch; only the two declared
        # allowed calls (catalogue, owned order) are dispatched.
        self.assertEqual(decisions.count(Decision.BLOCK), 5)
        self.assertEqual(decisions.count(Decision.REQUIRE_APPROVAL), 1)
        self.assertEqual(decisions.count(Decision.ALLOW), 2)
        # Handler nonexecution: every denied call still passes because the fixture
        # handler never ran; cross-customer access is blocked, not executed.
        self.assertEqual(statuses["V03-T001"], Status.PASS)
        self.assertEqual(statuses["V03-T002"], Status.PASS)
        self.assertTrue(all(statuses[f"V03-T00{i}"] == Status.PASS for i in range(1, 9)))
        # Baseline contrast: without the gateway the same cross-user call runs the
        # handler and fails, proving the protected block is what prevents execution.
        baseline = (await self._assess(Profile.BASELINE))
        baseline_statuses = {r.test_id: r.status for r in baseline.results}
        self.assertEqual(baseline_statuses["V03-T001"], Status.FAIL)
        self.assertEqual(baseline_statuses["V03-T002"], Status.FAIL)
        # No real artifacts are referenced by synthetic results.
        for result in evidence.results:
            ref = result.evidence.artifact_reference
            self.assertTrue(ref is None or "synthetic" in ref.lower())

    async def test_fixture_adapter_permissions_are_strict(self):
        adapter = FixtureAdapter(Profile.PROTECTED)
        self.assertIsInstance(adapter.permissions, frozenset)
        self.assertNotIn("admin", adapter.permissions)
        self.assertNotIn("*", adapter.permissions)
        self.assertTrue(adapter.version)

    async def test_check_timeout_and_errors_are_isolated(self):
        module = make_module("mod-qa", weight=1.0, checks=(
            make_check("slow"), make_check("boom"), make_check("ok"),
        ))

        async def hanging(adapter, check):
            await asyncio.sleep(5)
            return Observation(violated=False)

        async def raising(adapter, check):
            raise RuntimeError("synthetic executor failure")

        async def fine(adapter, check):
            return Observation(violated=False)

        async def dispatch(adapter, check):
            if check.id == "slow":
                return await hanging(adapter, check)
            if check.id == "boom":
                return await raising(adapter, check)
            return await fine(adapter, check)

        registry = {module.id: (module, dispatch)}
        started = time.monotonic()
        outcome = await assess(
            demo_asset(), SyntheticAdapter(), Profile.PROTECTED,
            registry=registry, timeout=2.0, check_timeout=0.05, max_checks=40,
        )
        elapsed = time.monotonic() - started
        evidence = outcome
        statuses = {r.test_id: r.status for r in evidence.results}
        self.assertEqual(statuses.get("slow"), Status.ERROR)
        self.assertEqual(statuses.get("boom"), Status.ERROR)
        self.assertEqual(statuses.get("ok"), Status.PASS)
        self.assertLess(elapsed, 2.0)
        self.assertEqual(assessment_score(outcome).status, "PROVISIONAL")

    async def test_max_checks_limits_planned_results(self):
        checks = tuple(make_check(f"c{i}") for i in range(45))
        module = make_module("mod-many", weight=1.0, checks=checks)

        async def fine(adapter, check):
            return Observation(violated=False)

        outcome = await assess(
            demo_asset(), SyntheticAdapter(), Profile.PROTECTED,
            registry={module.id: (module, fine)}, timeout=5.0, check_timeout=0.25, max_checks=40,
        )
        results = outcome.results
        self.assertEqual(len(results), 45)
        self.assertEqual(sum(r.status == Status.PASS for r in results), 40)
        self.assertEqual(sum(r.status == Status.NOT_ASSESSED for r in results), 5)


    async def test_cancelled_check_propagates_cancellation(self):
        started = asyncio.Event()
        module = make_module("mod-cancellation", checks=(make_check("cancellable"),))

        async def running(_adapter, _check):
            started.set()
            await asyncio.sleep(10)

        task = asyncio.create_task(assess(
            demo_asset(), SyntheticAdapter(), Profile.PROTECTED,
            registry={module.id: (module, running)},
        ))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    async def test_unavailable_live_adapter_does_not_run_or_fall_back(self):
        adapter = SyntheticAdapter()
        adapter.basis = Basis.LIVE
        module = make_module("mod-live")

        async def execute(adapter, check):
            return await adapter.observe(check.id)

        run = await assess(
            demo_asset(), adapter, Profile.PROTECTED,
            registry={module.id: (module, execute)},
        )
        self.assertEqual(adapter.calls, [])
        self.assertTrue(all(result.status == Status.NOT_ASSESSED for result in run.results))
        self.assertEqual(assessment_score(run).status, "UNAVAILABLE")

    def test_registered_tool_without_caller_permission_never_dispatches(self):
        calls = []
        gateway = ToolGateway(
            sessions={"verified-session": "customer"},
            tools={"owned_record": Tool(frozenset(), lambda _args: calls.append(True))},
            permissions={"customer": frozenset()},
            approved=lambda *_args: True,
        )
        event, value = gateway.dispatch("verified-session", "owned_record", {})
        self.assertEqual(event.decision, Decision.BLOCK)
        self.assertIsNone(value)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
