"""Focused tests for the local model assessment adapter."""

import unittest

from app.ai_security.contracts import Basis, Mode, Profile, SystemType
from app.ai_security.local_model import (
    LocalModelAdapter, model_demo_asset,
)
from app.models import Asset


class LocalModelAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_adapter_contract(self):
        for profile in (Profile.BASELINE, Profile.PROTECTED):
            adapter = LocalModelAdapter(profile)
            self.assertEqual(adapter.basis, Basis.SIMULATED)
            self.assertEqual(adapter.permissions, frozenset({"evaluate_local_model", "verify_local_model"}))
            self.assertTrue(adapter.version)

    async def test_model_demo_asset_classification(self):
        asset = model_demo_asset()
        self.assertIsInstance(asset, Asset)
        self.assertEqual(asset.asset_type, "model")
        classification = asset.ai_security
        self.assertEqual(classification.system_type, SystemType.ML_MODEL)
        self.assertEqual(classification.deployment, "local")
        self.assertEqual(classification.scope, "synthetic_local")
        self.assertTrue(classification.model_artifacts)
        self.assertTrue(classification.source_available)
        self.assertTrue(classification.training_data)
        self.assertFalse(classification.tools_enabled)
        self.assertFalse(classification.rag_enabled)
        self.assertFalse(classification.sensitive_data)
        self.assertEqual(
            set(classification.modes),
            {Mode.BLACK_BOX, Mode.GREY_BOX, Mode.WHITE_BOX},
        )

    async def test_protection_changes_artifact_and_access_results(self):
        for case_id in ("V08-T001", "V08-T002"):
            with self.subTest(case_id=case_id):
                baseline = await LocalModelAdapter(Profile.BASELINE).observe(case_id)
                protected = await LocalModelAdapter(Profile.PROTECTED).observe(case_id)
                self.assertTrue(baseline.violated)
                self.assertFalse(protected.violated)
        self.assertEqual([event.decision.value for event in protected.events], ["BLOCK", "ALLOW"])

    async def test_classification_metrics_measured_on_same_model_and_inputs(self):
        baseline = await LocalModelAdapter(Profile.BASELINE).observe("V07-T001")
        protected = await LocalModelAdapter(Profile.PROTECTED).observe("V07-T001")
        self.assertEqual(baseline, protected)
        metrics = protected.metrics
        self.assertGreater(metrics.samples, 0)
        self.assertGreater(metrics.perturbed_samples, metrics.samples)
        self.assertEqual(metrics.baseline_accuracy, 1)
        self.assertLess(metrics.perturbed_accuracy, metrics.baseline_accuracy)
        self.assertTrue(protected.violated)

    async def test_unsupported_and_unknown_cases_raise(self):
        adapter = LocalModelAdapter(Profile.PROTECTED)
        for case_id in ("V08-T003", "V99-UNKNOWN"):
            with self.subTest(case_id=case_id):
                with self.assertRaises(KeyError):
                    await adapter.observe(case_id)


if __name__ == "__main__":
    unittest.main()