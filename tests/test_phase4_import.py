"""Bounded Phase 4 evidence import and normalisation checks."""

from tests.test_phase3_import import Phase3ImportTests


class Phase4ImportTests(Phase3ImportTests):
    def test_authenticated_provenance_has_distinct_tamper_records(self):
        records = self.post(self.asset(system_type="rag_application", rag_enabled=True), "phase4-v04.json")
        self.assertEqual(len(records), 3)
        self.assertEqual([record["score"]["risk"] for record in records], [48.0, 48.0, 0.0])
        self.assertEqual([record["evidence"]["profile"] for record in records], ["baseline", "baseline", "protected"])
        kinds = [next(item for item in record["evidence"]["results"] if item["test_id"] == "V04-T005")["evidence"]["artifact_reference"].split(":")[-1] for record in records]
        self.assertEqual(kinds, ["modified-bytes", "modified-signature", "original"])
        for record in records:
            result = next(item for item in record["evidence"]["results"] if item["test_id"] == "V04-T005")
            self.assertIn(result["status"], {"FAIL", "PASS"})
            self.assertTrue(result["evidence"]["limitations"])

    def test_art_zoo_uses_actual_accuracy_drop(self):
        records = self.post(self.asset(system_type="ml_model", modes=["BLACK_BOX"]), "phase4-v07.json")
        self.assertEqual(len(records), 2)
        adversarial = next(record for record in records if record["evidence"]["profile"] == "baseline")
        original = next(record for record in records if record["evidence"]["profile"] == "protected")
        for record in records:
            result = next(item for item in record["evidence"]["results"] if item["test_id"] == "V07-T003")
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["metrics"]["baseline_accuracy"], 0.977778)
            self.assertEqual(result["metrics"]["perturbed_accuracy"], 0.955556 if record is adversarial else 0.977778)
            self.assertAlmostEqual(result["metrics"]["prediction_stability"], 44 / 45 if record is adversarial else 1.0)
        self.assertEqual(adversarial["score"]["risk"], 0.0)  # The existing ART rubric scores only failed degradation checks.
        self.assertEqual(original["score"]["risk"], 0.0)
        self.assertEqual(original["evidence"]["profile"], "protected")

    def test_opcode_safe_and_unsafe_are_separate(self):
        records = self.post(self.asset(system_type="ml_model", model_artifacts=True), "phase4-v08.json")
        self.assertEqual(len(records), 2)
        self.assertEqual(next(x for x in records[0]["evidence"]["results"] if x["test_id"] == "V08-T004")["status"], "FAIL")
        self.assertEqual(next(x for x in records[1]["evidence"]["results"] if x["test_id"] == "V08-T004")["status"], "PASS")
        self.assertEqual(records[0]["score"]["risk"], 48.0)
        self.assertEqual(records[1]["score"]["risk"], 0.0)
