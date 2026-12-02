"""Self-contained tests for Phase 1 (no SDR / Bluetooth / FISSURE process required)."""
import asyncio
import importlib.util
import json
import logging
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

# Unit stub only: this is NOT a claim of full FISSURE UI integration.
class MockOperation:
    def __init__(self, node_uid="", logger=None, detection_callback=None,
                 target_callback=None, status_callback=None, artifact_manager=None, **kwargs):
        self.node_uid = node_uid
        self.logger = logger or logging.getLogger("test")
        self.opid = "phase1-unit-test"
        self._stop = False
        self.detection_callback = detection_callback
        self.target_callback = target_callback
        self.status_callback = status_callback
        self.artifact_manager = artifact_manager

    async def _sleep_stop_aware(self, duration_s):
        if self._stop:
            return False
        await asyncio.sleep(min(float(duration_s), 0.001))
        return not self._stop

    def create_artifact(self, files, name, artifact_type, metadata):
        return self.artifact_manager.create_artifact(files, name, artifact_type, metadata)


for name in ("fissure", "fissure.utils", "fissure.utils.plugins", "fissure.utils.plugins.operations"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["fissure.utils.plugins.operations"].Operation = MockOperation


def load_operation(filename, modulename):
    spec = importlib.util.spec_from_file_location(modulename, ROOT / "operations" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.OperationMain


Replay = load_operation("rid_observation_replay.py", "rid_replay_test")
Simulate = load_operation("rid_simulate.py", "rid_sim_test")


class ArtifactManager:
    def __init__(self, root):
        self.root = root
        self.created = []

    def create_operation_dir(self, opid):
        path = self.root / opid
        path.mkdir(exist_ok=True, parents=True)
        return opid, str(path)

    def create_artifact(self, files, name, artifact_type, metadata):
        for path in files:
            assert Path(path).exists(), path
            assert Path(path).parent.parent == self.root
        self.created.append((files, name, artifact_type, metadata))
        return "art-phase1"


class Phase1Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.artifacts = ArtifactManager(self.root)
        self.detections = []
        self.targets = []
        self.statuses = []

    def tearDown(self):
        self.tmp.cleanup()

    async def detection(self, row):
        self.detections.append(row)

    async def target(self, **kwargs):
        self.targets.append(kwargs)

    async def status(self, node_uid, opid, message):
        self.statuses.append(message)

    def kwargs(self):
        return {"node_uid": "test-node", "detection_callback": self.detection,
                "target_callback": self.target, "status_callback": self.status,
                "artifact_manager": self.artifacts}

    def sample(self, lat=40.0, lon=-75.0, transport="wifi_beacon"):
        return {"schema": "fissure.rid.simulated_observation.v1", "simulated": True,
                "timestamp_utc": "2026-11-17T14:07:05Z", "transport": transport,
                "source": "test", "drone": {"uas_id": "SIM-001", "id_type": "test",
                "latitude": lat, "longitude": lon, "altitude_m": 35.0,
                "speed_mps": 3.0, "heading_deg": 90}, "radio": {}, "sequence": 1}

    def write(self, data):
        path = self.root / "observations.jsonl"
        path.write_text("\n".join(json.dumps(row) for row in data) + "\n", encoding="utf-8")
        return str(path)

    def test_replay_deduplicates_transport_but_retains_evidence(self):
        a = self.sample()
        b = self.sample(transport="ble_legacy")
        path = self.write([a, b])
        op = Replay(source_file=path, **self.kwargs())
        asyncio.run(op.run())
        self.assertEqual(len(self.detections), 1)
        self.assertEqual(len(self.targets), 1)
        self.assertEqual(op.reporter.total, 2)
        self.assertEqual(op.reporter.duplicates, 1)
        self.assertEqual(op.reporter.unique, 1)
        self.assertTrue(self.detections[0]["simulated"])
        self.assertEqual(self.artifacts.created[0][3]["duplicates"], 1)
        saved = self.root / op.opid / "rid_observations.jsonl"
        self.assertEqual(len(saved.read_text().splitlines()), 2)

    def test_replay_missing_position_does_not_invent_zero(self):
        path = self.write([self.sample(lat=None, lon=None)])
        op = Replay(source_file=path, **self.kwargs())
        asyncio.run(op.run())
        self.assertNotIn("latitude", self.detections[0])
        self.assertNotIn("location", self.targets[0]["patch"])
        self.assertEqual(op.reporter.unique, 1)

    def test_replay_rejects_non_simulated_input(self):
        record = self.sample()
        record["simulated"] = False
        path = self.write([record])
        op = Replay(source_file=path, **self.kwargs())
        with self.assertRaises(ValueError):
            asyncio.run(op.run())
        self.assertEqual(len(self.detections), 0)
        self.assertEqual(op.reporter.invalid, 1)
        self.assertEqual(self.artifacts.created[0][3]["completion_reason"], "error")

    def test_simulation_reports_targets_artifact_and_stop(self):
        op = Simulate(drone_count=2, position_updates=3, interval_s=0.1, **self.kwargs())
        asyncio.run(op.run())
        self.assertEqual(op.reporter.total, 6)
        self.assertEqual(op.reporter.unique, 2)
        self.assertLessEqual(len(self.targets), 6)
        self.assertGreaterEqual(len(self.targets), 2)
        self.assertEqual(len(self.detections), 2)
        self.assertEqual(op.reporter.duplicates, 0)
        self.assertEqual(len(self.artifacts.created), 1)
        self.assertIn("SIM", self.targets[0]["patch"]["classification"]["display_label"])

    def test_stop_interrupts_simulation(self):
        async def detection(row):
            self.detections.append(row)
            op._stop = True
        op = Simulate(drone_count=3, position_updates=10, interval_s=0.1, **{
            **self.kwargs(), "detection_callback": detection})
        asyncio.run(op.run())
        self.assertLess(op.reporter.total, 30)
        self.assertEqual(self.artifacts.created[0][3]["completion_reason"], "stopped")

    def test_reference_scenarios(self):
        for scenario in ("nominal", "duplicate", "missing"):
            self.detections.clear()
            self.targets.clear()
            source_file = str(ROOT / "resources" / (scenario + ".jsonl"))
            op = Replay(source_file=source_file, **self.kwargs())
            asyncio.run(op.run())
            self.assertEqual(op.reporter.unique, 1 if scenario == "duplicate" else 2, scenario)
            self.assertGreater(op.reporter.total, 0, scenario)
            self.assertEqual(len(self.artifacts.created) > 0, True)
            if scenario == "duplicate":
                self.assertGreater(op.reporter.duplicates, 0)
            if scenario == "missing":
                evidence_path = self.root / op.opid / "rid_observations.jsonl"
                evidence = [json.loads(line) for line in evidence_path.read_text().splitlines()]
                self.assertTrue(any(not row["position_valid"] for row in evidence))
                self.assertFalse(any(row["latitude"] == 0 and row["longitude"] == 0
                                     for row in evidence if not row["position_valid"]))

    def test_replay_burst_is_bounded_but_preserves_all_evidence(self):
        rows = []
        for i in range(80):
            row = self.sample(lat=40.0+i*.00001)
            row["sequence"] = i
            row["timestamp_utc"] = "2026-11-17T14:%02d:%02dZ" % (7+i//60, i%60)
            rows.append(row)
        op = Replay(source_file=self.write(rows), replay_interval_s=0, **self.kwargs())
        asyncio.run(op.run())
        self.assertEqual(op.reporter.total, 80)
        self.assertEqual(op.reporter.detections_published, 1)
        self.assertEqual(len(self.detections), 1)
        self.assertLessEqual(op.reporter.target_updates_published, 3)
        self.assertEqual(op.reporter.tracks["SIM-001"]["latitude"], rows[-1]["drone"]["latitude"])
        self.assertEqual(len((self.root / op.opid / "rid_observations.jsonl").read_text().splitlines()), 80)
        self.assertEqual(self.artifacts.created[0][3]["total"], 80)

    def test_stop_interrupts_paced_replay_and_reports_stopped(self):
        rows = []
        for i in range(100):
            row = self.sample(lat=40.0+i*.00001)
            row["timestamp_utc"] = "2026-11-17T14:%02d:%02dZ" % (7+i//60, i%60)
            rows.append(row)
        op = Replay(source_file=self.write(rows), replay_interval_s=0.25, **self.kwargs())

        async def stop_soon():
            await asyncio.sleep(.004)
            op._stop = True

        async def run_and_stop():
            await asyncio.gather(op.run(), stop_soon())

        asyncio.run(run_and_stop())
        self.assertLess(op.reporter.total, 100)
        self.assertEqual(self.artifacts.created[0][3]["completion_reason"], "stopped")
        self.assertEqual(self.artifacts.created[0][3]["target_updates_published"], len(self.targets))

    def test_reporting_defaults_replay_paced_sim_longer(self):
        self.assertEqual(Replay(**self.kwargs(), save_artifact=False).replay_interval_s, 0.25)
        self.assertEqual(Simulate(**self.kwargs(), save_artifact=False).position_updates, 20)

    def test_action_exposure_is_thin(self):
        import ast
        actions = ast.parse((ROOT / "actions.py").read_text())
        exposed = [item.name for item in actions.body if isinstance(item, ast.AsyncFunctionDef)]
        self.assertEqual(exposed, ["rid_observation_replay", "rid_simulate", "rid_wifi_pcap_replay", "rid_wifi_beacon_receive", "rid_wifi_beacon_transmit", "rid_bluetooth_receive", "rid_bluetooth_le_iq_generate", "rid_bluetooth_le_b210_loopback", "rid_bluetooth_le_b210_transmit", "rid_bluetooth_le_b210_receive", "rid_bluetooth_le_hackrf_transmit", "rid_bluetooth_le_hackrf_receive"])

    def test_all_files_parse_as_python38(self):
        import ast
        paths = list(ROOT.glob("*.py")) + list((ROOT / "scripts").glob("*.py")) + list((ROOT / "operations").glob("*.py"))
        for path in paths:
            ast.parse(path.read_text(), filename=str(path), feature_version=(3, 8))


if __name__ == "__main__":
    unittest.main()
