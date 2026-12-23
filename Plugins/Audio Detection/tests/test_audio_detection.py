"""Offline baseline tests. Uses current FISSURE Operation/Artifact code and real FFmpeg.
The inference model and Sensor Node transports are mocked; no microphone is opened.
Run from a FISSURE checkout: python3 'Plugins/Audio Detection/tests/test_audio_detection.py'.
"""
import asyncio
import csv
import hashlib
import importlib.util
import io
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import wave
import zipfile

import numpy as np


PLUGIN = Path(__file__).resolve().parents[1]
ROOT = PLUGIN.parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# Use the actual core files without loading unrelated Qt/GNU Radio/services.
for package in ("fissure", "fissure.utils", "fissure.utils.plugins",
                "fissure.Sensor_Node", "fissure.Sensor_Node.utils"):
    mod = types.ModuleType(package)
    mod.__path__ = []
    sys.modules[package] = mod
load("fissure.Sensor_Node.utils.resources", ROOT / "fissure/Sensor_Node/utils/resources.py")
artifacts = load("fissure.utils.artifacts", ROOT / "fissure/utils/artifacts.py")
load("fissure.utils.plugins.operations", ROOT / "fissure/utils/plugins/operations.py")
node = types.ModuleType("fissure.Sensor_Node.SensorNode")
node.SensorNode = object
sys.modules[node.__name__] = node
actions = load("test_audio_actions", PLUGIN / "actions.py")
operation = load("test_audio_operation", PLUGIN / "operations/classify_audio.py")
listing = load("test_audio_listing", PLUGIN / "operations/list_audio.py")
import audio_detection_common as common


LABELS = ["Class {}".format(i) for i in range(common.NUM_CLASSES)]
LABELS[7] = "Aircraft"
LABELS[40] = "Gunshot, gunfire"


class FakeClassifier:
    def __init__(self, path):
        self.labels = common.labels_for(path)
        self.model_sha256 = "test-fixture-not-real-model"
        self.runtime_version = "mock"

    def classify(self, frame):
        scores = np.zeros(common.NUM_CLASSES, dtype=np.float32)
        scores[7] = 0.8
        return scores


class HelperTests(unittest.TestCase):
    def test_select(self):
        self.assertEqual(common.select_classes("Aircraft; Gunshot, gunfire; 7", LABELS), [7, 40])
        self.assertEqual(len(common.select_classes("All", LABELS)), 521)
        for value in ("All", "999", "Unknown", "", ";"):
            with self.assertRaises(ValueError):
                common.select_classes(value, LABELS, live=True)

    def test_windows_match_standalone_coverage(self):
        for length in (0, 1, 8000, 15600, 15601, 23280, 40000, 105600):
            raw = np.arange(length, dtype="<f4")
            buf = common.AudioWindows()
            got = []
            data = raw.tobytes()
            for offset in range(0, len(data), 7073):
                got.extend(buf.feed(data[offset:offset+7073]))
            got.extend(buf.finish())
            expected = list(range(0, max(1, length-common.WINDOW+1), common.HOP)) if length else []
            if expected and expected[-1] + common.WINDOW < length:
                expected.append(length-common.WINDOW)
            self.assertEqual([x[0] for x in got], expected)
            for start, frame in got:
                np.testing.assert_array_equal(frame, raw[start:start+common.WINDOW])
            self.assertEqual(buf.total, length)
            self.assertLessEqual(len(buf.buf), (common.WINDOW+common.HOP)*4)

    def test_gate_respects_classes_and_cooldown(self):
        gate = common.CandidateGate(0.5)
        self.assertEqual(gate.update([7, 40], [0.8, 0.1], 0), [(7, 0.8)])
        self.assertEqual(gate.update([7, 40], [0.9, 0.7], 1), [(40, 0.7)])
        self.assertEqual(gate.update([7, 40], [0.1, 0.1], 2), [])
        self.assertEqual(gate.update([7, 40], [0.9, 0.1], 3), [])
        gate.update([7, 40], [0.1, 0.1], 4)
        self.assertEqual(gate.update([7, 40], [0.9, 0.1], 11), [(7, 0.9)])

    def test_consecutive_window_filter_and_zero_cooldown(self):
        gate = common.CandidateGate(0.5, cooldown_s=0, min_matching_windows=2)
        self.assertEqual(gate.update([7, 40], [0.8, 0.9], 0), [])
        self.assertEqual(gate.update([7, 40], [0.1, 0.9], 1), [(40, 0.9)])
        self.assertEqual(gate.update([7, 40], [0.8, 0.9], 2), [])
        self.assertEqual(gate.update([7, 40], [0.8, 0.9], 3), [(7, 0.8)])
        self.assertEqual(gate.update([7, 40], [0.8, 0.1], 4), [])
        self.assertEqual(gate.update([7, 40], [0.1, 0.9], 5), [])
        self.assertEqual(gate.update([7, 40], [0.8, 0.9], 6), [(40, 0.9)])
        self.assertEqual(gate.update([7, 40], [0.8, 0.9], 7), [(7, 0.8)])
        gate = common.CandidateGate(0.5, cooldown_s=10, min_matching_windows=2)
        for now, score, expected in [(0, .9, []), (1, .9, [(7, .9)]), (2, .1, []),
                                     (3, .9, []), (4, .9, []), (11, .9, []),
                                     (12, .1, []), (13, .9, []), (14, .9, [(7, .9)])]:
            self.assertEqual(gate.update([7], [score], now), expected)

    def test_audio_levels_unique_samples_and_silence(self):
        level = common.AudioLevels()
        self.assertIsNone(level.summary()["rms_dbfs"])
        samples = np.array([0.5, -0.5, 0.0, -1.0, 1.01], dtype="<f4")
        raw = samples.tobytes()
        for offset in range(0, len(raw), 3):
            level.feed(raw[offset:offset+3])
        result = level.summary()
        self.assertEqual(result["sample_count"], 5)
        self.assertAlmostEqual(result["peak_dbfs"], 20*np.log10(1.01), places=5)
        self.assertAlmostEqual(result["rms_dbfs"], 20*np.log10(np.sqrt(np.mean(samples**2))), places=5)
        self.assertEqual(result["near_full_scale_samples"], 2)
        self.assertEqual(result["near_full_scale_pct"], 40)
        silent = common.AudioLevels()
        silent.add(np.zeros(15600, dtype=np.float32))
        self.assertIsNone(silent.summary()["peak_dbfs"])
        self.assertEqual(silent.summary()["near_full_scale_pct"], 0)

    def test_boolean_controls_use_true_false_dropdowns(self):
        for schema, expected in (
            (actions.analyze_audio_file_schema, {"emit_alerts": "True"}),
            (actions.live_audio_detection_schema, {"emit_alerts": "True", "save_evidence_clips": "False"}),
        ):
            params = {p["name"]: p for p in schema["params"]}
            for name, default in expected.items():
                self.assertEqual(params[name]["type"], "string")
                self.assertEqual(params[name]["options"], ["True", "False"])
                self.assertEqual(params[name]["default"], default)
        for value in (True, "True", False, "False"):
            self.assertEqual(common.to_bool(value), value in (True, "True"))
        with tempfile.TemporaryDirectory() as temp:
            manager = artifacts.ArtifactManager(temp)
            enabled = operation.OperationMain(source_kind="live", emit_alerts="True",
                                              save_evidence_clips="False", artifact_manager=manager)
            disabled = operation.OperationMain(source_kind="live", emit_alerts="False",
                                               save_evidence_clips="True", artifact_manager=manager)
        self.assertTrue(enabled.emit_alerts)
        self.assertFalse(enabled.save_evidence_clips)
        self.assertFalse(disabled.emit_alerts)
        self.assertTrue(disabled.save_evidence_clips)

    def test_buffered_evidence_exact_context_and_overlap(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            recorder = common.EvidenceRecorder(root, 3, 5)
            windows = common.AudioWindows()
            starts = [8*common.HOP, 10*common.HOP, 12*common.HOP]
            length = starts[-1] + common.WINDOW + 5*common.SAMPLE_RATE + 300
            # A deterministic nonperiodic waveform makes missing/duplicate samples detectable.
            expected = np.random.default_rng(3).integers(-32000, 32000, size=length, dtype=np.int16)
            raw = (expected.astype(np.float32)/32768).astype("<f4").tobytes()
            for offset in range(0, len(raw), 7931):
                chunk = raw[offset:offset+7931]
                recorder.feed(chunk)
                for start, frame in windows.feed(chunk):
                    if start in starts:
                        recorder.start_clip(start)
                recorder.trim()
                self.assertLessEqual(len(recorder.history), (3*16000+15600)*2)
            recorder.close()
            summaries = recorder.summaries()
            self.assertEqual(len(summaries), 3)
            for start, info in zip(starts, summaries):
                self.assertEqual(info["actual_pre_s"], 3)
                self.assertEqual(info["actual_post_s"], 5)
                self.assertEqual(info["duration_s"], 8.975)
                self.assertFalse(info["pre_truncated"])
                self.assertFalse(info["post_truncated"])
                with wave.open(str(root/info["filename"]), "rb") as w:
                    self.assertEqual(w.getnframes(), 143600)
                    pcm = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2")
                np.testing.assert_array_equal(pcm, expected[start-48000:start+15600+80000])

    def test_evidence_early_start_stop_and_zero_context(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = np.linspace(-.5, .5, common.WINDOW+8000, dtype="<f4").tobytes()
            recorder = common.EvidenceRecorder(root, 3, 5)
            recorder.feed(raw[:common.WINDOW*4])
            recorder.start_clip(0)
            self.assertEqual(recorder.paths, [])  # not yet finalized
            recorder.feed(raw[common.WINDOW*4:])
            recorder.close()
            info = recorder.summaries()[0]
            self.assertTrue(info["pre_truncated"])
            self.assertTrue(info["post_truncated"])
            self.assertEqual(info["actual_pre_s"], 0)
            self.assertEqual(info["actual_post_s"], 0.5)
            self.assertEqual(info["duration_s"], 1.475)
            with wave.open(str(recorder.paths[0]), "rb") as w:
                self.assertEqual(w.getnframes(), common.WINDOW+8000)
            # Zero pre/post preserves original 0.975s evidence behavior.
            recorder = common.EvidenceRecorder(root, 0, 0)
            recorder.feed(raw)
            recorder.start_clip(0)
            recorder.close()
            self.assertEqual(recorder.summaries()[0]["duration_s"], .975)
            with wave.open(str(recorder.paths[0]), "rb") as w:
                self.assertEqual(w.getnframes(), common.WINDOW)

    def test_bundled_public_release_model_and_licenses(self):
        resources = PLUGIN / "resources"
        model = resources / "yamnet.tflite"
        with patch.dict(os.environ, {common.MODEL_ENV: ""}):
            self.assertEqual(common.model_path(), model.resolve())
        payload = model.read_bytes()
        self.assertEqual(len(payload), 4126810)
        self.assertEqual(hashlib.sha256(payload).hexdigest(),
                         "4d8b4a53282dc83ef04e3e7dbc4fbc98082e34e44ed798e16c3a0cdd4c584faf")
        self.assertIn(b"http://www.apache.org/licenses/LICENSE-2.0", payload)
        labels = common.labels_for(model)
        self.assertEqual(len(labels), 521)
        self.assertEqual(labels[0], "Speech")
        self.assertEqual(labels[329], "Aircraft")
        self.assertEqual(labels[421], "Gunshot, gunfire")
        for filename in ("LICENSE-APACHE-2.0.txt", "LICENSE-CC-BY-SA-4.0.txt", "THIRD_PARTY_NOTICES.md"):
            self.assertGreater((resources / filename).stat().st_size, 1000)
        self.assertIn('version: "1.0.0"', (PLUGIN / "plugin.yaml").read_text())

    def test_action_contracts(self):
        calls = []
        class Component:
            async def run_plugin_operation(self, component, plugin, filename, params, node_uid):
                calls.append((plugin, filename, params, node_uid))
        async def run():
            component = Component()
            for name in actions.ACTION_TAGS:
                schema = getattr(actions, name + "_schema")
                defaults = {p["name"]: p["default"] for p in schema["params"]}
                await getattr(actions, name)(component, defaults, "node1")
        asyncio.run(run())
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0][2]["source_kind"], "file")
        self.assertEqual(calls[1][2]["source_kind"], "live")
        self.assertEqual(calls[2][2]["listing"], "inputs")
        self.assertEqual(calls[3][2]["listing"], "classes")
        import inspect
        for _, filename, params, _ in calls:
            op_class = operation.OperationMain if filename == "classify_audio.py" else listing.OperationMain
            self.assertTrue(set(params).issubset(inspect.signature(op_class.__init__).parameters))


@unittest.skipUnless(shutil.which("ffmpeg"), "FFmpeg required for audio tests")
class OperationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manager = artifacts.ArtifactManager(str(self.root / "artifacts"))
        self.model = self.root / "yamnet.tflite"
        with zipfile.ZipFile(self.model, "w") as z:
            z.writestr("yamnet_label_list.txt", "\n".join(LABELS) + "\n")
        patcher = patch.dict(os.environ, {common.MODEL_ENV: str(self.model)})
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(operation, "YAMNetClassifier", FakeClassifier)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.audio = self.root / "test.wav"
        with wave.open(str(self.audio), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(44100)
            t = np.arange(44100*4) / 44100
            w.writeframes((np.sin(2*np.pi*440*t)*1000).astype("<i2").tobytes())
        self.status = []
        self.alerts = []
        self.detections = []
        self.first_detection = asyncio.Event()

    async def on_status(self, text):
        self.status.append(text)

    async def on_alert(self, payload):
        self.alerts.append(payload)

    async def on_detection(self, payload):
        self.detections.append(payload)
        self.first_detection.set()

    def create(self, **values):
        return operation.OperationMain(node_uid="node1", status_callback=self.on_status,
            alert_callback=self.on_alert, detection_callback=self.on_detection,
            artifact_manager=self.manager, **values)

    async def execute(self, op):
        self.assertTrue(await op.setup())
        try:
            await op.run()
        finally:
            await op.teardown()

    def artifact_files(self, op):
        artifact = self.manager.get_artifact(op.artifact_id)
        self.assertIsNotNone(artifact)
        self.assertEqual(artifact.operation_id, op.opid)
        folder = Path(self.manager.base_dir) / op.opid / "files"
        names = {f.name for f in artifact.files}
        return {n: folder / n for n in names}

    async def test_offline_uses_real_ffmpeg_and_artifact_manager(self):
        op = self.create(audio_file_path=str(self.audio), sound_classes="Aircraft; Gunshot, gunfire")
        await self.execute(op)
        files = self.artifact_files(op)
        data = json.loads(files["audio_detection_summary.json"].read_text())
        self.assertEqual(data["status"], "completed")
        self.assertAlmostEqual(data["audio_seconds_decoded"], 4, places=3)
        self.assertEqual(data["classes"][0]["label"], "Aircraft")
        self.assertGreater(data["classes"][0]["matching_windows"], 0)
        self.assertEqual(len(self.detections), 0)
        self.assertEqual(len(self.alerts), 1)
        self.assertFalse(self.alerts[0]["plot_pin"])
        self.assertEqual(self.alerts[0]["artifact_id"], op.artifact_id)
        with files["audio_frame_scores.csv"].open() as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), data["frames"])
        self.assertAlmostEqual(float(rows[-1]["end_s"]), 4)
        self.assertEqual(float(rows[-1]["Aircraft"]), 0.8)

    async def test_live_simulated_audio_stop_and_callbacks(self):
        op = self.create(source_kind="live", sound_classes="Aircraft; Gunshot, gunfire")
        # Replace only capture arguments; still run real paced FFmpeg decoding.
        args = common.ffmpeg_args("file", self.audio, "pulse", "default")
        args.insert(args.index("-i"), "-re")
        with patch.object(operation, "ffmpeg_args", return_value=args):
            self.assertTrue(await op.setup())
            task = asyncio.create_task(op.run())
            try:
                await asyncio.wait_for(self.first_detection.wait(), 8)
                await asyncio.wait_for(op.stop(), 6)
                await asyncio.wait_for(task, 6)
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                await op.teardown()
        self.assertEqual(len(self.detections), 1)
        self.assertFalse(self.detections[0]["location_valid"])
        self.assertNotIn("frequency_hz", self.detections[0])
        self.assertEqual(self.detections[0]["class_id"], 7)
        self.assertEqual(self.detections[0]["opid"], op.opid)
        self.assertEqual(len(self.alerts), 2)
        files = self.artifact_files(op)
        data = json.loads(files["audio_detection_summary.json"].read_text())
        self.assertEqual(data["status"], "stopped")
        self.assertEqual(data["candidate_events"], 1)
        self.assertFalse(any(n.endswith(".wav") for n in files))
        self.assertNotIn("live_frame_scores.csv", files)
        self.assertEqual(data["cooldown_s"], 10)
        self.assertEqual(data["min_matching_windows"], 1)
        self.assertFalse(op.running())

    async def test_live_all_class_log_evidence_and_finite_duration(self):
        class MultipleClassifier(FakeClassifier):
            def classify(self, frame):
                scores = super().classify(frame)
                scores[40] = 0.9
                scores[41] = 0.99  # not selected for detection
                return scores

        op = self.create(source_kind="live", sound_classes="Aircraft; Gunshot, gunfire",
                         min_matching_windows=2, cooldown_s=0, score_log="All Classes",
                         save_evidence_clips=True, duration_s=2.7,
                         position_callback=lambda: {"source": "saved", "valid": True, "stale": False,
                                                     "latitude": 12.34, "longitude": -56.78, "altitude": 100})
        args = common.ffmpeg_args("file", self.audio, "pulse", "default")
        args.insert(args.index("-i"), "-re")
        with patch.object(operation, "ffmpeg_args", return_value=args), \
                patch.object(operation, "YAMNetClassifier", MultipleClassifier):
            await self.execute(op)
        files = self.artifact_files(op)
        data = json.loads(files["audio_detection_summary.json"].read_text())
        self.assertEqual(data["status"], "completed")
        self.assertEqual(data["candidate_events"], 2)
        self.assertEqual(data["cooldown_s"], 0)
        self.assertEqual(data["min_matching_windows"], 2)
        self.assertEqual(data["evidence_clip_count"], 1)
        self.assertEqual(data["audio_levels"]["sample_count"], round(data["audio_seconds_decoded"]*16000))
        self.assertEqual(data["all_logged_class_summaries"][0]["class_id"], 41)
        self.assertEqual(len(data["all_logged_class_summaries"]), 521)
        self.assertEqual({d["class_id"] for d in self.detections}, {7, 40})
        self.assertTrue(all(d["audio_offset_s"] == 0.48 for d in self.detections))
        for d in self.detections:
            self.assertTrue(d["location_valid"])
            self.assertEqual(d["location_role"], "sensor_node")
            self.assertFalse(d["sound_source_geolocated"])
            self.assertEqual((d["latitude"], d["longitude"], d["altitude"]), (12.34, -56.78, 100))
        with files["live_frame_scores.csv"].open() as f:
            reader = csv.DictReader(f)
            self.assertEqual(len(reader.fieldnames), 526)
            rows = list(reader)
        self.assertEqual(len(rows), data["frames"])
        self.assertEqual(float(rows[1]["Class 41"]), 0.99)
        self.assertLess(float(rows[0]["rms_dbfs"]), float(rows[0]["peak_dbfs"]))
        with files["audio_candidates.csv"].open() as f:
            candidates = list(csv.DictReader(f))
        self.assertEqual(len(candidates), 2)
        for row in candidates:
            self.assertEqual(row["location_valid"], "True")
            self.assertEqual(row["location_role"], "sensor_node")
            self.assertEqual(row["location_source"], "saved")
            self.assertEqual(tuple(float(row[k]) for k in ("latitude", "longitude", "altitude")), (12.34, -56.78, 100))
        name = candidates[0]["evidence_file"]
        self.assertEqual(name, candidates[1]["evidence_file"])
        self.assertTrue(all(d["evidence_file"] == name for d in self.detections))
        with wave.open(str(files[name]), "rb") as w:
            self.assertEqual(w.getnchannels(), 1)
            self.assertEqual(w.getsampwidth(), 2)
            self.assertEqual(w.getframerate(), 16000)
            evidence = data["evidence_clips"][0]
            self.assertEqual(evidence["filename"], name)
            self.assertTrue(evidence["pre_truncated"])
            self.assertTrue(evidence["post_truncated"])
            self.assertAlmostEqual(evidence["actual_pre_s"], 0.48, places=5)
            self.assertEqual(w.getnframes(), round(evidence["duration_s"]*16000))
            self.assertGreater(w.getnframes(), 15600)
            self.assertGreater(np.max(np.abs(np.frombuffer(w.readframes(w.getnframes()), dtype="<i2"))), 0)
        self.assertEqual(data["evidence_pre_s"], 3)
        self.assertEqual(data["evidence_post_s"], 5)

    async def test_manual_stop_finalizes_pending_evidence(self):
        op = self.create(source_kind="live", sound_classes="Aircraft", save_evidence_clips=True,
                         evidence_pre_s=3, evidence_post_s=5)
        args = common.ffmpeg_args("file", self.audio, "pulse", "default")
        args.insert(args.index("-i"), "-re")
        with patch.object(operation, "ffmpeg_args", return_value=args):
            self.assertTrue(await op.setup())
            task = asyncio.create_task(op.run())
            try:
                await asyncio.wait_for(self.first_detection.wait(), 8)
                await asyncio.wait_for(op.stop(), 3)
                await asyncio.wait_for(task, 3)
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                await op.teardown()
        data = json.loads(self.artifact_files(op)["audio_detection_summary.json"].read_text())
        self.assertEqual(data["status"], "stopped")
        self.assertEqual(data["evidence_clip_count"], 1)
        evidence = data["evidence_clips"][0]
        self.assertTrue(evidence["post_truncated"])
        self.assertLessEqual(evidence["end_s"], data["audio_seconds_decoded"])
        with wave.open(str(self.artifact_files(op)[evidence["filename"]]), "rb") as w:
            self.assertEqual(w.getnframes(), round(evidence["duration_s"]*common.SAMPLE_RATE))

    async def test_live_selected_score_log_without_detection_or_audio(self):
        op = self.create(source_kind="live", sound_classes="Gunshot, gunfire",
                         score_log="Selected Classes", save_evidence_clips=True,
                         duration_s=1.8, emit_alerts=False)
        args = common.ffmpeg_args("file", self.audio, "pulse", "default")
        args.insert(args.index("-i"), "-re")
        with patch.object(operation, "ffmpeg_args", return_value=args):
            await self.execute(op)
        files = self.artifact_files(op)
        data = json.loads(files["audio_detection_summary.json"].read_text())
        self.assertEqual(data["candidate_events"], 0)
        self.assertEqual(data["evidence_clip_count"], 0)
        self.assertFalse(any(n.endswith(".wav") for n in files))
        self.assertEqual(self.detections, [])
        self.assertEqual(self.alerts, [])
        self.assertNotIn("all_logged_class_summaries", data)
        with files["live_frame_scores.csv"].open() as f:
            header = next(csv.reader(f))
        self.assertEqual(header[5:], ["Gunshot, gunfire"])

    async def test_evidence_cap_does_not_suppress_detections(self):
        class IntermittentClassifier(FakeClassifier):
            def __init__(self, path):
                super().__init__(path)
                self.calls = 0

            def classify(self, frame):
                scores = super().classify(frame)
                self.calls += 1
                if self.calls % 2 == 0:
                    scores[7] = 0
                return scores

        op = self.create(source_kind="live", sound_classes="Aircraft",
                         save_evidence_clips=True, cooldown_s=0, emit_alerts=False)
        op._validate()
        classifier = IntermittentClassifier(self.model)
        stats = common.ScoreStats([7])
        gate = common.CandidateGate(0.5, cooldown_s=0)
        output = io.StringIO()
        frame = np.zeros(common.WINDOW, dtype=np.float32)
        op._evidence_recorder = common.EvidenceRecorder(self.root, 0, 0)
        with patch.object(operation, "EVIDENCE_CLIP_LIMIT", 1):
            for n in range(5):
                op._evidence_recorder.feed(frame.tobytes() if n == 0 else frame[:common.HOP].tobytes())
                await op._process_frame(n*common.HOP, frame, classifier, stats,
                                        csv.writer(output), gate, self.root)
                op._evidence_recorder.trim()
        op._evidence_recorder.close()
        self.assertEqual(len(self.detections), 3)
        self.assertEqual(len(op._evidence_recorder.paths), 1)
        self.assertEqual(op._evidence_skipped, 2)
        rows = list(csv.reader(io.StringIO(output.getvalue())))
        self.assertTrue(rows[0][7].endswith(".wav"))
        self.assertEqual([row[7] for row in rows[1:]], ["", ""])
        self.assertEqual(len(list(self.root.glob("evidence_*.wav"))), 1)

    async def test_location_snapshot_refreshes_per_detection(self):
        snapshots = iter([
            {"valid": True, "stale": False, "source": "gpsd", "latitude": 0, "longitude": 0, "altitude": -5},
            {"valid": True, "stale": False, "source": "gpsd", "latitude": 1, "longitude": 2, "altitude": None},
            {"valid": False, "stale": True, "source": "gpsd", "latitude": 3, "longitude": 4},
        ])
        op = self.create(source_kind="live", position_callback=lambda: next(snapshots), emit_alerts=False)
        for offset in range(3):
            await op._candidate(7, "Aircraft", 0.8, offset)
        self.assertEqual(len(self.detections), 3)
        a, b, c = self.detections
        self.assertEqual((a["latitude"], a["longitude"], a["altitude"]), (0.0, 0.0, -5.0))
        self.assertTrue(a["location_valid"])
        self.assertEqual((b["latitude"], b["longitude"]), (1.0, 2.0))
        self.assertNotIn("altitude", b)
        self.assertFalse(c["location_valid"])
        self.assertNotIn("latitude", c)
        self.assertNotIn("longitude", c)

    async def test_invalid_locations_do_not_prevent_detection(self):
        def failing_position():
            raise RuntimeError("GPS unavailable")
        positions = [
            lambda: {"valid": True, "stale": True, "latitude": 1, "longitude": 2},
            lambda: {"valid": True, "latitude": float("nan"), "longitude": 2},
            lambda: {"valid": True, "latitude": 91, "longitude": 2},
            lambda: {"valid": True, "latitude": 1, "longitude": 181},
            lambda: {"valid": True, "latitude": 1},
            lambda: None,
            failing_position,
        ]
        for get_position in positions:
            op = self.create(source_kind="live", position_callback=get_position, emit_alerts=False)
            await op._candidate(7, "Aircraft", 0.8, 0.0)
            d = self.detections[-1]
            self.assertFalse(d["location_valid"])
            self.assertNotIn("latitude", d)
            self.assertNotIn("longitude", d)
            self.assertFalse(d["sound_source_geolocated"])
            self.assertEqual(op._callbacks_failed, 0)
        self.assertEqual(len(self.detections), len(positions))

    async def test_invalid_live_settings(self):
        for settings in ({"cooldown_s": -1}, {"min_matching_windows": 1.5}, {"score_log": "Unknown"},
                         {"evidence_pre_s": -1}, {"evidence_post_s": 31}, {"evidence_post_s": float("nan")}):
            op = self.create(source_kind="live", **settings)
            with self.assertRaises(ValueError):
                op._validate()

    async def test_failure_status_and_registration_failure(self):
        op = self.create(audio_file_path="/does/not/exist.wav")
        with self.assertRaisesRegex(ValueError, "Local Audio File Path"):
            await self.execute(op)
        self.assertTrue(any("Failed:" in s for s in self.status))
        op2 = self.create(audio_file_path=str(self.audio))
        with patch.object(op2, "create_artifact", return_value=""):
            with self.assertRaisesRegex(RuntimeError, "registration failed"):
                await self.execute(op2)

    async def test_class_list_uses_embedded_labels(self):
        op = listing.OperationMain(listing="classes", node_uid="node1",
                                  status_callback=self.on_status, artifact_manager=self.manager)
        await self.execute(op)
        files = self.artifact_files(op)
        with files["yamnet_classes.csv"].open() as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 521)
        self.assertEqual(rows[40]["class_label"], "Gunshot, gunfire")

    async def test_audio_input_listing(self):
        op = listing.OperationMain(listing="inputs", node_uid="node1",
                                  status_callback=self.on_status, artifact_manager=self.manager)
        await self.execute(op)
        text = self.artifact_files(op)["audio_inputs.txt"].read_text()
        self.assertIn("PULSE", text)
        self.assertIn("ALSA", text)


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    unittest.main(verbosity=2)
