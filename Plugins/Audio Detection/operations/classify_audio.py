#!/usr/bin/env python3
"""One shared classification Operation for existing audio files or live input."""
import asyncio
import csv
from contextlib import ExitStack
import json
import logging
import math
from pathlib import Path
import sys
import time

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audio_detection_common import (
    AudioLevels, AudioWindows, CandidateGate, EVIDENCE_CLIP_LIMIT, EvidenceRecorder, MODEL_NAME, NUM_CLASSES,
    PCMProcess, SAMPLE_RATE, WINDOW, HOP, ScoreStats, YAMNetClassifier, ffmpeg_args,
    model_path, select_classes, to_bool,
)
from fissure.utils.plugins.operations import Operation


class OperationMain(Operation):
    """Analyze an audio file, or monitor an authorized local microphone input."""
    def __init__(
        self, source_kind="file", audio_file_path="", input_backend="pulse",
        input_device="default", sound_classes="All", minimum_score=0.5,
        duration_s=0, emit_alerts=True, node_uid="", logger=logging.getLogger(__name__),
        status_callback=None, alert_callback=None, detection_callback=None,
        artifact_manager=None, cooldown_s=10, min_matching_windows=1,
        score_log="Off", save_evidence_clips=False, position_callback=None,
        evidence_pre_s=3.0, evidence_post_s=5.0,
    ):
        super().__init__(node_uid=node_uid, logger=logger, status_callback=status_callback,
                         alert_callback=alert_callback, detection_callback=detection_callback,
                         artifact_manager=artifact_manager, position_callback=position_callback)
        self.source_kind = str(source_kind).strip()
        self.audio_file_path = str(audio_file_path or "").strip()
        self.input_backend = str(input_backend or "").strip()
        self.input_device = str(input_device or "default").strip()
        self.sound_classes = str(sound_classes or "").strip()
        self.minimum_score = float(minimum_score)
        self.duration_s = float(duration_s)
        self.emit_alerts = to_bool(emit_alerts)
        self.cooldown_s = float(cooldown_s)
        self.min_matching_windows = float(min_matching_windows)
        self.score_log = str(score_log).strip().casefold()
        self.save_evidence_clips = to_bool(save_evidence_clips)
        self.evidence_pre_s = float(evidence_pre_s)
        self.evidence_post_s = float(evidence_post_s)
        self._evidence_recorder = None
        self._level_stats = AudioLevels()
        self._score_path = None
        self._score_writer = None
        self._score_indices = []
        self._logged_stats = None
        self._evidence_paths = []
        self._evidence_skipped = 0
        self.artifact_id = ""
        self._callbacks_failed = 0
        self._event_count = 0

    async def _status(self, message):
        self.logger.info("Audio Detection: %s", message)
        if self.status_callback:
            try:
                await asyncio.wait_for(self.status_callback(message), 1.0)
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.warning("Could not send Audio Detection status", exc_info=True)

    def _validate(self):
        if self.source_kind not in ("file", "live"):
            raise ValueError("Unsupported audio source kind.")
        if not math.isfinite(self.minimum_score) or not 0.01 <= self.minimum_score <= 1.0:
            raise ValueError("Minimum Model Score must be in [0.01, 1.0].")
        if not math.isfinite(self.duration_s) or not 0 <= self.duration_s <= 86400:
            raise ValueError("Duration must be 0–86400 seconds.")
        if self.source_kind == "file":
            source = Path(self.audio_file_path).expanduser()
            if not self.audio_file_path or not source.is_file() or source.stat().st_size == 0:
                raise ValueError("Local Audio File Path must be a nonempty file on the executing node.")
            return source.resolve()
        if not math.isfinite(self.cooldown_s) or not 0 <= self.cooldown_s <= 3600:
            raise ValueError("Detection Cooldown must be in [0, 3600] seconds.")
        if (not math.isfinite(self.min_matching_windows) or not self.min_matching_windows.is_integer()
                or not 1 <= self.min_matching_windows <= 20):
            raise ValueError("Minimum Consecutive Windows must be a whole number in [1, 20].")
        self.min_matching_windows = int(self.min_matching_windows)
        for label, value in (("Pre-Detection Duration", self.evidence_pre_s),
                             ("Post-Detection Duration", self.evidence_post_s)):
            if not math.isfinite(value) or not 0 <= value <= 30:
                raise ValueError("{} must be in [0, 30] seconds.".format(label))
        if self.score_log not in ("off", "selected classes", "all classes"):
            raise ValueError("Live Score Log must be Off, Selected Classes or All Classes.")
        if self.input_backend not in ("pulse", "alsa"):
            raise ValueError("Audio input backend must be pulse or alsa.")
        if not self.input_device:
            raise ValueError("Audio input device is required.")
        return None

    async def _callback(self, callback, payload, label):
        if callback is None:
            self._callbacks_failed += 1
            self.logger.warning("No %s callback available.", label)
            return False
        try:
            await asyncio.wait_for(callback(payload), timeout=1.0)
            return True
        except asyncio.CancelledError:
            raise
        except Exception:
            self._callbacks_failed += 1
            self.logger.warning("Audio Detection %s callback failed", label, exc_info=True)
            return False

    async def _alert(self, summary, kind, artifact_id=""):
        if not self.emit_alerts:
            return None
        payload = {
            "node_uid": self.node_uid, "operation_id": self.opid, "opid": self.opid,
            "alert_kind": kind, "alert_summary": summary, "message": summary,
            "plot_pin": False,
        }
        if artifact_id:
            payload["artifact_id"] = artifact_id
        return await self._callback(self.alert_callback, payload, "alert")

    def _detection_location(self):
        # Use the Sensor Node's canonical cached position at report time.
        # A future sound-source localization implementation can supply a
        # different location and role without changing the Detection identity.
        fields = {
            "location_valid": False,
            "location_role": "sensor_node",
            "location_source": "",
            "sound_source_geolocated": False,
        }
        try:
            position = self.position_callback()
        except Exception:
            self.logger.warning("Audio Detection position callback failed", exc_info=True)
            return fields
        if not isinstance(position, dict):
            return fields
        fields["location_source"] = str(position.get("source") or "")
        if not position.get("valid", False) or position.get("stale", False):
            return fields
        try:
            lat = float(position["latitude"])
            lon = float(position["longitude"])
        except (TypeError, ValueError, KeyError):
            return fields
        if not (math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180):
            return fields
        fields.update({"latitude": lat, "longitude": lon, "location_valid": True})
        try:
            alt = float(position.get("altitude"))
            if math.isfinite(alt):
                fields["altitude"] = alt
        except (TypeError, ValueError):
            pass
        return fields

    async def _candidate(self, class_id, label, score, start_s, evidence_file=""):
        now = time.time()
        message = "Audio candidate: {} (model score {:.2f})".format(label, score)
        location = self._detection_location()
        payload = {
            "kind": "detection", "event_type": "detection", "node_uid": self.node_uid,
            "source_id": self.node_uid, "opid": self.opid, "operation_id": self.opid,
            "detector": "audio_detection", "label": label, "description": message,
            "model": MODEL_NAME, "class_id": class_id, "model_score": score,
            "threshold": self.minimum_score, "audio_offset_s": start_s,
            "timestamp": now,
        }
        payload.update(location)
        if evidence_file:
            # The file becomes part of this Operation's managed Artifact on stop.
            payload["evidence_file"] = evidence_file
        detected = await self._callback(self.detection_callback, payload, "detection")
        alerted = await self._alert(message, "audio_detection")
        self._event_count += 1
        return now, detected, alerted, location

    async def _process_frame(self, start, frame, classifier, stats, writer, gate, directory):
        if self._stop:
            return
        if not all_finite(frame):
            raise ValueError("Audio contains nonfinite samples.")
        scores = classifier.classify(frame)
        selected = stats.add(scores, start, self.minimum_score)
        start_s = start / SAMPLE_RATE
        if self.source_kind == "file":
            writer.writerow(["{:.6f}".format(start_s),
                             "{:.6f}".format((start + len(frame)) / SAMPLE_RATE),
                             WINDOW - len(frame)] + ["{:.6f}".format(float(v)) for v in selected])
        else:
            if self._score_writer is not None:
                window_levels = AudioLevels()
                window_levels.add(frame)
                level = window_levels.summary()
                if self._logged_stats is not None:
                    self._logged_stats.add(scores, start, self.minimum_score)
                self._score_writer.writerow([
                    "{:.6f}".format(start_s), "{:.6f}".format((start + len(frame)) / SAMPLE_RATE),
                    level_text(level["rms_dbfs"]), level_text(level["peak_dbfs"]),
                    "{:.6f}".format(level["near_full_scale_pct"]),
                ] + ["{:.6f}".format(float(scores[i])) for i in self._score_indices])
            events = gate.update(stats.indices, selected, time.monotonic())
            evidence_file = ""
            for idx, score in events:
                if self._stop:
                    break
                if self._evidence_recorder is not None and not evidence_file:
                    if self._evidence_recorder.clip_count < EVIDENCE_CLIP_LIMIT:
                        evidence_file = self._evidence_recorder.start_clip(start).name
                    else:
                        self._evidence_skipped += 1
                now, detected, alerted, location = await self._candidate(
                    idx, classifier.labels[idx], score, start_s, evidence_file)
                writer.writerow(["{:.6f}".format(now), "{:.6f}".format(start_s), idx,
                                 classifier.labels[idx], "{:.6f}".format(score),
                                 detected, "" if alerted is None else alerted, evidence_file,
                                 location["location_valid"], location["location_role"], location["location_source"],
                                 location.get("latitude", ""), location.get("longitude", ""), location.get("altitude", "")])
        await asyncio.sleep(0)

    def _write_artifact(self, directory, data_path, classifier, stats, windows, elapsed, outcome, error, source):
        entries = stats.summaries(classifier.labels)
        data = {
            "status": outcome, "source_kind": self.source_kind, "source": source,
            "model": MODEL_NAME, "model_sha256": classifier.model_sha256,
            "tensorflow_version": classifier.runtime_version, "minimum_model_score": self.minimum_score,
            "sample_rate_hz": SAMPLE_RATE, "window_samples": WINDOW, "hop_samples": HOP,
            "frames": stats.frames, "audio_seconds_decoded": windows.total / SAMPLE_RATE,
            "processing_seconds": elapsed, "candidate_events": self._event_count,
            "callback_failures": self._callbacks_failed, "classes": entries,
            "note": "Model scores are not calibrated probabilities; candidates are not confirmed events.",
        }
        data["audio_levels"] = self._level_stats.summary()
        if self.source_kind == "live":
            data.update({
                "cooldown_s": self.cooldown_s,
                "min_matching_windows": self.min_matching_windows,
                "score_log": self.score_log,
                "save_evidence_clips": self.save_evidence_clips,
                "evidence_clip_limit": EVIDENCE_CLIP_LIMIT,
                "evidence_pre_s": self.evidence_pre_s,
                "evidence_post_s": self.evidence_post_s,
                "evidence_clips": self._evidence_recorder.summaries() if self._evidence_recorder is not None else [],
                "detection_location_role": "sensor_node",
                "sound_source_geolocated": False,
                "evidence_clip_count": len(self._evidence_paths),
                "evidence_candidates_without_clip_due_to_limit": self._evidence_skipped,
            })
        if self._logged_stats is not None:
            data["all_logged_class_summaries"] = self._logged_stats.summaries(classifier.labels)
        if error:
            data["error"] = error
        summary_path = directory / "audio_detection_summary.txt"
        json_path = directory / "audio_detection_summary.json"
        json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        with summary_path.open("w", encoding="utf-8") as f:
            f.write("AUDIO DETECTION — {}\n\n".format(self.source_kind.upper()))
            f.write("Source: {}\nStatus: {}\nOperation ID: {}\n".format(source, outcome, self.opid))
            f.write("Model: {} / SHA-256 {}\nTensorFlow: {}\n".format(
                MODEL_NAME, classifier.model_sha256, classifier.runtime_version))
            f.write("Audio decoded: {:.3f} s\nClassification windows: {}\nProcessing: {:.3f} s\n"
                    "Minimum score: {:.2f}\nLive candidate events: {}\nCallback failures: {}\n".format(
                        data["audio_seconds_decoded"], stats.frames, elapsed,
                        self.minimum_score, self._event_count, self._callbacks_failed))
            levels = data["audio_levels"]
            f.write("Decoded audio levels (not acoustic SPL): RMS {} dBFS; peak {} dBFS\n"
                    "Samples at/near full scale: {} / {}\n".format(
                        level_text(levels["rms_dbfs"]) or "silent/unavailable",
                        level_text(levels["peak_dbfs"]) or "silent/unavailable",
                        levels["near_full_scale_samples"], levels["sample_count"]))
            if self.source_kind == "live":
                f.write("Detection cooldown: {} s; consecutive windows: {}\n"
                        "Live score log: {}; evidence clips: {} (limit {})\n".format(
                            self.cooldown_s, self.min_matching_windows, self.score_log,
                            len(self._evidence_paths), EVIDENCE_CLIP_LIMIT))
                f.write("Detection location: valid Sensor Node position at report time, not a sound-source fix.\n")
                if self.save_evidence_clips:
                    f.write("Evidence context: {:.3f} s before / {:.3f} s after the triggering window.\n".format(
                        self.evidence_pre_s, self.evidence_post_s))
                    for clip in data["evidence_clips"]:
                        f.write("  {}: {:.3f} s (pre {:.3f} s{} / post {:.3f} s{})\n".format(
                            clip["filename"], clip["duration_s"],
                            clip["actual_pre_s"], " shortened" if clip["pre_truncated"] else "",
                            clip["actual_post_s"], " shortened" if clip["post_truncated"] else ""))
                if self._evidence_skipped:
                    f.write("Candidates without evidence due to clip limit: {}\n".format(self._evidence_skipped))
            if error:
                f.write("Error: {}\n".format(error))
            if outcome == "stopped":
                f.write("Stopped by operator; results are partial.\n")
            f.write("\nScores are model outputs, not calibrated probabilities. A candidate is not a confirmed event.\n")
            if not stats.frames:
                f.write("No classification windows processed.\n")
            elif not any(e["matching_windows"] for e in entries):
                f.write("No selected classes reached the configured score.\n")
            if stats.frames:
                f.write("\n{:43s} {:>8s} {:>8s} {:>10s} {:>9s}\n".format(
                    "Class", "Peak", "Mean", "Peak start", "Matches"))
                for e in entries[:20]:
                    f.write("{:43s} {:8.3f} {:8.3f} {:10.3f} {:9d}\n".format(
                        e["label"], e["peak_score"], e["mean_score"],
                        e["peak_start_s"], e["matching_windows"]))
            if self._logged_stats is not None and self._logged_stats.frames:
                f.write("\nTop classes across all 521 logged scores (not necessarily selected for detection):\n")
                for e in data["all_logged_class_summaries"][:10]:
                    f.write("  {:43s} peak {:.3f} at {:.3f} s\n".format(
                        e["label"], e["peak_score"], e["peak_start_s"]))
            f.write("\nFull class summaries: JSON. ")
            if self.source_kind == "file":
                f.write("Frame scores: CSV.\n")
            else:
                f.write("Emitted candidate log: CSV.\n")
                if self._score_path:
                    f.write("Live frame scores and levels: CSV.\n")
                f.write("Evidence WAVs linked by filename in candidate CSV.\n" if self._evidence_paths
                        else "No audio retained.\n")
        artifact_files = [summary_path, data_path, json_path] + self._evidence_paths
        if self._score_path:
            artifact_files.append(self._score_path)
        artifact_id = self.create_artifact(
            files=[str(path) for path in artifact_files],
            name="Audio Detection - {}".format("File Analysis" if self.source_kind == "file" else "Live Monitor"),
            artifact_type="audio_detection",
            metadata={
                "status": outcome, "source_kind": self.source_kind, "model": MODEL_NAME,
                "duration_seconds": data["audio_seconds_decoded"], "frame_count": stats.frames,
                "candidate_count": self._event_count, "minimum_model_score": self.minimum_score,
                "evidence_clip_count": len(self._evidence_paths),
                "rms_dbfs": data["audio_levels"]["rms_dbfs"],
                "peak_dbfs": data["audio_levels"]["peak_dbfs"],
                "top_class": entries[0]["label"] if stats.frames else "",
                "top_score": entries[0]["peak_score"] if stats.frames else None,
            },
        )
        if not artifact_id:
            raise RuntimeError("FISSURE Audio Detection Artifact registration failed.")
        self.artifact_id = artifact_id

    async def run(self):
        try:
            await self._run_classification()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._status("Failed: {}".format(str(exc)[:200]))
            raise

    async def _run_classification(self):
        file_path = self._validate()
        argv = ffmpeg_args(self.source_kind, file_path, self.input_backend, self.input_device)
        if not self.artifact_manager:
            raise RuntimeError("ArtifactManager is unavailable.")
        await self._status("Loading YAMNet classifier")
        classifier = await asyncio.get_running_loop().run_in_executor(None, YAMNetClassifier, model_path())
        indices = select_classes(self.sound_classes, classifier.labels, live=self.source_kind == "live")
        if self._stop:
            return
        _, files_dir = self.artifact_manager.create_operation_dir(self.opid)
        directory = Path(files_dir)
        data_path = directory / ("audio_frame_scores.csv" if self.source_kind == "file" else "audio_candidates.csv")
        source = str(file_path) if file_path else "{}:{}".format(self.input_backend, self.input_device)
        stats = ScoreStats(indices)
        windows = AudioWindows()
        gate = CandidateGate(self.minimum_score, self.cooldown_s, int(self.min_matching_windows))
        if self.source_kind == "live" and self.save_evidence_clips:
            self._evidence_recorder = EvidenceRecorder(directory, self.evidence_pre_s, self.evidence_post_s)
        begin = time.monotonic()
        outcome, error, failure = "completed", "", None
        await self._status("Analyzing audio file" if file_path else "Monitoring selected audio input")
        with ExitStack() as stack:
            handle = stack.enter_context(data_path.open("w", newline="", encoding="utf-8"))
            writer = csv.writer(handle)
            score_handle = None
            if self.source_kind == "file":
                writer.writerow(["start_s", "end_s", "padded_samples"] +
                                [classifier.labels[i] for i in indices])
            else:
                writer.writerow(["reported_unix_s", "audio_offset_s", "class_id", "class_label",
                                 "model_score", "detection_callback_completed", "alert_callback_completed",
                                 "evidence_file", "location_valid", "location_role", "location_source",
                                 "latitude", "longitude", "altitude"])
                if self.score_log != "off":
                    self._score_path = directory / "live_frame_scores.csv"
                    self._score_indices = list(range(NUM_CLASSES)) if self.score_log == "all classes" else indices
                    if self.score_log == "all classes":
                        self._logged_stats = ScoreStats(self._score_indices)
                    score_handle = stack.enter_context(self._score_path.open("w", newline="", encoding="utf-8"))
                    self._score_writer = csv.writer(score_handle)
                    self._score_writer.writerow(["start_s", "end_s", "rms_dbfs", "peak_dbfs", "near_full_scale_pct"] +
                                                [classifier.labels[i] for i in self._score_indices])
            try:
                async with PCMProcess(argv) as pcm:
                    last_data = time.monotonic()
                    last_status = last_data
                    deadline = begin + self.duration_s if self.source_kind == "live" and self.duration_s else None
                    while not self._stop and (deadline is None or time.monotonic() < deadline):
                        try:
                            raw = await pcm.read()
                        except asyncio.TimeoutError:
                            if time.monotonic() - last_data > 15.0:
                                raise RuntimeError("No audio received from FFmpeg for 15 seconds; check the input source.")
                            continue
                        if self._stop or (deadline is not None and time.monotonic() >= deadline):
                            break
                        if not raw:
                            await pcm.verify_exit()
                            if self.source_kind == "live" and not self._stop:
                                raise RuntimeError("Microphone input ended unexpectedly.")
                            if not self._stop:
                                for start, frame in windows.finish():
                                    await self._process_frame(start, frame, classifier, stats, writer, gate, directory)
                            break
                        last_data = time.monotonic()
                        self._level_stats.feed(raw)
                        if self._evidence_recorder is not None:
                            self._evidence_recorder.feed(raw)
                        for start, frame in windows.feed(raw):
                            if self._stop or (deadline is not None and time.monotonic() >= deadline):
                                break
                            await self._process_frame(start, frame, classifier, stats, writer, gate, directory)
                        if self._evidence_recorder is not None:
                            self._evidence_recorder.trim()
                        if self.source_kind == "live":
                            handle.flush()
                            if score_handle:
                                score_handle.flush()
                        if time.monotonic() - last_status >= 5.0:
                            await self._status("{} audio windows processed; {} live candidates".format(stats.frames, self._event_count))
                            last_status = time.monotonic()
                if self._stop:
                    outcome = "stopped"
                elif not stats.frames:
                    raise RuntimeError("No classification windows were processed.")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                outcome, error, failure = "failed", str(exc), exc
            finally:
                if self._evidence_recorder is not None:
                    try:
                        self._evidence_recorder.close()
                    except Exception as exc:
                        self.logger.exception("Audio evidence finalization failed")
                        if failure is None:
                            outcome, error, failure = "failed", str(exc), exc
                    self._evidence_paths = self._evidence_recorder.paths
        elapsed = time.monotonic() - begin
        # Required output registration must fail the Operation rather than hiding an error.
        self._write_artifact(directory, data_path, classifier, stats, windows, elapsed, outcome, error, source)
        if failure:
            raise failure
        await self._status("{}: {} windows, {} live candidates".format(outcome.title(), stats.frames, self._event_count))
        if self.emit_alerts:
            if file_path:
                count = sum(1 for e in stats.summaries(classifier.labels) if e["matching_windows"])
                await self._alert("Offline audio analysis {}: {} classes met score threshold (recorded audio)".format(outcome, count),
                                  "audio_analysis_result", self.artifact_id)
            else:
                await self._alert("Live audio monitor {}: {} candidate events".format(outcome, self._event_count),
                                  "audio_monitor_result", self.artifact_id)


def all_finite(frame):
    import numpy as np
    return bool(np.isfinite(frame).all())



def level_text(value):
    return "" if value is None else "{:.3f}".format(value)
