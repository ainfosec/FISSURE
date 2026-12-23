"""Shared local audio decoding, classification, and bounded streaming utilities."""
import asyncio
import csv
from collections import deque
import hashlib
import math
import os
from pathlib import Path
import shutil
import wave
import zipfile

import numpy as np


SAMPLE_RATE = 16000
WINDOW = 15600
HOP = 7680
NUM_CLASSES = 521
MODEL_NAME = "YAMNet"
MODEL_ENV = "FISSURE_AUDIO_DETECTION_MODEL"
PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def model_path():
    override = os.environ.get(MODEL_ENV, "").strip()
    path = Path(override).expanduser() if override else PLUGIN_ROOT / "resources" / "yamnet.tflite"
    if not path.is_file():
        raise RuntimeError("YAMNet model missing: {}. See Audio Detection README.md.".format(path))
    return path.resolve()


def labels_for(path):
    try:
        with zipfile.ZipFile(path) as z:
            name = next(n for n in z.namelist() if Path(n).name == "yamnet_label_list.txt")
            labels = z.read(name).decode("utf-8-sig").splitlines()
    except (zipfile.BadZipFile, StopIteration, KeyError):
        csv_path = PLUGIN_ROOT / "resources" / "yamnet_class_map.csv"
        if not csv_path.is_file():
            raise RuntimeError("Model has no embedded labels; supply the official class map CSV in resources.")
        with csv_path.open(encoding="utf-8-sig", newline="") as f:
            rows = sorted(csv.DictReader(f), key=lambda r: int(r["index"]))
        if [int(r["index"]) for r in rows] != list(range(NUM_CLASSES)):
            raise RuntimeError("Class map does not contain indices 0–520.")
        labels = [r["display_name"] for r in rows]
    if len(labels) != NUM_CLASSES or any(not name.strip() for name in labels):
        raise RuntimeError("Expected 521 nonempty YAMNet class labels.")
    if len(set(label.casefold() for label in labels)) != NUM_CLASSES:
        raise RuntimeError("Class names are not unique.")
    return labels


def select_classes(value, labels, live=False):
    text = str(value or "").strip()
    if text.casefold() == "all":
        if live:
            raise ValueError("Live Audio Detection requires a list of selected classes (up to 20).")
        return list(range(len(labels)))
    if not text:
        raise ValueError("Sound Classes must contain a class name or ID.")
    names = {label.casefold(): i for i, label in enumerate(labels)}
    selected = []
    for item in text.split(";"):
        item = item.strip()
        if not item:
            continue
        if item.isdecimal() and 0 <= int(item) < len(labels):
            idx = int(item)
        elif item.casefold() in names:
            idx = names[item.casefold()]
        else:
            raise ValueError("Unknown sound class {!r}; run List Audio Classes.".format(item))
        if idx not in selected:
            selected.append(idx)
    if not selected:
        raise ValueError("Select at least one class.")
    if live and len(selected) > 20:
        raise ValueError("Select at most 20 classes for live monitoring.")
    return selected


def to_bool(value):
    if isinstance(value, bool):
        return value
    if str(value).strip().lower() in ("true", "1", "yes", "on"):
        return True
    if str(value).strip().lower() in ("false", "0", "no", "off"):
        return False
    raise ValueError("Expected a Boolean value.")


def ffmpeg_path():
    executable = shutil.which("ffmpeg")
    if not executable:
        raise RuntimeError("FFmpeg was not found on the executing Sensor Node. See README.md.")
    return executable


def ffmpeg_args(source_kind, file_path, backend, device):
    args = [ffmpeg_path(), "-nostdin", "-hide_banner", "-loglevel", "error"]
    if source_kind == "live":
        args += ["-f", backend, "-i", device]
    else:
        args += ["-i", str(file_path)]
    return args + ["-vn", "-map", "0:a:0", "-ac", "1", "-ar", str(SAMPLE_RATE),
                   "-acodec", "pcm_f32le", "-f", "f32le", "pipe:1"]


class YAMNetClassifier:
    """Use the verified fixed-input float32 mobile YAMNet variant."""
    def __init__(self, path):
        self.path = path
        self.labels = labels_for(path)
        with path.open("rb") as f:
            self.model_sha256 = hashlib.sha256(f.read()).hexdigest()
        try:
            import tensorflow as tf
        except ImportError as exc:
            raise RuntimeError("TensorFlow is unavailable. Use the existing FISSURE Python environment.") from exc
        self.runtime_version = str(tf.__version__)
        self.interpreter = tf.lite.Interpreter(model_path=str(path), num_threads=2)
        self.interpreter.allocate_tensors()
        inputs = self.interpreter.get_input_details()
        outputs = self.interpreter.get_output_details()
        if len(inputs) != 1 or len(outputs) != 1:
            raise ValueError("Expected the fixed-input single-output YAMNet classifier.")
        self.input = inputs[0]
        self.output = outputs[0]
        self.shape = tuple(int(x) for x in self.input["shape"])
        if self.shape not in [(WINDOW,), (1, WINDOW)] or self.input["dtype"] != np.float32:
            raise ValueError("Expected float32 YAMNet input of 15600 samples.")
        if int(np.prod(self.output["shape"])) != NUM_CLASSES or self.output["dtype"] != np.float32:
            raise ValueError("Expected 521 float32 YAMNet scores.")

    def classify(self, frame):
        audio = np.zeros(WINDOW, dtype=np.float32)
        audio[:len(frame)] = np.clip(frame, -1.0, 1.0)
        self.interpreter.set_tensor(self.input["index"], audio.reshape(self.shape))
        self.interpreter.invoke()
        scores = np.asarray(self.interpreter.get_tensor(self.output["index"]), dtype=np.float32).reshape(-1)
        if (scores.size != NUM_CLASSES or not np.isfinite(scores).all()
                or scores.min() < -1e-6 or scores.max() > 1.000001):
            raise ValueError("Invalid YAMNet score vector.")
        return np.clip(scores, 0.0, 1.0)


class AudioWindows:
    """Bounded buffer for float32 little-endian PCM; match the standalone file test."""
    def __init__(self):
        self.buf = bytearray()
        self.base = 0
        self.next_start = 0
        self.last_start = None
        self.total = 0

    def feed(self, raw):
        self.buf.extend(raw)
        self.total = self.base + len(self.buf) // 4
        while self.next_start + WINDOW <= self.total:
            offset = (self.next_start - self.base) * 4
            frame = np.frombuffer(bytes(self.buf[offset:offset + WINDOW * 4]), dtype="<f4")
            start = self.next_start
            self.last_start = start
            self.next_start += HOP
            # Keep the previous full window until EOF for an end-aligned final window.
            remove = (start - self.base) * 4
            if remove:
                del self.buf[:remove]
                self.base = start
            yield start, frame

    def finish(self):
        if len(self.buf) % 4:
            raise ValueError("Incomplete float32 audio sample from FFmpeg.")
        if self.total == 0 or (self.last_start is not None and self.last_start + WINDOW >= self.total):
            return
        start = max(0, self.total - WINDOW)
        offset = (start - self.base) * 4
        yield start, np.frombuffer(bytes(self.buf[offset:]), dtype="<f4")


class ScoreStats:
    def __init__(self, indices):
        self.indices = indices
        n = len(indices)
        self.peaks = np.zeros(n, dtype=np.float64)
        self.sums = np.zeros(n, dtype=np.float64)
        self.peak_starts = np.zeros(n, dtype=np.float64)
        self.matches = np.zeros(n, dtype=np.int64)
        self.frames = 0

    def add(self, scores, start, threshold):
        selected = np.asarray(scores)[self.indices]
        larger = (selected > self.peaks) | (self.frames == 0)
        self.peaks[larger] = selected[larger]
        self.peak_starts[larger] = start / SAMPLE_RATE
        self.sums += selected
        self.matches += selected >= threshold
        self.frames += 1
        return selected

    def summaries(self, labels):
        order = np.argsort(-self.peaks, kind="stable")
        return [
            {"class_id": self.indices[i], "label": labels[self.indices[i]],
             "peak_score": float(self.peaks[i]) if self.frames else None,
             "mean_score": float(self.sums[i] / self.frames) if self.frames else None,
             "peak_start_s": float(self.peak_starts[i]) if self.frames else None,
             "matching_windows": int(self.matches[i])}
            for i in order
        ]


class CandidateGate:
    """One candidate on qualifying episode entry, with a per-class cooldown."""
    def __init__(self, threshold, cooldown_s=10.0, min_matching_windows=1):
        self.threshold = threshold
        self.cooldown_s = cooldown_s
        self.min_matching_windows = min_matching_windows
        self.streaks = {}
        self.last = {}

    def update(self, indices, values, now):
        emitted = []
        for idx, score in zip(indices, values):
            score = float(score)
            if score < self.threshold:
                self.streaks[idx] = 0
                continue
            count = self.streaks.get(idx, 0)
            if count == self.min_matching_windows:
                continue
            count += 1
            self.streaks[idx] = count
            if count == self.min_matching_windows and now - self.last.get(idx, -float("inf")) >= self.cooldown_s:
                self.last[idx] = now
                emitted.append((idx, score))
        return emitted


def dbfs(amplitude):
    """Null represents silence/no measurable amplitude (JSON-safe, not -inf)."""
    return 20.0 * math.log10(amplitude) if amplitude > 0 else None


class AudioLevels:
    """Compute levels from unique decoded samples, never double-count overlapping model windows."""
    def __init__(self):
        self.tail = b""
        self.samples = 0
        self.peak = 0.0
        self.sum_squares = 0.0
        self.near_full_scale = 0

    def feed(self, raw):
        data = self.tail + raw
        end = len(data) - len(data) % 4
        self.tail = data[end:]
        self.add(np.frombuffer(data[:end], dtype="<f4"))

    def add(self, frame):
        if not len(frame):
            return
        samples = np.asarray(frame, dtype=np.float64)
        if not np.isfinite(samples).all():
            raise ValueError("Audio contains nonfinite samples.")
        absolute = np.abs(samples)
        self.samples += samples.size
        self.peak = max(self.peak, float(absolute.max()))
        self.sum_squares += float(np.sum(samples * samples, dtype=np.float64))
        self.near_full_scale += int(np.count_nonzero(absolute >= 0.999))

    def summary(self):
        rms = math.sqrt(self.sum_squares / self.samples) if self.samples else 0.0
        return {
            "sample_count": int(self.samples),
            "rms_dbfs": dbfs(rms),
            "peak_dbfs": dbfs(self.peak),
            "near_full_scale_samples": self.near_full_scale,
            "near_full_scale_pct": 100.0 * self.near_full_scale / self.samples if self.samples else None,
        }


EVIDENCE_CLIP_LIMIT = 100


class EvidenceRecorder:
    """Keep a bounded PCM16 history and stream overlapping evidence clips to disk.

    Sample offsets use the same decoded 16 kHz stream as AudioWindows. Feed
    each raw chunk before processing its windows, then trim history after all
    those windows have been processed. Pending clips never extend past data
    actually received by the Operation.
    """
    def __init__(self, directory, pre_s, post_s):
        self.directory = Path(directory)
        self.pre_samples = round(pre_s * SAMPLE_RATE)
        self.post_samples = round(post_s * SAMPLE_RATE)
        self.history = bytearray()
        self.history_start = 0
        self.total_samples = 0
        self.tail = b""
        self.clips = []

    @property
    def clip_count(self):
        return len(self.clips)

    @property
    def paths(self):
        return [clip["path"] for clip in self.clips if clip["handle"] is None and not clip["failed"]]

    def _discard(self, clip):
        clip["failed"] = True
        handle = clip["handle"]
        clip["handle"] = None
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass
        try:
            clip["path"].unlink()
        except FileNotFoundError:
            pass

    def _finish(self, clip):
        handle = clip["handle"]
        if handle is None:
            return
        try:
            handle.close()
        except Exception:
            self._discard(clip)
            raise
        clip["handle"] = None

    def _append(self, clip, chunk_start, pcm):
        if clip["handle"] is None:
            return
        available_end = chunk_start + len(pcm) // 2
        start = max(chunk_start, clip["written_until"])
        end = min(available_end, clip["target_end"])
        if end > start:
            if start != clip["written_until"]:
                self._discard(clip)
                raise RuntimeError("Discontinuous evidence audio.")
            try:
                clip["handle"].writeframesraw(pcm[(start-chunk_start)*2:(end-chunk_start)*2])
                clip["written_until"] = end
            except Exception:
                self._discard(clip)
                raise
        if clip["written_until"] >= clip["target_end"]:
            self._finish(clip)

    def feed(self, raw):
        data = self.tail + raw
        end = len(data) - len(data) % 4
        self.tail = data[end:]
        if not end:
            return
        samples = np.frombuffer(data[:end], dtype="<f4")
        if not np.isfinite(samples).all():
            raise ValueError("Audio contains nonfinite samples.")
        pcm = np.clip(np.rint(samples.astype(np.float64) * 32768), -32768, 32767).astype("<i2").tobytes()
        start = self.total_samples
        self.total_samples += len(pcm) // 2
        self.history.extend(pcm)
        for clip in self.clips:
            if clip["handle"] is not None:
                self._append(clip, start, pcm)

    def trim(self):
        # Keep the entire pre-context of the earliest possible next window.
        keep_from = max(0, self.total_samples - self.pre_samples - WINDOW)
        remove = max(0, keep_from - self.history_start)
        if remove:
            del self.history[:remove*2]
            self.history_start += remove

    def start_clip(self, trigger_start):
        trigger_end = trigger_start + WINDOW
        if trigger_start < self.history_start or trigger_end > self.total_samples:
            raise RuntimeError("Triggering audio window is missing from the evidence buffer.")
        requested_start = trigger_start - self.pre_samples
        clip_start = max(self.history_start, 0, requested_start)
        path = self.directory / "evidence_{:010d}.wav".format(trigger_start)
        handle = wave.open(str(path), "wb")
        clip = {
            "path": path, "handle": handle, "failed": False,
            "requested_start": requested_start, "start": clip_start,
            "trigger_start": trigger_start, "trigger_end": trigger_end,
            "target_end": trigger_end + self.post_samples, "written_until": clip_start,
        }
        self.clips.append(clip)
        try:
            handle.setnchannels(1)
            handle.setsampwidth(2)
            handle.setframerate(SAMPLE_RATE)
            self._append(clip, self.history_start, self.history)
        except Exception:
            self._discard(clip)
            raise
        return path

    def close(self):
        failure = None
        for clip in self.clips:
            try:
                self._finish(clip)
            except Exception as exc:
                if failure is None:
                    failure = exc
        self.history.clear()
        self.tail = b""
        self.history_start = self.total_samples
        if failure is not None:
            raise failure

    def summaries(self):
        return [
            {
                "filename": clip["path"].name,
                "start_s": clip["start"] / SAMPLE_RATE,
                "end_s": clip["written_until"] / SAMPLE_RATE,
                "duration_s": (clip["written_until"] - clip["start"]) / SAMPLE_RATE,
                "trigger_start_s": clip["trigger_start"] / SAMPLE_RATE,
                "trigger_end_s": clip["trigger_end"] / SAMPLE_RATE,
                "actual_pre_s": (clip["trigger_start"] - clip["start"]) / SAMPLE_RATE,
                "actual_post_s": max(0, clip["written_until"] - clip["trigger_end"]) / SAMPLE_RATE,
                "pre_truncated": clip["start"] > clip["requested_start"],
                "post_truncated": clip["written_until"] < clip["target_end"],
            }
            for clip in self.clips if clip["handle"] is None and not clip["failed"]
        ]


class PCMProcess:
    """Own exactly one FFmpeg process; bound stderr memory and clean up on Stop."""
    def __init__(self, argv):
        self.argv = argv
        self.process = None
        self.stderr_task = None
        self.stderr_tail = deque(maxlen=8)

    async def __aenter__(self):
        self.process = await asyncio.create_subprocess_exec(
            *self.argv, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        self.stderr_task = asyncio.create_task(self._drain())
        return self

    async def _drain(self):
        while True:
            data = await self.process.stderr.read(4096)
            if not data:
                return
            self.stderr_tail.append(data)

    async def read(self):
        return await asyncio.wait_for(self.process.stdout.read(65536), 0.25)

    async def verify_exit(self):
        code = await asyncio.wait_for(self.process.wait(), 3.0)
        await self.stderr_task
        if code:
            detail = b"".join(self.stderr_tail).decode(errors="replace").strip()
            raise RuntimeError("FFmpeg exited {}: {}".format(code, detail[-400:]))

    async def __aexit__(self, exc_type, exc, tb):
        if self.process.returncode is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass
            # Drain remaining chunks while waiting, so a full stdout pipe
            # does not prevent process termination. Discard rather than retain.
            async def discard_stdout():
                while await self.process.stdout.read(65536):
                    pass
            drain = asyncio.create_task(discard_stdout())
            try:
                try:
                    await asyncio.wait_for(self.process.wait(), 2.0)
                except asyncio.TimeoutError:
                    try:
                        self.process.kill()
                    except ProcessLookupError:
                        pass
                    await self.process.wait()
            finally:
                await asyncio.gather(drain, return_exceptions=True)
        if self.stderr_task:
            await asyncio.gather(self.stderr_task, return_exceptions=True)
