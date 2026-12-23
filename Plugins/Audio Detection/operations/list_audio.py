#!/usr/bin/env python3
"""List model classes or available audio input names on the Sensor Node."""
import asyncio
import csv
import logging
from pathlib import Path
import sys

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audio_detection_common import ffmpeg_path, labels_for, model_path
from fissure.utils.plugins.operations import Operation


class OperationMain(Operation):
    def __init__(self, listing="inputs", node_uid="", logger=logging.getLogger(__name__),
                 status_callback=None, artifact_manager=None):
        super().__init__(node_uid=node_uid, logger=logger, status_callback=status_callback,
                         artifact_manager=artifact_manager)
        self.listing = str(listing)
        self.artifact_id = ""

    async def _status(self, message):
        self.logger.info("Audio Detection: %s", message)
        if self.status_callback:
            try:
                await asyncio.wait_for(self.status_callback(message), 1.0)
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.warning("Audio Detection status callback failed", exc_info=True)

    async def _list_backend(self, backend):
        process = await asyncio.create_subprocess_exec(
            ffmpeg_path(), "-hide_banner", "-sources", backend,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        task = asyncio.create_task(process.communicate())
        try:
            for _ in range(60):
                if self._stop:
                    return "Stopped."
                if task.done():
                    output, _ = await task
                    text = output.decode(errors="replace").strip()
                    return "Exit code: {}\n{}".format(process.returncode, text or "(no sources reported)")
                await asyncio.wait({task}, timeout=0.1)
            return "Source query timed out."
        finally:
            if process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(process.wait(), 2.0)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
            await asyncio.gather(task, return_exceptions=True)

    async def run(self):
        try:
            if self.listing not in ("classes", "inputs"):
                raise ValueError("Unknown audio listing.")
            if not self.artifact_manager:
                raise RuntimeError("ArtifactManager is unavailable.")
            _, files_dir = self.artifact_manager.create_operation_dir(self.opid)
            directory = Path(files_dir)
            if self.listing == "classes":
                labels = labels_for(model_path())
                path = directory / "yamnet_classes.csv"
                with path.open("w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerow(["class_id", "class_label"])
                    writer.writerows(enumerate(labels))
                name = "YAMNet Sound Classes"
                metadata = {"class_count": len(labels)}
            else:
                path = directory / "audio_inputs.txt"
                await self._status("Listing audio inputs")
                with path.open("w", encoding="utf-8") as f:
                    f.write("AUDIO INPUTS ON EXECUTING SENSOR NODE\n\n")
                    f.write("Use 'default' or a source name from the relevant backend. Some listed "
                            "devices are virtual; availability is not proof that capture will work.\n")
                    for backend in ("pulse", "alsa"):
                        if self._stop:
                            break
                        f.write("\n{}\n{}\n".format(backend.upper(), await self._list_backend(backend)))
                    f.write("\nStatus: {}\n".format("stopped" if self._stop else "completed"))
                name = "Available Audio Inputs"
                metadata = {"status": "stopped" if self._stop else "completed"}
            self.artifact_id = self.create_artifact(files=[str(path)], name=name,
                                                    artifact_type="audio_detection", metadata=metadata)
            if not self.artifact_id:
                raise RuntimeError("Audio listing Artifact registration failed.")
            await self._status("{}: {}".format("Stopped" if self._stop else "Completed", name))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._status("Failed: {}".format(str(exc)[:200]))
            raise
