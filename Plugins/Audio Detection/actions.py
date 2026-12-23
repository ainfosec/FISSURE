#!/usr/bin/env python3
"""Expose audio analysis and monitoring through the normal FISSURE Action path."""
from typing import Any, Dict

from fissure.Sensor_Node.SensorNode import SensorNode


PLUGIN_NAME = "Audio Detection"
ACTION_TAGS = {
    "analyze_audio_file": ["All"],
    "live_audio_detection": ["All", "tactical.detection", "media.audio"],
    "list_audio_inputs": ["All"],
    "list_audio_classes": ["All"],
}
ACTION_HARDWARE = {}

analyze_audio_file_schema = {
    "params": [
        {"name": "audio_file_path", "label": "Local Audio File Path", "type": "string", "default": "",
         "description": "Existing audio file on the executing Sensor Node."},
        {"name": "sound_classes", "label": "Sound Classes", "type": "string", "default": "All",
         "description": "All, or exact YAMNet labels/zero-based class IDs separated by semicolons. Use List Audio Classes for names."},
        {"name": "minimum_score", "label": "Minimum Model Score", "type": "number", "default": 0.5,
         "min": 0.01, "max": 1.0, "step": 0.05, "decimals": 2,
         "description": "Exploratory classification score, not a probability or validated alarm threshold."},
        {"name": "emit_alerts", "label": "Completion Alert", "type": "string", "options": ["True", "False"], "default": "True",
         "description": "Report that offline analysis completed; never emit detections as if a past recording were live."},
    ]
}

live_audio_detection_schema = {
    "params": [
        {"name": "input_backend", "label": "Audio Input Backend", "type": "string",
         "options": ["pulse", "alsa"], "default": "pulse",
         "description": "PulseAudio (including PipeWire Pulse compatibility) or ALSA on the executing node."},
        {"name": "input_device", "label": "Audio Input Device", "type": "string", "default": "default",
         "description": "Default input or exact source name from List Audio Inputs."},
        {"name": "sound_classes", "label": "Sound Classes", "type": "string",
         "default": "Aircraft; Gunshot, gunfire",
         "description": "Select exact YAMNet labels or IDs separated by semicolons, up to 20 classes. Use List Audio Classes."},
        {"name": "minimum_score", "label": "Minimum Model Score", "type": "number", "default": 0.5,
         "min": 0.01, "max": 1.0, "step": 0.05, "decimals": 2,
         "description": "Exploratory score threshold; classification is a candidate observation, not a confirmed event."},
        {"name": "cooldown_s", "label": "Detection Cooldown (s)", "type": "number", "default": 10,
         "min": 0, "max": 3600, "step": 1, "decimals": 0,
         "description": "Minimum time between emitted candidates for the same class. 0 disables the cooldown, but each matching episode still emits only once."},
        {"name": "min_matching_windows", "label": "Minimum Consecutive Windows", "type": "number", "default": 1,
         "min": 1, "max": 20, "step": 1, "decimals": 0,
         "description": "Require this many consecutive matching 0.975 s windows (0.48 s hop) before emitting a candidate. Use 1 for short impulsive sounds."},
        {"name": "score_log", "label": "Live Score Log", "type": "string",
         "options": ["Off", "Selected Classes", "All Classes"], "default": "Off",
         "description": "Optionally save scores and levels for every live window; All Classes logs all 521 scores without enabling additional detections."},
        {"name": "save_evidence_clips", "label": "Save Evidence Clips", "type": "string", "options": ["True", "False"], "default": "False",
         "description": "Opt-in audio recording: save the triggering window with configured before/after audio, up to 100 unique clips per session. May contain private speech."},
        {"name": "evidence_pre_s", "label": "Pre-Detection Duration (s)", "type": "number", "default": 3.0,
         "min": 0, "max": 30, "step": 0.5, "decimals": 1,
         "description": "Audio preceding the start of the triggering model window, if Save Evidence Clips is enabled. Shortened if the session just started."},
        {"name": "evidence_post_s", "label": "Post-Detection Duration (s)", "type": "number", "default": 5.0,
         "min": 0, "max": 30, "step": 0.5, "decimals": 1,
         "description": "Audio following the end of the triggering model window, if Save Evidence Clips is enabled. Shortened on Stop or session end."},
        {"name": "duration_s", "label": "Duration (s)", "type": "number", "default": 0,
         "min": 0, "max": 86400, "step": 1, "decimals": 0,
         "description": "0 continuously monitors until this Action is stopped."},
        {"name": "emit_alerts", "label": "Emit Alerts", "type": "string", "options": ["True", "False"], "default": "True",
         "description": "Also notify the operator of candidate sound events. Structured Detections and a summary Artifact are always produced."},
    ]
}
list_audio_inputs_schema = {"params": []}
list_audio_classes_schema = {"params": []}


async def analyze_audio_file(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    values = dict(parameters or {})
    values["source_kind"] = "file"
    await component.run_plugin_operation(component, PLUGIN_NAME, "classify_audio.py", values, node_uid)


async def live_audio_detection(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    values = dict(parameters or {})
    values["source_kind"] = "live"
    await component.run_plugin_operation(component, PLUGIN_NAME, "classify_audio.py", values, node_uid)


async def list_audio_inputs(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    values = dict(parameters or {})
    values["listing"] = "inputs"
    await component.run_plugin_operation(component, PLUGIN_NAME, "list_audio.py", values, node_uid)


async def list_audio_classes(component: SensorNode, parameters: Dict[str, Any], node_uid: str = "") -> None:
    values = dict(parameters or {})
    values["listing"] = "classes"
    await component.run_plugin_operation(component, PLUGIN_NAME, "list_audio.py", values, node_uid)
