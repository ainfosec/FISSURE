# Audio Detection

Version 1.0.0 (first public release) — exploratory general-purpose environmental sound classification
using the official 521-class YAMNet TensorFlow Lite audio classifier. This
plugin is independent of Audio Transcription (Whisper); it does not convert
speech into text.

## Actions

| Action | Purpose | Results |
|---|---|---|
| Analyze Audio File | Classify an existing recording on the executing Sensor Node, with all or selected classes | Artifact with TXT summary, JSON class statistics, CSV scores for every window; optional offline completion Alert |
| Live Audio Detection | Continuously classify a selected microphone source; set duration to zero to run until stopped | Candidate Detections, optional candidate Alerts, final Artifact with summary TXT/JSON and candidate CSV; optional live score CSV and WAV evidence |
| List Audio Inputs | Discover available PulseAudio and ALSA source names on the executing node | TXT Artifact |
| List Audio Classes | Read the model's 521 labels and zero-based class IDs | CSV Artifact |

All Actions are available in the general Action context. Live Audio Detection
also has the tactical detection and audio media context tags. Results use the
existing Operation and ArtifactManager, Alert and Detection callback paths.

Select classes by exact label (case insensitive) or zero-based class ID;
separate selections with semicolons, since labels can contain commas. Examples:
`Aircraft; Propeller, airscrew`, `Gunshot, gunfire`, `Dog; Bark; Siren`.
Offline analysis accepts `All` (default). Live monitoring requires explicit
selection of up to 20 classes. The default live selection is
`Aircraft; Gunshot, gunfire`. The default minimum score is 0.50. These are
initial experimental settings, not validated operating thresholds. The
following controls are available for live monitoring. Completion Alert,
Emit Alerts and Save Evidence Clips use True/False combo boxes. Both
Boolean and string inputs are accepted for compatibility with saved Actions.

| Live parameter | Default | Behavior |
|---|---|---|
| Detection Cooldown (s) | 10 | Per class, based on elapsed monotonic time; 0 removes the cooldown but a matching episode still emits once. |
| Minimum Consecutive Windows | 1 | Number of consecutive at-or-above-threshold windows before a candidate qualifies. A lower score resets the streak. Keep at 1 for short impulsive sounds; 2 or more may help suppress brief false positives for sustained sounds. |
| Live Score Log | Off | Selected Classes logs the selected score columns per window. All Classes logs all 521 scores while only selected classes may generate Detections or Alerts. Includes per-window digital RMS/peak and percentage near full scale. |
| Save Evidence Clips | False | Opt-in: retain the triggering model window and the configured context as mono, 16 kHz, PCM16 WAV. Multiple candidates in the same window share one clip. |
| Pre-Detection Duration (s) | 3.0 | 0–30 seconds before the start of the qualifying 0.975 s model window. |
| Post-Detection Duration (s) | 5.0 | 0–30 seconds after the end of the qualifying model window. |

A qualified episode emits at most once. If its qualification occurs during
cooldown, it is suppressed, not deferred. The streak must reset before another
candidate. For example, three consecutive windows cover about 1.935 s of
overlapping audio, not three independent 0.975 s events.

The session summary for both file and live audio now includes RMS and peak
in dBFS, sample count, and samples with absolute amplitude >= 0.999 of digital
full scale. These metrics count each decoded sample once, including any
resampled audio decoded but not yet classified at Stop. They do not measure
acoustic SPL, distance, hardware gain, or conclusively identify analog
clipping. Resampling can cause peaks beyond full scale. A silent stream has
null dBFS in JSON and blank dBFS values in CSV.

Live score logs are streamed to disk, not retained in memory. All Classes
also adds full 521-class summaries to JSON and the top ten to TXT, separately
from selected-class detection statistics. All-class logs can grow by roughly
35 MB per hour before compression; use a finite duration or monitor disk
space for long tests. Off means no per-window score CSV, not no candidate log.

Evidence is disabled by default. Save clips only when authorized to capture
ambient audio, including any nearby conversation. A session retains at most
100 unique evidence WAVs; subsequent candidates still produce ordinary
Detections and optional Alerts, but have no clip reference. At the default settings, each full clip is 8.975 seconds (3 + 0.975 + 5) and 287,244 bytes
including its WAV header, or about 28.7 MB total at the cap. At the maximum
30 seconds on either side, the cap allows about 195 MB total. The TXT/JSON
summary reports candidates omitted due to the cap. Each candidate's CSV row
and Detection identify its evidence filename, if saved.

When evidence is enabled, a bounded rolling PCM16 sample history is kept in
memory. Pre-context is taken from that history and post-context is appended
to the WAV as new audio arrives. The clip times are based on sample offsets
in the same decoded stream used by YAMNet, not callback wall-clock latency.
Multiple labels triggering in the same model window share their clip; clips
from distinct windows can overlap. Detections and Alerts are reported
immediately without waiting for the post-context. No continuous recording is
written when no candidate qualifies. If evidence is disabled there is no
evidence history or WAV capture.

WAVs are finalized and registered together with the normal session Artifact
upon Stop or completion; a live filename is not an Artifact ID or a delivery
receipt. If a candidate occurs near the beginning or end of a session, the
clip may be shorter than the requested interval. The monitor does not keep
capturing after Stop to fill it, or pad it with silence. TXT and JSON show
actual pre/post durations and JSON includes per-clip filenames, offsets,
duration and truncation flags. Set both durations to zero to reproduce the
old 0.975-second clips. Previously saved Actions that enabled evidence
without the new parameters use the new 3/5-second defaults.

## Manual prerequisites (no installer changes)

The plugin setup hooks deliberately do nothing. Neither the FISSURE installer
nor shared host packages are modified. Run the following on the **executing
Sensor Node**, using the same Python environment used to start FISSURE:

```bash
python3 -c 'import tensorflow as tf, numpy as np; print(tf.__version__, np.__version__)'
ffmpeg -version
ffmpeg -hide_banner -devices
ffmpeg -hide_banner -sources pulse
ffmpeg -hide_banner -sources alsa
```

The model runs locally on CPU; CUDA, TensorRT, a GPU, tensorflow-hub, and
sounddevice are not required for this implementation. NumPy is used for samples
and scores. FFmpeg must support pulse or ALSA for live input; it is also used
to decode recordings. FISSURE's Ubuntu 20.04 and 24.04 installers already
include FFmpeg and tensorflow-cpu at the reviewed revision. Actual installed
versions and audio access depend on the node. If a dependency is missing,
potential manual commands for a compatible Ubuntu/Python environment are:

```bash
sudo apt-get install -y ffmpeg
python3 -m pip install tensorflow-cpu
```

Use the node's existing managed Python environment and compatible versions.
Do not upgrade a working TensorFlow environment or use system pip overrides
just for this plugin. TensorFlow 2.13.0 has already worked in the standalone
YAMNet test on the reference laptop. FFmpeg uses the ordinary audio permissions
of the running Sensor Node; no privileged capture or sudo is needed from the
Action. PulseAudio (including PipeWire's Pulse compatibility service) needs
access to the user's audio session.

### Deployment and model

Place the entire `Audio Detection/` directory under `FISSURE/Plugins/`.
The complete public 1.0.0 release already includes the tested official
YAMNet model, its embedded label list, and third-party license/notice
files. For distributed operation, deploy the entire plugin directory to
the executing Sensor Node; the model travels with the package.
No separate model download is needed on a normal installation.

If updating from a locally tested development snapshot (previously labeled
1.0.0 through 1.2.0), stop running Actions and replace the development
plugin files with this public 1.0.0 release. Restart or refresh FISSURE as
needed to load the public manifest and Action schema. If deployment relies
on a plugin version comparison, explicitly replace/redeploy the development
copy despite its higher temporary version number.

The bundled binary is the exact unmodified model published at the versioned
MediaPipe URL. Its SHA-256 matches the model used in the development team's
successful recorded and live audio trials. To verify it from the FISSURE
checkout:

```bash
sha256sum "Plugins/Audio Detection/resources/yamnet.tflite"
```

Expected SHA-256:
`4d8b4a53282dc83ef04e3e7dbc4fbc98082e34e44ed798e16c3a0cdd4c584faf`.

If the model is accidentally removed, restore it from the release archive
or download the same pinned version manually:

```bash
FISSURE_ROOT="$HOME/FISSURE"
wget -O "$FISSURE_ROOT/Plugins/Audio Detection/resources/yamnet.tflite" \
  https://storage.googleapis.com/mediapipe-models/audio_classifier/yamnet/float32/1/yamnet.tflite
```

Use the fixed-input float32 model variant (15,600 mono samples, 16 kHz,
521 output scores, embedded label file), not a differently shaped YAMNet
SavedModel. An optional environment variable
`FISSURE_AUDIO_DETECTION_MODEL` can point to an absolute model path if set
before starting the Sensor Node. For a variant without embedded labels, the
official class map may be provided at `resources/yamnet_class_map.csv`:
https://github.com/tensorflow/models/blob/master/research/audioset/yamnet/yamnet_class_map.csv

See `resources/THIRD_PARTY_NOTICES.md`, `resources/LICENSE-APACHE-2.0.txt`
and `resources/LICENSE-CC-BY-SA-4.0.txt` for upstream attribution and
license terms for the model and associated AudioSet labels. The release
contains no third-party sample audio or training recordings.

## First validation sequence

1. Start or refresh the local FISSURE plugin inventory after placing the
   folder. Verify the four Actions appear.
2. Run **List Audio Classes**; open its CSV Artifact and verify 521 data rows.
3. Run **Analyze Audio File**, with the full path to the existing
   `~/yamnet-test/samples/drone.wav`, Sound Classes = `All`, Minimum Model
   Score = `0.5`. The standalone baseline was 230 windows, Aircraft peak
   approximately 0.941, Vehicle approximately 0.957. Compare TXT/JSON and CSV,
   and verify that the Alert describes an offline analysis, not a live event.
4. Repeat on the existing gunfire.ogg and helicopter.ogg. Compare to the
   standalone baseline: gunfire 31 windows, Gunshot, gunfire peak about 0.984;
   helicopter 94 windows, Aircraft peak about 0.668. The clip labels are not
   field validation or confirmation that the classifier will recognize these
   sounds at range.
5. Run a selected-class file analysis (e.g. `Aircraft; Propeller, airscrew`)
   and verify the CSV contains only the selected score columns.
6. Run **List Audio Inputs**; select a real input from its listing. Some
   devices are virtual or unavailable to the Node's current session.
7. When convenient, run **Live Audio Detection** with Default input
   (`pulse`, `default`), a benign environmental class such as `Speech`,
   Duration = 20 seconds, and threshold = 0.5. Confirm Detections and Alerts
   only when appropriate, then check the final Artifact. Try `alsa` and its
   actual device name if PulseAudio is unavailable.
8. Run again with Duration = 0 and stop the Action manually. Verify it
   releases the microphone, produces a partial summary and can restart.

### Live feature validation

On the actual Sensor Node, use PulseAudio/default, Sound Classes =
`Speech; Tap; Knock; Thump, thud`, Minimum Model Score = 0.5, Detection
Cooldown = 2, Minimum Consecutive Windows = 2, Live Score Log = All Classes,
Duration = 25, Emit Alerts = True. Speak an authorized short sentence twice,
with several seconds of quiet between; tap near the microphone if convenient.
Enable Save Evidence Clips only if comfortable retaining the triggered
window(s). Check that:

- per-window CSV has 521 score columns plus five timing/level columns;
- only selected classes appear as Detections, even when other classes score higher;
- summary TXT/JSON includes audio levels and the top logged classes;
- detection and alert timing respects the streak and cooldown;
- each saved WAV is mono 16 kHz PCM16; with the two context durations set
  to zero, it is 0.975 s. The CSV reference resolves within the downloaded
  Artifact, and the Detection includes that filename;
- finite duration and manual Stop both finalize the Artifact;
- with defaults (Off/False), no per-window live score CSV or WAV is saved.

During development, all four Actions ran on the reference Sensor Node.
All 119,830 drone-file scores matched the standalone test. Live Speech
Detections and both candidate/completion Alerts appeared in FISSURE.
A later trial produced 48 windows, all 521 scores, 3 Speech candidates
with completed callbacks, 3 valid WAV evidence files, level statistics and
timed completion; the dog was strongly classified but not selected for
Detections. Buffered evidence was also tested successfully by the operator.
The public version is reset to 1.0.0 and retains these capabilities.

### Map validation

Repeat a short live Speech test with the local node's existing valid
configured position. Verify the Detection appears at the Sensor Node's map
position, its details show the location role/source and coordinates, and the
candidate CSV agrees. With no valid node position, Detections and Alerts
should still be reported without a map location. Do not publish private
location details in a public demo.

### Buffered evidence validation

Run Live Audio Detection on a valid local microphone, Sound Classes =
`Speech`, Minimum Model Score = 0.5, Minimum Consecutive Windows = 1,
Duration = 25, Save Evidence Clips = True, Pre-Detection Duration = 3,
Post-Detection Duration = 5. Wait about 5 seconds, speak a short authorized
phrase, and allow at least 6 seconds of further capture before stopping.
A full evidence clip should be 143,600 samples (8.975 s) with 3.0 s of
pre-context and 5.0 s of post-context in the summary JSON. Repeat and stop
immediately after a Detection; the shorter WAV must remain valid and have
`post_truncated: true`. Early detections can show `pre_truncated: true`.
Repeat with both durations zero to verify the original duration, and leave
Save Evidence Clips disabled when private audio must not be retained.

An automated baseline test is included:

```bash
cd "$FISSURE_ROOT"
python3 'Plugins/Audio Detection/tests/test_audio_detection.py' -v
```

Tests exercise real FFmpeg decoding, a paced live-input simulation, actual
FISSURE Operation and ArtifactManager classes, cancellation, schema dispatch,
class selection, consecutive-window/cooldown filtering, level statistics,
selected/all score logging, evidence WAV format/association, exact buffered
pre/post sample coverage and overlap, partial clips at Stop or timed completion,
and error cases. The model inference and transports are mocked. Real TensorFlow inference with your model and live microphone
hardware must still be tested on the node.

## Implementation notes and limitations

FFmpeg converts the first audio stream to 16 kHz mono float32 PCM without
added gain normalization. The classifier processes 0.975-second windows with
0.48-second hops. File analysis matches the reference standalone script,
including an end-aligned full window or zero padding for very short
recordings. Live analysis processes complete windows only. The live CSV
contains candidate reports and callback completion flags; the JSON includes
class statistics across all processed windows. Alert and Detection callbacks
use the existing FISSURE framework; a completed callback is not an
end-to-end delivery receipt. No source location, bearing, RF frequency or
Target is inferred from mono audio. A live Detection carries the
executing Sensor Node's valid cached position at report time, obtained from
the framework's position callback. The `location_role: sensor_node` and
`sound_source_geolocated: false` fields distinguish this observation point
from a sound-source fix. The position source (saved, gpsd, etc.) is recorded
when available. The same validity, role, source and coordinates are appended
to the session candidate CSV. Missing, stale, invalid or out-of-range
positions leave the Detection non-geolocated; no coordinates are invented.
Future acoustic localization may supply a source position instead. Alerts
remain non-map-pin notifications, and recorded file analysis does not generate
live Detections. Redact private Sensor Node coordinates when sharing
artifacts or video publicly. Normal Operation stop and finite duration finalize a session
Artifact; a process or host crash may leave unregistered partial output.

YAMNet is a general AudioSet classifier, not a purpose-trained drone
identification or gunshot verification system. For drones, aircraft-related
and propeller labels are proxies and may also match other machinery or
aircraft. Gunshot-like events may be confused with other impulsive sounds.
Model scores are not calibrated probabilities, and no detection range,
direction, reliability or false-alarm rate is established. Use authorized
recordings and benign microphone tests first. This plugin is not an emergency
alerting or safety-critical detection system.

Reviewed against FISSURE Python3 commit
`0b115516b4d5e109ba8df78e1725322a127f16bb`, including AGENTS.md, docs/ai,
Read the Docs plugin pages, and the existing Audio Transcription, Base and
Dummy packages. No framework changes are required for this initial package.
