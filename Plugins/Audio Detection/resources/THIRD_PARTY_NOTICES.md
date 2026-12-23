# Third-party notices

## YAMNet TensorFlow Lite model

- Provider: Google / MediaPipe (embedded model metadata identifies MediaPipe).
- Component: `yamnet.tflite`, a fixed-input YAMNet audio event classifier.
- Upstream model: https://github.com/tensorflow/models/tree/master/research/audioset/yamnet
- MediaPipe model documentation: https://ai.google.dev/edge/mediapipe/solutions/audio/audio_classifier
- Original model download, version 1:
  https://storage.googleapis.com/mediapipe-models/audio_classifier/yamnet/float32/1/yamnet.tflite
- SHA-256: `4d8b4a53282dc83ef04e3e7dbc4fbc98082e34e44ed798e16c3a0cdd4c584faf`
- Size: 4,126,810 bytes.
- License: Apache License, Version 2.0 (as declared in the embedded
  model metadata). A full copy is provided in `LICENSE-APACHE-2.0.txt`.
  https://www.apache.org/licenses/LICENSE-2.0
- Changes: none. The binary, metadata, and associated label list are
  distributed intact as downloaded from the original versioned URL.

## AudioSet ontology and labels

YAMNet's embedded `yamnet_label_list.txt` contains the 521 class names
supported by the model, derived from the AudioSet ontology by Google Inc.
The class names are included unmodified as supplied within the upstream
model.

- Creator: Google Inc., AudioSet research team.
- Original ontology: https://research.google.com/audioset/ontology/
- Source project: https://github.com/audioset/ontology
- Licensing information: https://research.google.com/audioset/download.html
- Ontology license: Creative Commons Attribution-ShareAlike 4.0 International
  (CC BY-SA 4.0). A full copy is provided in `LICENSE-CC-BY-SA-4.0.txt`.
  https://creativecommons.org/licenses/by-sa/4.0/
- Google distributes its AudioSet dataset under CC BY 4.0; this package does
  not redistribute that dataset, training recordings, or third-party
  sample audio.

These notices concern the bundled third-party resources. The FISSURE
plugin code retains the repository's existing GPLv3 licensing.
