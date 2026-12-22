============================
Camera and Audio Integration
============================

FISSURE's Base plugin includes photo/video capture and media
streaming Operations. Audio and video devices can complement
RF observations by providing additional context from a Sensor
Node. Software-only processing capabilities, such as the Audio
Transcription plugin, can also operate on compatible saved
media files.

Local or Remote Media Devices
=============================

A node running media Actions needs access to the actual camera
or audio source, with the appropriate Linux and user
permissions. Video streaming uses a Video4Linux device, such as
``/dev/video0``; the actual assigned device must be checked
on the executing node. The available capture formats, resolutions
and frame rates depend on the device.

Camera, microphone and radio devices are separate resources.
When scheduling concurrent Actions, review which physical input
each uses and whether the operating system and device allow
multiple readers. Obtain authorization before capturing media.

Video Streaming
===============

The Base plugin's ``stream_video.py`` Operation starts a
GStreamer RTSP server on the executing node. It uses the
GStreamer RTSP Server Python bindings and the required
source, conversion, encoding and payload elements.

The implementation exposes camera device, source format
(YUY2 or MJPG), dimensions, frame rate, H.264 bitrate and RTSP
port as configuration parameters. It streams H.264 video
with AAC audio from the available audio source, packaged in
separate RTP tracks in the RTSP session. The default endpoint
uses port 8554 and path ``/fissure``.

A client must be able to reach the node's advertised RTSP
endpoint to view the stream. When the Operation emits a
supported TAK video message, the hub represents the video
connection in CoT; the CoT message announces the endpoint,
rather than transporting the video frames through the hub.

The Operation's teardown releases its RTSP server/session
resources. A displayed announcement may outlive the actual
stream, so verify live connectivity and actual playback rather
than relying on a map item.

Audio Streaming
===============

The separate ``stream_audio.py`` Operation launches a
GStreamer pipeline with an audio source, conversion and
Opus encoding, RTP payload and a UDP destination. Configure
the intended reachable destination, port and relevant source
parameters, and use a compatible receiver. This audio-only
path is distinct from the AAC audio track included with RTSP
video. The Operation manages its subprocess lifecycle and
stops the pipeline during teardown.

These media paths require network capacity and device
permissions appropriate to the selected media. Review access
controls and network protection before deploying a stream.
Do not assume that the plain RTSP/RTP transport supplies
end-to-end access control or encryption.

Saved Audio and Artifacts
=========================

Media capture and file-oriented software processing are
separate from live streaming. The Audio Transcription plugin
uses local transcription software to process a compatible
audio file and create a managed transcript Artifact. Use
its input and output selection with the node's actual local
files or accessible managed Artifacts. See
:doc:`../plugins/catalog` for the included plugin summary
and :doc:`../architecture/artifacts` for Artifact management.

.. SCREENSHOT TODO: Media-related Action configuration and a compatible
   viewer displaying the corresponding stream or saved Artifact.
