=========================
Listening Posts Workspace
=========================

Listening Posts allow FISSURE to receive external notifications and events,
including messages produced by other tools, sensors and applications.
Unlike an Action executing on a selected Sensor Node, a Listening Post
is hosted and managed by HIPRFISR. It can add external observations to the
framework's alert and Target history context.

.. SCREENSHOT TODO: Listening Posts with several configured source types,
   status, details and activity messages.

Supported Sources
=================

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Type
     - Source
   * - Meshtastic
     - Messages received by an attached Meshtastic device.
   * - ZMQ SUB
     - Messages from a ZeroMQ publisher, optionally filtered by topic.
   * - Website Poller
     - Periodic polling of an HTTP endpoint.
   * - Serial Port
     - Data from a configured serial connection.
   * - TCP/UDP
     - Messages received through a configured network listener.
   * - Filesystem
     - New matching files in a directory or changes to a specified file.
   * - MQTT
     - Messages received through a configured broker and topic.

A source requires the appropriate dependencies, access to the resource and
valid configuration in the HIPRFISR environment. For example, a serial
port path or watched file path refers to the HIPRFISR host, even when
the Dashboard runs on a different machine.

Managing Listening Posts
========================

Use **Add** or **Edit** to configure the post name, type, applicable
parameters and autostart preference. **Refresh** requests the current
definitions and runtime state. A running post must be stopped before
editing or removal; use the **Start** / **Stop** control to manage
ingestion. The activity area shows recent messages, status and errors;
**Clear** clears the selected post's displayed activity. **Test Scripts**
opens the supplied test-script directory when present.

Incoming data can be plain text or a JSON object. The manager extracts
a message summary from the structured alert text, message or status
when available. An optional Target identifier can associate an
event with an existing Target. If that identifier is unknown, the
event remains unassociated rather than creating an identity
automatically. Incoming events can be dispatched through the framework's
TAK message interface as non-position alerts and can add a Target history
entry. They are not automatically treated as native RF detections or
valid Target coordinates.

Listening Post Implementation
=============================

``fissure/Dashboard/Slots/ListeningPostsTabSlots.py`` implements
configuration and activity views. ``fissure/ListeningPosts/common.py``
defines source types and type-specific fields;
``fissure/ListeningPosts/manager.py`` owns persisted definitions
(``YAML/listening_posts.yaml``), runtime state, bounded recent activity
and event handling at HIPRFISR. Source-specific adapters and the runtime
factory live in ``fissure/ListeningPosts/``. The manager can autostart
enabled definitions and stops hosted listeners during shutdown.

Limit network access to trusted senders and review messages before using
them as evidence. The interface does not establish the truth of an
external message or validate every possible sender's identity.
