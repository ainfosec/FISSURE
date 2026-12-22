================
FISSURE Glossary
================

This glossary describes terminology as used in FISSURE.
Refer to the linked chapters for the full workflow or implementation
contract. Some words have broader meanings in other RF and cyber
software.

Framework and Execution Terms
=============================

.. glossary::

   Dashboard
      FISSURE's operator interface. The frontend presents and manages
      UI state; the backend communicates with HIPRFISR. See
      :doc:`../architecture/system_components`.

   HIPRFISR (Hub)
      FISSURE's central coordination component. It maintains shared
      state, routes node commands and results, handles Artifact
      tracking, distributes the Library cache and hosts integrations.
      It can run headlessly.

   Sensor Node
      The local or remote runtime responsible for device access,
      plugin Operations, GPS/location context, resources and local
      Artifact storage.

   Node UID
      A logical identifier for a Sensor Node. Distinct from a
      connection-specific transport identity, an assigned short ID,
      nickname or reported network address.

   Plugin
      A deployable capability package containing Actions, Operations
      and any supporting code and resources. See :doc:`../plugins`.

   Action
      A discoverable, configurable plugin capability. Metadata and
      schema describe the operator interface; the Action dispatches
      one or more Operations or delegates existing Actions.

   Operation
      An executable task instance using the Operation lifecycle
      interface on a Sensor Node. The runner provides callbacks,
      resource allocation and individual operation identity.

   Action schema
      An Action's parameter definition, used by the framework to
      render and collect user-configurable values. It is not a
      replacement for validating parameters in the implementation.

   Action tag
      A string in the Action metadata used to discover or filter
      capabilities for a particular context or workflow.

   Execution context
      Framework metadata relating execution to its initiating Action
      and other available context. It is distinct from user-supplied
      Operation parameters; see the active plan for the intended
      provenance model.

   Resource
      A device, interface or other runtime dependency whose use must
      be coordinated between applicable Operations.

   Autorun
      Node-managed execution of a configured playlist, including
      supported Action sequences, timing and detector conditions.
      See :doc:`../user_guide/sensor_nodes/autorun`.

   Listening Post
      A hub-hosted service for integrating external information
      sources with the framework. Distinct from a Sensor Node
      plugin Operation.

Shared Information Terms
========================

.. glossary::

   SOI (Signal of Interest)
      A record around which relevant RF signal information, analysis,
      observations and evidence can be organized. SOIs connect the
      Signal Analysis workflows.

   Target
      A record representing an entity of investigative or operational
      interest, supporting context, tailored Actions, history and
      other associated information. Not automatically identical to
      a signal or one Detection.

   Detection
      An observation produced by a sensor, Action or supported
      external source. It may include identifiers, measurements,
      protocol results and position where available.

   Artifact
      A framework-managed file or collection of files, with identity,
      metadata and associated context. Storage and the binary
      transfer path allow the owning node's results to be used
      elsewhere in the framework.

   Finding
      A structured analytical result or piece of useful information
      associated with the relevant record and evidence. Distinct
      from the file containing the original evidence.

   Alert
      An event or condition reported through a supported notification
      path that may require operator attention.

   Action Recommendation
      A suggested follow-on Action with context and applicable
      parameters. The recommendation is not evidence that the
      suggested Action has already been executed.

   Library
      The shared PostgreSQL-backed reference catalog and cached
      data used by FISSURE workflows.

   Packet type
      A Library packet layout used by packet-construction workflows,
      including fields and configured values. A matching length
      is not verified protocol identity.

   Packet format
      A declarative packet-identification and validation profile
      in the Library. It represents defined fields and checks,
      not a log of captured packets.

   Evidence
      Recorded data, observations and analytical outputs supporting
      an investigation. Preserve source identity and the distinction
      between measurement and interpretation.

RF and Signal Processing Terms
==============================

.. glossary::

   SDR (Software-Defined Radio)
      A radio with digitally controlled/software-implemented
      signal-processing capabilities. Device-specific interfaces and
      signal-generation/acquisition paths depend on the hardware.

   RF (Radio Frequency)
      Electromagnetic signals within the radio-frequency range.
      FISSURE workflows inspect measured signals and their
      associated protocol/operational context.

   IQ (In-phase and Quadrature)
      Paired components of a complex sample representing a signal.
      IQ files require a known representation (data type, sample
      rate, and applicable center frequency) to interpret correctly.

   SigMF (Signal Metadata Format)
      A standard pairing signal sample data with structured metadata
      used by applicable FISSURE IQ workflows.

   Flow graph
      A GNU Radio signal-processing graph, represented in the
      source tree by design and/or generated Python files.
      A graph's existence does not automatically expose a plugin
      Action or guarantee compatibility with a device.

   OOT (Out-of-Tree Module)
      An additional GNU Radio module installed outside its core
      distribution. Compatibility depends on the GNU Radio and
      build environment.

   Demodulation
      Recovering information-bearing candidate symbols or bits
      from a modulated signal. Output may require correction,
      decoding and validation.

   Framing
      Identifying candidate message boundaries and organization
      within an observed bitstream.

   CRC (Cyclic Redundancy Check)
      A checksum derived using polynomial arithmetic over
      binary data. A CRC hypothesis obtained from a capture
      should be independently evaluated before treating it as a
      verified format check.

   Geolocation
      Determining or estimating geographic position from available
      observations or reported information. Distinguish the
      observer position, self-reported location and estimated
      emitter location.

   Direction finding (DF)
      Estimating a signal's direction of arrival or related bearing
      using applicable measurement hardware and methods. A bearing
      is not a complete geographic position.

Integration and Transport Terms
===============================

.. glossary::

   TAK (Team Awareness Kit)
      A family of situational-awareness applications and services.
      FISSURE can interoperate through TAK Server and CoT.

   CoT (Cursor on Target)
      An event representation used by TAK integrations for location,
      status, message/detail information and associated resources.

   Xpra
      A graphical session technology used to display compatible
      remote node GUI applications on the Dashboard computer.

   ZMQ (ZeroMQ)
      The messaging library used by FISSURE's IP/IPC command,
      heartbeat and binary transfer services.

   IPC (Interprocess Communication)
      Local transport between processes on the same system.
      Local controls use IPC without requiring a separate remote
      computer.

   Meshtastic
      A radio mesh and related software interface used for
      supported lower-throughput messaging and position workflows.

   Apptainer
      A container system used for role-specific FISSURE software
      environments. The host still provides applicable hardware
      drivers, device permissions and external services.

   RTSP / RTP
      Protocols used by compatible Base plugin media streaming
      implementations. Announcing a media endpoint through CoT
      is separate from carrying the media data itself.
