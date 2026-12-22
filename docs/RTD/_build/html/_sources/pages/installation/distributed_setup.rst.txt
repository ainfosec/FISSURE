========================
Distributed System Setup
========================

A distributed deployment uses a HIPRFISR hub as the shared coordinator.
Dashboards and Sensor Nodes connect to the hub; the hub mediates
framework tasking, observations and Artifact transfers.

Prepare the Hub
===============

Install the HIPRFISR mode or another mode containing its required
database and runtime dependencies. Start its configured PostgreSQL
service and ensure the database is initialized. For a native hub:

.. code-block:: bash

   fissure-hiprfisr

The generated Ubuntu 24.04 launcher starts
``fissure/Server/__main__.py --remote``. The remote server exposes the
Dashboard-facing TCP endpoints and does not require a Dashboard
to remain connected.

The hub loads the framework YAML settings; configuration behavior is
described below. If TAK integration is desired, configure it on the
hub using :doc:`../hardware/tak`.

Connection Endpoints
====================

The following ports are important for an IP deployment. Use
network/firewall rules that restrict each service to the machines
and networks authorized to access it.

.. list-table::
   :header-rows: 1
   :widths: 28 26 46

   * - Hub service
     - Default/fixed TCP ports
     - Used by
   * - Dashboard frontend
     - 5051, 5052 (defaults)
     - Dashboard heartbeat and message channels.
   * - Sensor Node router
     - 6100, 6101 (fixed)
     - Sensor Node heartbeat and message channels.
   * - Artifact transfer
     - 6102 (fixed)
     - Dedicated binary data path used during Artifact transfers.
   * - PostgreSQL
     - 5431 (example external port)
     - Database access on the hub; depends on Compose/environment
       configuration. Not a Sensor Node or Dashboard control port.

The Dashboard frontend ports depend on the hub launch arguments.
Sensor Node port values are passed directly in
``SensorNode.initialize_comms()`` and
``HiprFisr.initialize_comms()``; changing a YAML port field alone
does not reconfigure these sockets. Local sessions use IPC for local
control communication. See :doc:`../architecture/communications`
for the message paths.

Remote GUI presentation, TAK and media streaming can use additional
connections. See :doc:`../hardware` for those integration-specific
requirements.

Network Certificates
====================

The **Network Certificates** installer item generates ZeroMQ CURVE
keys. Generate a matching key set and distribute only the required
files to trusted machines. Preserve the directory structure under
``FISSURE/certificates/``.

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Component
     - Key material used by the communication code
   * - HIPRFISR
     - ``server/server.key_secret`` for the server identity;
       authorized client public keys under ``clients/``.
   * - IP Sensor Node and Dashboard
     - ``clients/client_0.key_secret`` for the client identity;
       ``server/server.key`` to identify the hub.

The listener and Artifact-transfer clients load the named client and
server files, while the hub configures its authenticator from the
client key directory. The standard launcher and certificates use
the same default client key filename on IP clients.

Keep secret keys private and distribute public keys and required
client credentials through a trusted channel. A generated default
common-client identity is not per-operator authorization. Use an
appropriate trust boundary around the deployment.

.. warning::

   The ``CertificateGenerator`` initializes its directory by
   deleting the existing certificate tree. Back it up before key
   regeneration and coordinate the replacement across connected
   components. Do not publish the secret files in a repository,
   screenshot or support bundle.

Configure the Sensor Node
=========================

Install FISSURE on each remote machine using the SensorNode mode or a
tailored selection with the dependencies it needs. Where a workflow
uses a repository-relative file or shared script path, consistent
checkout locations can reduce path problems.

Edit ``YAML/Sensor_Node_Config/default.yaml`` on the remote node.
Under the top-level ``Sensor Node`` mapping, review:

.. list-table::
   :header-rows: 1
   :widths: 33 67

   * - Setting
     - Purpose
   * - ``nickname``
     - Human-readable name distinct from the reserved Local Sensor Node.
   * - ``network_type``
     - Set to ``IP`` for the TCP workflow described here.
   * - ``hiprfisr_ip_address``
     - Address the node uses to reach the hub.
   * - ``node_ip_address``
     - Address reported in the Dashboard; ``auto`` attempts
       to discover the route IP used to reach HIPRFISR.
   * - ``hardware``
     - Device records and default hardware references for this node.
   * - ``gps``
     - Position source, reporting interval and related settings.
   * - ``autorun``, ``autorun_delay_seconds``
     - Enable the default playlist at node startup and its start delay.
   * - Logging and heartbeat settings
     - Node reporting and runtime diagnostics.

Remove example hardware and position values or replace them with
verified node-specific settings. Install matching network credentials
and start the node:

.. code-block:: bash

   fissure-sensor-node

The remote node reads its YAML at startup. The Dashboard's local-node
launcher uses the local execution flag; that path sets the node's
nickname to Local Sensor Node and uses IPC instead.

The **Auto-Launch Sensor Node** installer item can configure login-time
startup on applicable graphical Linux installations. The Ubuntu 24.04
native recipe writes a desktop autostart entry and launches the node
in a terminal. This is not a general system service that starts
before graphical login.

Connect the Operator Client
===========================

Start ``fissure`` on the Dashboard machine using compatible network
keys. In the status bar choose **Remote** and the TCP connection
option, enter the reachable hub address and frontend heartbeat and
message ports (normally 5051 and 5052), then connect.

Once the initial session loads, select the appropriate connected
Sensor Node. Review its current identity and hardware settings,
then test a simple Action such as the software-only check in
:doc:`first_session`.

.. SCREENSHOT TODO: Remote HIPRFISR connection dialog and connected
   Sensor Node selection.

Framework Configuration Files
=============================

The main settings are ``YAML/fissure_config.yaml`` and
``YAML/User Configs/default.yaml``. The loader in
``fissure/utils/common.py`` reads the main settings and chooses
the default profile if ``remember_configuration`` is false.
Set persistent default values in the appropriate profile;
saved runtime configuration is written to ``fissure_config.yaml``
when remembering configuration is enabled. Changes to files on disk
should be evaluated with the relevant process restarted.

Sensor Nodes use their own ``YAML/Sensor_Node_Config/default.yaml``.
Global UI, network and TAK settings are not a replacement for
node-specific hardware, network and GPS definitions.
