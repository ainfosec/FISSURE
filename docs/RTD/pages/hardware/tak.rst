============================
TAK and CoT Interoperability
============================

FISSURE's hub connects to TAK Server for Cursor on Target (CoT)
exchange. This enables compatible TAK clients, including ATAK,
WinTAK and WebTAK, to consume RF-derived operational information
alongside their other situational-awareness data.

FISSURE's TAK integration can exchange node information, target
observations, alerts, tracks and supported record types, and share
managed files through TAK data packages. The Dashboard Tactical
view is still a FISSURE workspace with its own records and
operational controls; a TAK item is not necessarily a complete
copy of the underlying FISSURE record.

Communication Roles
===================

HIPRFISR manages the PyTAK connection to a TAK Server. Sensor
Nodes report through framework messages or supported CoT-related
callbacks. The hub constructs, routes and receives CoT using
``fissure/utils/tak_messages.py``,
``fissure/utils/cot_utils.py`` and
``fissure/utils/tak_server.py``.

The configured TLS connection is used for CoT exchange. HTTPS
requests to the TAK Server API are used separately for data
package uploads. The default TLS CoT port is 8089; the current
package upload implementation uses port 8443.

.. DIAGRAM TODO: Sensor Nodes and Dashboard connected to HIPRFISR,
   with HIPRFISR exchanging CoT and data packages with TAK Server
   and ATAK, WinTAK and WebTAK clients.

Configuration on the Hub
========================

Review the hub's active FISSURE configuration as described in
:doc:`../installation/distributed_setup`. The standard default
profile is ``YAML/User Configs/default.yaml``.

The TAK section contains:

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Field
     - Meaning
   * - ``ip_addr``
     - Address HIPRFISR uses to reach the TAK Server for CoT and
       package-upload connections.
   * - ``external_ip``
     - Reachable address advertised to clients in relevant
       resource URLs, including package downloads and fallback
       video host information.
   * - ``port``
     - TLS CoT port (default 8089).
   * - ``connect_mode``
     - ``auto`` starts the client and supports reconnection;
       ``disabled`` leaves it disconnected. The manual mode
       exists in code but should not be assumed to offer a complete
       operator connection workflow.
   * - ``tak_on_startup``
     - Whether to start locally installed TAK Docker services.
   * - ``cert``, ``key``, ``webadmin_cert``
     - Certificate and key paths used by the TAK client; the
       PKCS#12 file also supports current HTTPS package upload
       authentication.
   * - ``node_idle_icon``, ``node_busy_icon``
     - CoT type identifiers used for node status presentation.

For an existing remote TAK Server, a representative fragment is:

.. code-block:: yaml

   tak:
     ip_addr: tak.example.invalid
     external_ip: tak.example.invalid
     port: 8089
     connect_mode: auto
     tak_on_startup: false
     cert: /path/to/trust.pem
     key: /path/to/client.key
     webadmin_cert: /path/to/client.p12

Replace the example host and file paths with values for the
deployment and preserve the other applicable settings in the
profile. Use ``localhost`` as ``ip_addr`` only when the
hub itself can reach the local TAK service there. For clients
running on other systems, the advertised external address must
be reachable from those systems.

.. important::

   TAK credentials are distinct from FISSURE's ZeroMQ network
   certificates. The current PyTAK configuration explicitly
   disables TLS peer verification and contains a password
   convention for its installer-generated client certificate.
   Review certificate handling and trust settings before
   operational deployment; do not expose this configuration
   to an untrusted network or present it as fully verified TLS
   security.

Local TAK Server
================

The installer includes a TAK Server item for supported
environments. Obtain the authorized TAK Server Docker package
from `tak.gov <https://tak.gov/products/tak-server>`_ and
review the OS-specific installer recipe. The documented local
setup places the downloaded archive in
``~/Installed_by_FISSURE/`` before running the TAK Server item.

The local server and database run as Docker containers.
Configure the hub with the installed certificate file paths,
and set its ``tak_on_startup`` option only if it should
manage those local services. The Dashboard TAK menu provides
local server/container and WebTAK controls for applicable
deployments. Import the required certificate into the intended
TAK client using its authorized enrollment procedure.

Validate the Connection
=======================

Test the hub's TAK connection and confirm that it reaches a
known, trusted server. From a controlled FISSURE session,
produce test output with a compatible Action and inspect the
corresponding item in the TAK client.

For file sharing, verify that the data package can be retrieved
from the client, not only uploaded by the hub. For video
sharing, verify that the client can reach the stream endpoint
advertised in the CoT announcement.

Respect the meaning and provenance of each record: a reported
location, measured estimate and synthetic test coordinate are
not interchangeable. The CoT log and replay facilities are
described in the :doc:`../user_guide/tactical` chapter. Replay
outputs are historical examples rather than evidence of new
measurements.
