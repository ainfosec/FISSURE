=================
Library Workspace
=================

The Library workspace provides shared protocol and signal reference
material, packet construction, access to archived recordings, and dataset
tools. These workflows use the framework's PostgreSQL Library cache and
supporting files to present reference information; they do not replace
the native runtime records for current investigations.

.. SCREENSHOT TODO: Library workspace with Browse, Gallery, Packet Crafter
   and Archive tabs.

For example, Packet Crafter uses stored packet-field descriptions to
prepare message data, while Protocol Discovery uses applicable packet
format definitions to evaluate observations. An entry in the Library
describes reference data, not proof of a live signal's identity.

See :doc:`../architecture/library_database` for the database and cache
architecture.

.. toctree::
   :maxdepth: 2

   library/browse
   library/gallery
   library/packet_crafter
   library/archive
