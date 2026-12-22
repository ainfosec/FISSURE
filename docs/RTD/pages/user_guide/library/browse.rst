==============
Library Browse
==============

Browse displays selected tables from the Dashboard's cached Library
information. It provides a direct view of the records used by the
application for protocol, modulation, packet, signal and archive
reference information.

.. SCREENSHOT TODO: Library Browse showing a populated packet_types or
   protocols table with its column headers.

Viewing and Managing Reference Records
======================================

Choose a table from the table selector. The table view displays
the cached rows and the configured column headers. Select **Refresh**
to request an updated database cache from HIPRFISR. This is a
snapshot of the returned reference data; it is not a live PostgreSQL
query editor.

**Delete Row** requests deletion of the selected record from the
Library, with confirmation. For applicable record types, the interface
can ask whether a referenced file should also be removed. Review
the record and associated dependencies before deleting it. Removing
reference data can affect other workflows that consume those records.
The runtime SOIs used by Signal Analysis are not simply the rows
of the Library's SOI reference table.

The **pgAdmin 4** control opens the database administration interface
where available. It requires a configured and reachable database
administration service and appropriate credentials. This interface
provides access beyond the cached subset of reference tables exposed
in the Dashboard. Use the database administration workflow for
authorized reference-data maintenance that is not available in Browse.
Enabled declarative packet-format profiles are distributed to Protocol
Discovery through the Library cache; not all cached tables have a
dedicated Browse view.

Library Browse Implementation
=============================

``fissure/Dashboard/Slots/LibraryTabSlots.py`` maps table selections
to Library cache accessors, renders records and issues cache refresh
and applicable deletion requests. ``fissure/utils/library.py`` handles
database queries and the shared cache vocabulary; HIPRFISR coordinates
database access. The set of available populated tables depends on the
returned cache content. See :doc:`../../architecture/library_database`.
