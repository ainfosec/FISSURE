=======
Archive
=======

Archive provides access to reference IQ recordings, an Action-based
replay playlist, and local dataset preparation tools. It connects
Library reference metadata with files that can be viewed, analyzed,
or transformed. Archived samples represent prior or synthetic evidence,
not current observations of the RF environment.

.. SCREENSHOT TODO: Archive workspace showing Online Archive, Replay and
   Dataset Builder navigation and the shared recording browser.

Online Archive
==============

The online archive presents **Favorites** and **Collection** from
the Library's archive reference tables. Entries can include recording
name, associated protocol, modulation, recording date, sample format,
sample rate, frequency, sample count, size and notes.

Select a local archive destination and the reference entry to retrieve.
The download controls request files from the configured FISSURE
archive service; collection entries can refer to individual recordings
or an archive bundle. Network reachability and server availability
determine whether a requested download can complete. Review the file
metadata and downloaded data before using a recording.

The shared archive browser provides access to available local files,
with controls for choosing a directory, refreshing and previewing
recordings. The public repository includes example recordings and
the ``Archive/Playlists`` and ``Archive/Datasets`` directories.
Remote downloads are not required to work with an already available
compatible recording.

Archive Replay
==============

.. SCREENSHOT TODO: Replay with a selected playback Action, playlist rows
   and execution status, using approved laboratory recordings.

Replay is a playlist for executing an applicable playback Action on
an online Sensor Node as part of an authorized laboratory workflow.

The Hardware & Action area discovers compatible replay Actions and
allows customization of the default parameters. The playlist rows
identify source recordings and their recording metadata and applicable
per-row overrides. Rows can be added, removed, reordered, imported or
exported as CSV, and the playlist itself can repeat. Optional configured
detector conditions can defer the beginning of the playlist until
a matching Detection.

The workflow accounts for remote file staging when the selected node
does not have the local recording. The controller tracks each playback
operation and its status. Start/stop and row timing are managed by the
Replay controller; Action implementation and hardware capability
determine the actual playback behavior. As with other RF transmission
capabilities, operate only on approved equipment and in an authorized
test environment.

Replay is not a protocol decoder or a waveform model. It uses recorded
sample data, and the source's data type, sample rate and other metadata
must be compatible with the playback Action.

Dataset Builder
===============

Dataset Builder creates derived sample files for offline experimentation
and training data preparation. Add recordings or import file/CSV entries,
provide their sample rate and frequency context, and define the
applicable transformation options. The local generation workflow invokes
a GNU Radio dataset-builder flow graph for each configured input row.

The configurable transformations include noise, phase rotation,
amplitude scaling and frequency shift. The options and regenerate/copy
controls can assist in creating a set of derived variants from the
same input recording. CSV import and export preserve table settings
for later review. Results are written to a timestamped directory
under the archive dataset location.

.. SCREENSHOT TODO: Dataset Builder with several input records and
   transformation settings, and the generated dataset directory.

Retain original evidence, parameter values and source lineage. Variants
generated from the same recording are related samples; they should
not automatically be considered statistically independent training
and evaluation data. Use appropriately separated source recordings
when evaluating generalization.

Archive Implementation
======================

``fissure/Dashboard/Slots/ArchiveTabSlots.py`` handles the archive
browser, asynchronous downloads, Replay playlist, remote recording
staging, Action execution, detector conditions, and Dataset Builder
table and generation. Reference entries come from the Archive
tables in ``fissure/utils/library.py``. Dataset Builder uses the
GNU Radio graph ``Archive Flow Graphs/dataset_builder.py`` within the
applicable GNU Radio version directory under the Flow Graph Library.
Both the maint-3.8 and maint-3.10 version directories of the graph
library contain that graph. Replay itself dispatches the selected plugin
Action rather than requiring Dataset Builder to run.
