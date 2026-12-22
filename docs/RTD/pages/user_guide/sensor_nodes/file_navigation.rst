===============
File Navigation
===============

File Navigation provides a local file browser and a file listing for
the selected Sensor Node. It supports transfer of ordinary files between
the Dashboard computer and node, as distinct from selecting or
downloading framework-managed Artifacts.

.. SCREENSHOT TODO: File Navigation with a local directory and the
   selected Sensor Node's allowed file location visible.

Dashboard Files
===============

Choose or browse a local directory to populate the file tree. The
local file controls select files, show them in the system folder
browser, open supported files, extract ZIP content and delete local
files. Review the destination and existing files before extracting
or deleting material.

Sensor Node Files
=================

Choose an available node directory. **Refresh** retrieves a listing
with the available file information. A local node's files are read
from the local Sensor Node directory; for a remote node the Dashboard
requests the listing through the backend.

Select the desired file or folder for **Download** or **Delete** as
applicable. Download uses the selected local destination; if the node
is local, the copy is performed locally. Remote requests operate on
the selected node, so verify the node and selected file before
submitting a deletion.

Use **Transfer** to transfer a selected local file to the chosen
Sensor Node location when supported. Certain internal playback and
archive directories restrict ordinary uploads in this panel.
Transmission and transfer availability depends on the selected node's
connection and supported file-transfer path.

This view is for ordinary node files. For evidence published by
Actions, prefer the corresponding Artifact controls, which retain
the Artifact identity and manifest. See
:doc:`../../architecture/artifacts`. Moving or deleting ordinary files
is not equivalent to updating all framework evidence associations.

File Navigation Implementation
==============================

``fissure/Dashboard/Slots/SensorNodesTabSlots.py`` manages file navigation
and local filesystem operations. For remote requests it uses backend
methods such as ``refreshSensorNodeFiles``,
``downloadSensorNodeFile``, ``deleteSensorNodeFile`` and
``transferSensorNodeFile``. The local and remote file locations are
distinct even if a directory name appears similar on both computers.
