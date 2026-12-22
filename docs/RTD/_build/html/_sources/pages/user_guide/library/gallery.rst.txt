=======
Gallery
=======

Gallery provides visually organized reference images associated with
protocols. It can contain examples of decoded data, signals, analysis
figures and protocol illustrations supplied in the reference image
collection. Use these images as examples, not as measurements of
the currently selected SOI.

.. SCREENSHOT TODO: Gallery with a representative protocol selected
   and an example image displayed.

Viewing Protocol Images
=======================

Choose a protocol for which the installation has gallery images.
The image list changes to show the associated files. Select an image,
use the previous and next controls to browse the collection, or
open the selected image using the system image viewer.

Gallery is file-based reference material; changing the selection
does not query hardware or execute a signal analysis operation.
The collection depends on the installed image resources in ``docs/Gallery/``.

Gallery Implementation
======================

``fissure/Dashboard/Slots/LibraryTabSlots.py`` handles image selection,
navigation and open controls. The Dashboard populates protocols
with available images using the installed Gallery contents. It uses
the current Library protocol names and matching image resources
rather than presenting an arbitrary remote image search.
