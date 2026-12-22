=======================
Hardware & Integrations
=======================

FISSURE integrates radios, sensors, external applications and data
services through the capabilities available on a Sensor Node. The
framework coordinates these resources; drivers, signal-processing
implementations, protocol tools and plugin Operations provide the
underlying device-specific functionality.

A hardware type in the configuration interface does not guarantee that
every workflow supports that hardware. A working deployment combines
a compatible Action, the correct hardware configuration, driver and
runtime dependencies, and an appropriate physical setup.

.. toctree::
   :maxdepth: 2

   hardware/radios
   hardware/wireless
   hardware/position
   hardware/tak
   hardware/external_tools
   hardware/media
