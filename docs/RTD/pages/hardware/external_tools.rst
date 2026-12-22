=============================
External Applications and GUI
=============================

FISSURE combines integrated workflows with external applications.
Some Actions run external commands and process their outputs;
others launch an interactive tool. The tool's execution location
and supported data exchange depend on the workflow.

GNU Radio and Survey Tools
==========================

GNU Radio provides many acquisition, playback, inspection and
signal-processing implementations used by FISSURE. Generated
Python graphs and their ``.grc`` source files are associated
with the relevant operating environment. GNU Radio Companion
can also be used to design graphs for capability development.

The Signal Analysis Survey workflow offers available hardware-
compatible graphical tools, including GQRX, Universal Radio Hacker
(URH) and Spektrum, as well as framework-integrated possibilities.
These programs require their own installed executables and
dependencies. A third-party viewer does not automatically
generate FISSURE SOI or Artifact records; check the particular
integration for its supported data/result path.

See :doc:`../user_guide/signal_analysis/survey` for operator
selection and execution controls.

Remote Graphical Sessions
=========================

Xpra allows selected GUI capabilities to run on a remote IP
Sensor Node while presenting their windows on the Dashboard
computer. The device stays connected to the executing node,
and DSP and hardware interaction occur in that environment.
Xpra carries graphical presentation and associated interaction;
it does not replace the hub's command or Artifact channels.

Prepare both ends:

- The node needs the appropriate GUI program, action runtime
  and Xpra server environment.
- The Dashboard needs the Xpra client and OpenSSH tools.
- The node must have reachable SSH service and an authorized
  user account. The Dashboard uses the node address and
  configured SSH username for its remote target.
- In a containerized deployment, check the host Xpra and
  display setup in addition to the container's application
  runtime.

The Ubuntu 24.04 installer includes Xpra setup, and the
Apptainer host preparation has a corresponding Xpra option.
The exact versions and build commands are specified in the
installer recipe.

The node configuration Remote Actions area includes SSH
access setup for applicable IP nodes. Passwordless SSH setup
can test existing access, use or create an Ed25519 key,
and install its public key in the authorized node account
after authentication. Use a trusted node identity and protect
your private key. The session code can also prompt for an
SSH password when needed; it manages temporary authentication
files for the session.

Remote Survey and Detector paths use Xpra for compatible GUI
Actions. The Dashboard manages attaching and closing the
session; a remote third-party tool may need to close before
another one can use the active Survey display. The underlying
framework Operation must still be stopped and finalized through
its intended lifecycle.

.. SCREENSHOT TODO: Remote Survey tool displayed through Xpra and the
   corresponding Sensor Node selected in the Dashboard.

If a GUI fails, check SSH authentication, local and remote Xpra
installation, executable availability, runtime environment and
the active Action status. Distinguish a missing GUI display from
an Operation that failed to launch.

IQEngine and Data Tools
=======================

IQEngine is available as an optional browser-based IQ exploration
tool. FISSURE has menu entries for an online instance and a
local Docker-based environment. The local integration uses the
IQEngine image and mounts the checkout's ``IQ Recordings``
directory for access to local data; its standard host port is
3001. Review the IQEngine installer item and local data paths
before launching the local integration.

Sending or opening a recording through an external application
does not automatically add a derived file or Finding to the
FISSURE information model. Retain the source data and explicitly
associate relevant outputs where the workflow supports it. Be
mindful of sensitive recordings when using externally hosted
tools.

Additional software such as protocol decoders, Wireshark,
Scapy, and local audio-processing dependencies can be
provided through installer items and plugin setup. The package
catalog in :doc:`../plugins/catalog` identifies how particular
tools are used. For independent tool installations, consult
the project's own documentation rather than assuming every
installed tool has a complete Dashboard integration.
