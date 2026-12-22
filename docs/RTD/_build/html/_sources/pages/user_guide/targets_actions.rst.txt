=================
Targets & Actions
=================

Targets & Actions is the workspace for entity-focused investigation and
configurable execution. A Target is the framework's record of an entity of
interest, such as a device, system or observed object. It can carry identity
information, associated signal evidence, location information, recommended
Actions and an activity history. It is distinct from an SOI, which organizes
investigation of an RF signal.

Select an existing Target when working in an entity-specific context, or
select **No Target** when running a standalone workflow. The selected Sensor
Node and Target are different concepts: the Sensor Node is the executing
computer, while the Target supplies the investigation context.

.. SCREENSHOT TODO: Targets & Actions workspace with selected Target and
   all six tabs visible.

Use the following pages to configure a standalone activity, organize a
sequence, prepare controlled test data, or receive external events. Actions
execute on the applicable Sensor Node, except Listening Posts, which are
hosted by HIPRFISR. Packet editing in Scapy is a Dashboard activity.
Use the hardware and transmission capabilities only in environments where
the activity is authorized.

See :doc:`../architecture/information_model` for Target relationships and
:doc:`../architecture/execution` for the Action/Operation lifecycle.

.. toctree::
   :maxdepth: 2

   targets_actions/targets
   targets_actions/single_action
   targets_actions/sequential_actions
   targets_actions/fuzzing
   targets_actions/scapy
   targets_actions/listening_posts
