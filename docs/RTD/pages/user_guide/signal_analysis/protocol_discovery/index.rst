==================
Protocol Discovery
==================

Protocol Discovery provides an evidence-centered workflow for investigating
digital communications. It can start with recorded IQ samples, a recovered
bitstream, or an individual binary or hexadecimal message. It connects
five stages of analysis without requiring a known protocol at the
beginning.

.. SCREENSHOT TODO: Protocol Discovery showing the five subtab navigation
   controls and a representative active analysis.

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Stage
     - Purpose
   * - Demodulation
     - Estimate basic modulation parameters and recover candidate bits
       from IQ samples.
   * - Bitstream & Framing
     - Examine recovered bits, test encoding and polarity, and extract
       candidate message boundaries.
   * - Packet Analysis
     - Examine messages independently against format definitions and
       structural or validation evidence.
   * - Comparison
     - Edit, transform, align and compare a collection of messages.
   * - CRC Analysis
     - Calculate, validate and search CRC models against bit-exact messages.

The stages can pass selected data to one another. A bitstream recovered
from IQ is a candidate representation, not necessarily error-free data.
Likewise, extracted frame boundaries and matching lengths are not
confirmed protocol definitions. Preserve original evidence, document
assumptions and test hypotheses against independent observations.

The built-in tools operate on locally available evidence. They are not
a requirement that every signal pass through a universal demodulator.
Protocol-specific plugin Actions may be used for signals outside the
built-in methods.

.. toctree::
   :maxdepth: 1

   demodulation
   bitstream_framing
   packet_analysis
   comparison
   crc_analysis
