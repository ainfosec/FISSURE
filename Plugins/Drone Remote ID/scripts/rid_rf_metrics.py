"""Bounded diagnostics for captured complex64 IQ; no radio configuration."""
from pathlib import Path
import math
import numpy as np


def iq_stats(path, chunk_complex=262144):
    path = Path(path)
    if not path.is_file() or path.stat().st_size % 8 or path.stat().st_size < 8:
        raise ValueError('IQ file must contain nonempty complex float32 samples')
    count = 0
    power_sum = 0.0
    peak = 0.0
    clipped = 0
    with path.open('rb') as fh:
        while True:
            data = np.fromfile(fh, dtype='<c8', count=chunk_complex)
            if not len(data):
                break
            amplitude = np.abs(data)
            peak = max(peak, float(np.max(amplitude)))
            power_sum += float(np.sum(amplitude.astype('float64') ** 2))
            clipped += int(np.count_nonzero(amplitude >= 0.98))
            count += int(len(data))
    if not count or not math.isfinite(peak):
        raise ValueError('Non-finite or empty IQ samples')
    return {'samples': count, 'peak_amplitude': round(peak, 6),
            'rms_amplitude': round(math.sqrt(power_sum / count), 6),
            'near_full_scale_samples': clipped,
            'near_full_scale_fraction': round(clipped / count, 9)}
