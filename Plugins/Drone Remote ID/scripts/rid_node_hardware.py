"""Resolve B210 UHD serial from the executing Sensor Node's SDR inventory.

Matches the established AIS configured_b210_parameters selection semantics,
without depending on the AIS plugin's installation or modules.
"""
import re


def configured_b210_parameters(component, parameters):
    params = dict(parameters or {})
    args = str(params.get('device_args') or 'type=b200').strip()
    if re.search(r'(?:^|,)\s*serial\s*=', args):
        return params
    node = (getattr(component, 'settings_dict', {}) or {}).get('Sensor Node', {}) or {}
    hardware = node.get('hardware', {}) or {}
    sdrs = hardware.get('sdrs', {}) or {}
    if isinstance(sdrs, list):
        entries = list(enumerate(sdrs))
    elif isinstance(sdrs, dict):
        entries = list(sdrs.items())
    else:
        entries = []
    candidates = [(str(k), item) for k, item in entries
                  if isinstance(item, dict) and item.get('type') == 'USRP B2x0']
    if not candidates:
        return params
    preferred = str((hardware.get('defaults') or {}).get('sdr', '')).strip()
    chosen = next((entry for key, entry in candidates if key == preferred), None)
    if chosen is None:
        if len(candidates) > 1:
            raise ValueError('Multiple USRP B2x0 radios configured; specify UHD serial or select a default Sensor Node SDR')
        chosen = candidates[0][1]
    serial = str(chosen.get('serial') or '').strip()
    if not serial:
        return params
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', serial):
        raise ValueError('Configured B210 serial is invalid')
    items = [s.strip() for s in args.split(',') if s.strip() and not s.strip().startswith('serial=')]
    items.append('serial=' + serial)
    params['device_args'] = ','.join(items)
    logger = getattr(component, 'logger', None)
    if logger:
        logger.info('Remote ID B210: selected configured USRP serial %s', serial)
    return params


def require_both_radios(component):
    """Fail clearly before any RF when the Sensor Node lacks either SDR."""
    node = (getattr(component, 'settings_dict', {}) or {}).get('Sensor Node', {}) or {}
    hardware = node.get('hardware', {}) or {}
    sdrs = hardware.get('sdrs', {}) or {}
    entries = sdrs.values() if isinstance(sdrs, dict) else sdrs if isinstance(sdrs, list) else []
    configured = {str(entry.get('type') or '') for entry in entries if isinstance(entry, dict)}
    absent = {'USRP B2x0', 'HackRF'} - configured
    if absent:
        raise ValueError('Bluetooth LE dual-radio test requires both configured Sensor Node SDRs: %s' %
                         ', '.join(sorted(absent)))
    return True
