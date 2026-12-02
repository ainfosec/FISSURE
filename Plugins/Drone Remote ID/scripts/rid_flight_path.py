"""Standard-library synthetic flight path geometry for Wi-Fi and BLE Remote ID.

No RF/IQ dependencies. Inputs are lab-synthetic self-reported coordinates.
"""
import math

R_EARTH_M = 6371008.8
MODES = ('static', 'straight', 'circle', 'waypoints')
UPDATE_INTERVAL_MS = 1000
LOCATION_OFFSET_MS = 25


def _numbers(lat, lon, alt):
    lat, lon, alt = float(lat), float(lon), float(alt)
    if not all(map(math.isfinite, (lat, lon, alt))):
        raise ValueError('Flight coordinates and altitude must be finite')
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError('Flight coordinates out of range')
    if lat == 0 and lon == 0:
        raise ValueError('Explicit, non-zero synthetic coordinates required')
    if not -999.5 <= alt <= 31767.5:
        raise ValueError('Flight altitude is outside Location/Vector encoding range')
    return lat, lon, alt


def _destination(lat, lon, bearing_deg, distance_m):
    a, b, h = map(math.radians, (lat, lon, bearing_deg))
    d = distance_m / R_EARTH_M
    sl = math.sin(a) * math.cos(d) + math.cos(a) * math.sin(d) * math.cos(h)
    lat2 = math.asin(max(-1.0, min(1.0, sl)))
    lon2 = b + math.atan2(math.sin(h) * math.sin(d) * math.cos(a),
                          math.cos(d) - math.sin(a) * math.sin(lat2))
    return math.degrees(lat2), (math.degrees(lon2) + 180) % 360 - 180


def _distance_and_heading(start, end):
    la, lo, _ = start
    lb, lblo, _ = end
    phi1, phi2 = math.radians(la), math.radians(lb)
    delta = math.radians(lblo - lo)
    sinlat = math.sin((phi2 - phi1) / 2)
    sinlon = math.sin(delta / 2)
    hav = min(1.0, sinlat * sinlat + math.cos(phi1) * math.cos(phi2) * sinlon * sinlon)
    distance = 2 * R_EARTH_M * math.asin(math.sqrt(hav))
    y = math.sin(delta) * math.cos(phi2)
    x = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(delta)
    bearing = math.degrees(math.atan2(y, x)) % 360
    return distance, bearing



def validate_flight_plan(mode='static', latitude=40.722, longitude=-74.02,
                         altitude_m=35, speed_mps=4, heading_deg=90,
                         circle_radius_m=60, waypoints=''):
    """Validate movement and return a transport-neutral flight plan."""
    mode = str(mode).strip().lower()
    if mode not in MODES:
        raise ValueError('Trajectory mode must be static, straight, circle, or waypoints')
    lat, lon, alt = _numbers(latitude, longitude, altitude_m)
    speed, heading, radius = map(float, (speed_mps, heading_deg, circle_radius_m))
    if not all(map(math.isfinite, (speed, heading, radius))):
        raise ValueError('Trajectory speed, heading and radius must be finite')
    if not 0 <= speed <= 254.25 or not 0 <= heading <= 360:
        raise ValueError('Trajectory speed must be 0..254.25 m/s and heading 0..360')
    if not 5 <= radius <= 10000:
        raise ValueError('Circle radius must be 5..10000 m')
    if mode != 'static' and speed <= 0:
        raise ValueError('Moving trajectories require a positive speed')
    points = []
    if mode == 'waypoints':
        text = str(waypoints).strip()
        if not text:
            raise ValueError('Waypoints mode requires at least one destination lat,lon[,alt]')
        for item in text.split(';'):
            fields = [field.strip() for field in item.split(',')]
            if len(fields) not in (2, 3):
                raise ValueError('Each waypoint must be lat,lon or lat,lon,alt, separated by ;')
            try:
                points.append(_numbers(fields[0], fields[1], fields[2] if len(fields) == 3 else alt))
            except (TypeError, ValueError) as exc:
                raise ValueError('Invalid waypoint %d: %s' % (len(points) + 1, exc)) from exc
        if len(points) > 20:
            raise ValueError('Maximum 20 waypoints')
        start = (lat, lon, alt)
        for end in points:
            distance, _ = _distance_and_heading(start, end)
            if distance < 0.5:
                raise ValueError('Waypoint must be at least 0.5 m from previous point')
            if abs(end[2] - start[2]) / (distance / speed) > 63.0:
                raise ValueError('Waypoint climb/descent exceeds 63 m/s encoding limit')
            start = end
    return {'schema': 'fissure.rid.flight_plan.v1', 'synthetic': True,
            'self_reported': True, 'mode': mode,
            'latitude': lat, 'longitude': lon, 'altitude_m': alt,
            'speed_mps': speed, 'heading_deg': heading,
            'circle_radius_m': radius,
            'waypoints': [{'latitude': p[0], 'longitude': p[1], 'altitude_m': p[2]}
                          for p in points],
            'update_interval_ms': UPDATE_INTERVAL_MS}


class FlightPath:
    def __init__(self, plan):
        self.plan = dict(plan)
        start = (plan['latitude'], plan['longitude'], plan['altitude_m'])
        self.segments = []
        if plan['mode'] == 'waypoints':
            for wp in plan['waypoints']:
                end = (wp['latitude'], wp['longitude'], wp['altitude_m'])
                distance, heading = _distance_and_heading(start, end)
                self.segments.append((start, end, distance / plan['speed_mps'], distance, heading))
                start = end

    def at(self, elapsed_s):
        t = float(elapsed_s)
        if not math.isfinite(t) or t < 0:
            raise ValueError('Elapsed flight time must be finite and non-negative')
        p = self.plan
        mode = p['mode']
        speed, heading, altitude = p['speed_mps'], p['heading_deg'], p['altitude_m']
        lat, lon = p['latitude'], p['longitude']
        vertical = 0.0
        if mode == 'straight':
            lat, lon = _destination(lat, lon, heading, speed * t)
        elif mode == 'circle':
            bearing = (math.degrees(speed * t / p['circle_radius_m'])) % 360
            lat, lon = _destination(lat, lon, bearing, p['circle_radius_m'])
            heading = (bearing + 90) % 360  # clockwise, starting north of center
        elif mode == 'waypoints':
            for start, end, duration, distance, bearing in self.segments:
                if t < duration:
                    lat, lon = _destination(start[0], start[1], bearing, distance * (t / duration))
                    altitude = start[2] + (end[2] - start[2]) * (t / duration)
                    vertical = (end[2] - start[2]) / duration
                    heading = bearing
                    break
                t -= duration
            else:
                end = self.segments[-1][1]
                lat, lon, altitude = end
                heading = self.segments[-1][4]
                speed = 0.0
        return {'latitude': lat, 'longitude': lon, 'altitude_m': altitude,
                'speed_mps': speed, 'heading_deg': heading % 360,
                'vertical_speed_mps': vertical}


