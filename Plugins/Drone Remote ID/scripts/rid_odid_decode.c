/* FISSURE OpenDroneID protocol adapter (Apache-2.0-compatible glue).
 * Links against the upstream OpenDroneID Core C library. Standard input:
 * one hex-encoded MessagePack per line. Standard output: one JSON line.
 * This helper does not capture or transmit RF and uses no Python runtime.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include "opendroneid.h"

static int nybble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    return -1;
}

static void json_string(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    putchar('"');
    for (; *p; ++p) {
        if (*p == '"' || *p == '\\') { putchar('\\'); putchar(*p); }
        else if (*p >= 32 && *p <= 126) putchar(*p);
        else printf("\\u%04x", (unsigned)*p);
    }
    putchar('"');
}

int main(void) {
    char line[1024];
    uint8_t buf[256];
    while (fgets(line, sizeof(line), stdin)) {
        size_t l = strcspn(line, "\r\n"), n = l / 2;
        if (l % 2 || n < 28 || n > sizeof(buf)) { puts("{\"ok\":false,\"error\":\"length\"}"); fflush(stdout); continue; }
        int valid = 1;
        for (size_t i = 0; i < n; i++) {
            int hi = nybble(line[2*i]), lo = nybble(line[2*i+1]);
            if (hi < 0 || lo < 0) { valid = 0; break; }
            buf[i] = (uint8_t)((hi << 4) | lo);
        }
        if (!valid || (buf[0] >> 4) != 15 || buf[1] != ODID_MESSAGE_SIZE ||
            buf[2] == 0 || buf[2] > ODID_PACK_MAX_MESSAGES || n < 3 + (size_t)buf[2] * ODID_MESSAGE_SIZE) {
            puts("{\"ok\":false,\"error\":\"pack\"}"); fflush(stdout); continue;
        }
        ODID_UAS_Data uas;
        odid_initUasData(&uas);
        if (decodeMessagePack(&uas, (const ODID_MessagePack_encoded *)buf) != ODID_SUCCESS) {
            puts("{\"ok\":false,\"error\":\"decode\"}"); fflush(stdout); continue;
        }
        int bid = -1;
        for (int i = 0; i < ODID_BASIC_ID_MAX_MESSAGES; ++i)
            if (uas.BasicIDValid[i] && uas.BasicID[i].UASID[0]) { bid = i; break; }
        /* Avoid assigning a fabricated ID to a location-only beacon. */
        if (bid < 0) {
            puts("{\"ok\":false,\"error\":\"no_basic_id\"}"); fflush(stdout); continue;
        }
        printf("{\"ok\":true,\"uas_id\":");
        json_string(uas.BasicID[bid].UASID);
        printf(",\"id_type\":%d,\"uas_type\":%d", (int)uas.BasicID[bid].IDType, (int)uas.BasicID[bid].UAType);
        int has_loc = uas.LocationValid && isfinite(uas.Location.Latitude) && isfinite(uas.Location.Longitude) &&
                      fabs(uas.Location.Latitude) <= 90 && fabs(uas.Location.Longitude) <= 180 &&
                      !(uas.Location.Latitude == 0 && uas.Location.Longitude == 0);
        if (has_loc) {
            printf(",\"latitude\":%.8f,\"longitude\":%.8f", uas.Location.Latitude, uas.Location.Longitude);
        }
        if (uas.LocationValid && uas.Location.AltitudeGeo > -999.9f && isfinite(uas.Location.AltitudeGeo))
            printf(",\"altitude_m\":%.2f", (double)uas.Location.AltitudeGeo);
        if (uas.LocationValid && uas.Location.SpeedHorizontal < 255.0f && isfinite(uas.Location.SpeedHorizontal))
            printf(",\"speed_mps\":%.3f", (double)uas.Location.SpeedHorizontal);
        if (uas.LocationValid && uas.Location.Direction <= 360.0f && isfinite(uas.Location.Direction))
            printf(",\"heading_deg\":%.2f", (double)uas.Location.Direction);
        if (uas.LocationValid) printf(",\"emergency\":%s", uas.Location.Status == ODID_STATUS_EMERGENCY ? "true" : "false");
        if (uas.SystemValid && (uas.System.OperatorLatitude != 0.0 || uas.System.OperatorLongitude != 0.0))
            printf(",\"operator_latitude\":%.8f,\"operator_longitude\":%.8f", uas.System.OperatorLatitude, uas.System.OperatorLongitude);
        puts("}");
        fflush(stdout);
    }
    return 0;
}
