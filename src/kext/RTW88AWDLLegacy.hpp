// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "RTW88AWDLProtocol.hpp"

namespace RTW88AWDL {
// IO80211FamilyLegacy 4C07538B. See schorpy/RTL8821CU and xnpty/RTLAirLink.
struct LegacyChannel { uint32_t version, number, flags; };
struct WindowStart {
    uint32_t counter, syncState;
    uint8_t syncMaster[6], topMaster[6];
    uint32_t startUSBigEndian;
    LegacyChannel channel;
};
static_assert(sizeof(WindowStart) == 36 && offsetof(WindowStart, channel) == 24);
struct MIRequest {
    uint32_t version;
    uint8_t destination[6], reserved[10];
    uint16_t subtype;
    uint8_t options[18];
    uint16_t length;
    uint8_t pad[6];
    const uint8_t *bytes;
};
static_assert(sizeof(MIRequest) == 56 && offsetof(MIRequest, bytes) == 48);

// The radio supplies sync, election-v1 and channel sequence. IO80211 supplies
// election-v2 and service TLVs. Validate the entire vector before replacing it.
inline bool validServiceTemplate(const uint8_t *p, size_t n) {
    if (!p || n < 43 || n > 1200 || p[0] != 24 || le16(p + 1) != 40) return false;
    for (size_t pos = 0; pos < n;) {
        if (n - pos < 3) return false;
        size_t len = le16(p + pos + 1);
        if (n - pos - 3 < len || p[pos] == 4 || p[pos] == 5 || p[pos] == 18 ||
            (pos && p[pos] == 24)) return false;
        pos += 3 + len;
    }
    return true;
}
inline size_t useServiceTemplate(uint8_t *frame, size_t used, size_t cap,
                                 const uint8_t *p, size_t n) {
    if (!used || used > cap || !validServiceTemplate(p,n)) return 0;
    size_t pos = 40;
    while (pos < used && (frame[pos] == 4 || frame[pos] == 5 || frame[pos] == 18)) {
        if (used - pos < 3) return 0;
        size_t len = le16(frame + pos + 1);
        if (used - pos - 3 < len) return 0;
        pos += 3 + len;
    }
    if (pos > used || n > cap - pos) return 0;
    memcpy(frame + pos, p, n);
    return pos + n;
}
}
