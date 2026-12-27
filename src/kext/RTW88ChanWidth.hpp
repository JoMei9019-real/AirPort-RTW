//
//  RTW88ChanWidth.hpp
//  AirPortRTW
//
//  Pure, host-testable IEEE 802.11 HT/VHT operating channel-width parser &
//  validator (IEEE 802.11-2020 §9.4.2.57 & §9.4.2.159).
//  - Validates VHT80 center channel (CCFS0) contains the primary channel (prevents
//    malformed beacons or ch 165 from tuning center_freq1 off-band).
//  - Allows fresh Assoc Response HT/VHT Operation IEs to override stale cached
//    beacon IEs when present.
//
#pragma once

#include <stdint.h>

namespace RTW88ChanWidth {

static constexpr uint8_t kEidHtOperation  = 61;
static constexpr uint8_t kEidVhtOperation = 192;

struct Ops {
    bool    hasHtOp     = false;
    bool    htStaWidth  = false;
    uint8_t sco         = 0;     // 0=none, 1=above, 3=below
    bool    hasVhtOp    = false;
    uint8_t vhtWidth    = 0;     // 0=20/40, 1=80/160/80+80, 2/3=deprecated
    uint8_t vhtSeg0     = 0;     // CCFS0
};

struct Result {
    uint8_t  widthMHz     = 20;
    uint32_t centerFreq1  = 0;
};

static inline void parseOps(const uint8_t *ies, uint32_t len, Ops &out) {
    if (!ies) return;
    for (uint32_t i = 0; i + 2u <= len; ) {
        const uint8_t id = ies[i];
        const uint8_t elen = ies[i + 1];
        if (i + 2u + elen > len) break;
        const uint8_t *d = ies + i + 2u;
        if (id == kEidHtOperation && elen >= 2) {
            out.hasHtOp = true;
            out.sco = d[1] & 0x03u;
            out.htStaWidth = (d[1] & 0x04u) != 0;
        } else if (id == kEidVhtOperation && elen >= 3) {
            out.hasVhtOp = true;
            out.vhtWidth = d[0];
            out.vhtSeg0 = d[1];
        }
        i += 2u + elen;
    }
}

static inline uint8_t vht80Center(uint16_t primaryChan) {
    static const uint8_t centers[] = {42, 58, 106, 122, 138, 155};
    for (uint8_t center : centers) {
        const int diff = (int)primaryChan - (int)center;
        if (diff == -6 || diff == -2 || diff == 2 || diff == 6) return center;
    }
    return 0;
}

// Each 5 GHz 40 MHz pair has one permitted secondary-channel direction.
static inline bool validHt40(uint16_t ch, bool is5GHz, uint8_t sco) {
    if (sco != 1 && sco != 3) return false;
    if (!is5GHz)
        return ch >= 1 && ch <= 13 && (sco == 1 ? ch <= 9 : ch >= 5);
    const uint16_t low = (sco == 1) ? ch : (ch >= 4 ? ch - 4 : 0);
    return (low >= 36 && low <= 60 && (low - 36) % 8 == 0) ||
           (low >= 100 && low <= 140 && (low - 100) % 8 == 0) ||
           low == 149 || low == 157;
}

static inline Result resolve(uint16_t primaryChan, uint32_t primaryFreqMHz,
                             bool is5GHz, bool htAllowed, bool chip40,
                             bool chip80, const Ops &ops) {
    Result r {20, primaryFreqMHz};
    if (!htAllowed)
        return r;

    if (chip40 && ops.hasHtOp && ops.htStaWidth &&
        validHt40(primaryChan, is5GHz, ops.sco)) {
        r.widthMHz = 40;
        r.centerFreq1 = (uint32_t)((int)primaryFreqMHz + (ops.sco == 1 ? 10 : -10));
    }

    if (chip80 && is5GHz && ops.hasVhtOp && ops.vhtWidth == 1 &&
        ops.vhtSeg0 && vht80Center(primaryChan) == ops.vhtSeg0) {
        r.widthMHz = 80;
        r.centerFreq1 = (uint32_t)(5000 + 5 * (uint32_t)ops.vhtSeg0);
    }

    return r;
}

static inline Result resolveFromIes(uint16_t primaryChan, uint32_t primaryFreqMHz,
                                    bool is5GHz, bool htAllowed, bool chip40,
                                    bool chip80,
                                    const uint8_t *beaconIes, uint32_t beaconLen,
                                    const uint8_t *assocIes = nullptr, uint32_t assocLen = 0) {
    Ops ops {};
    // Parse cached beacon first, then let fresh Assoc Response override per-IE.
    parseOps(beaconIes, beaconLen, ops);
    if (assocIes && assocLen)
        parseOps(assocIes, assocLen, ops);
    return resolve(primaryChan, primaryFreqMHz, is5GHz, htAllowed, chip40, chip80, ops);
}

} // namespace RTW88ChanWidth
