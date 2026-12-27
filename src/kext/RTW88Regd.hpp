/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
 * Dynamic IEEE 802.11 regulatory channel policy for AirPortRTW.
 * Pure header with no Apple ABI types so host ASan/UBSan tests exercise it directly.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

namespace RTW88Regd {

// Matches src/compat/net/mac80211.h channel flags.
constexpr uint32_t ChanDisabled = (1u << 0);
constexpr uint32_t ChanNoIR     = (1u << 1);
constexpr uint32_t ChanNoOFDM   = (1u << 6);
constexpr uint32_t ChanRadar    = (1u << 7);
constexpr uint32_t RegdFlagMask = ChanDisabled | ChanNoIR | ChanNoOFDM | ChanRadar;

enum class Domain : uint8_t {
    WW = 0,     // Safe worldwide fallback (ZZ / 00 / unknown)
    FCC,        // US / CA / Americas (1-11 active, 12-14 disabled, 36-48 & 149-165 active, 52-144 DFS)
    ETSI_EU,    // Europe / UK (1-13 active, 14 disabled, 36-48 active, 52-144 DFS, 149-165 passive SRD)
    ETSI_APAC,  // ID / SG / MY / AU / NZ / HK / IN / KR / TW / CN (1-13 active, 14 disabled, 36-48 & 149-165 active, 52-144 DFS)
    MKK         // JP (1-13 active, 14 active CCK/NO_OFDM, 36-48 active, 52-144 DFS, 149-165 disabled)
};

struct Stats {
    uint32_t total2g = 0;
    uint32_t total5g = 0;
    uint32_t activeCount = 0;
    uint32_t passiveCount = 0;
    uint32_t dfsCount = 0;
    uint32_t disabledCount = 0;
};

constexpr char upperAscii(char c) {
    return (c >= 'a' && c <= 'z') ? char(c - ('a' - 'A')) : c;
}

constexpr bool isAlpha2(const char *cc) {
    if (!cc || cc[0] == '\0') return false;
    const char a = upperAscii(cc[0]), b = upperAscii(cc[1]);
    return (a >= 'A' && a <= 'Z' && b >= 'A' && b <= 'Z');
}

constexpr uint16_t code(char a, char b) {
    return uint16_t((uint8_t(a) << 8) | uint8_t(b));
}

inline Domain domainForAlpha2(const char alpha2[2]) {
    if (!isAlpha2(alpha2)) return Domain::WW;
    const char a = upperAscii(alpha2[0]), b = upperAscii(alpha2[1]);
    const uint16_t c = code(a, b);
    if (c == code('J', 'P')) return Domain::MKK;
    switch (c) {
    case code('U', 'S'): case code('C', 'A'): case code('M', 'X'):
    case code('B', 'R'): case code('C', 'O'): case code('C', 'L'):
    case code('A', 'R'): case code('P', 'R'): case code('P', 'E'):
    case code('E', 'C'): case code('D', 'O'): case code('G', 'T'):
    case code('H', 'N'): case code('C', 'R'): case code('P', 'A'):
        return Domain::FCC;
    case code('I', 'D'): case code('S', 'G'): case code('M', 'Y'):
    case code('T', 'H'): case code('V', 'N'): case code('P', 'H'):
    case code('H', 'K'): case code('M', 'O'): case code('I', 'N'):
    case code('A', 'U'): case code('N', 'Z'): case code('K', 'R'):
    case code('T', 'W'): case code('C', 'N'): case code('B', 'N'):
    case code('K', 'H'): case code('L', 'A'): case code('M', 'M'):
        return Domain::ETSI_APAC;
    case code('E', 'U'): case code('G', 'B'): case code('D', 'E'):
    case code('F', 'R'): case code('E', 'S'): case code('I', 'T'):
    case code('N', 'L'): case code('S', 'E'): case code('F', 'I'):
    case code('N', 'O'): case code('D', 'K'): case code('A', 'T'):
    case code('B', 'E'): case code('C', 'H'): case code('I', 'E'):
    case code('P', 'L'): case code('P', 'T'): case code('C', 'Z'):
    case code('H', 'U'): case code('R', 'O'): case code('G', 'R'):
    case code('B', 'G'): case code('H', 'R'): case code('S', 'K'):
    case code('S', 'I'): case code('L', 'T'): case code('L', 'V'):
    case code('E', 'E'): case code('I', 'S'): case code('L', 'U'):
    case code('M', 'T'): case code('C', 'Y'): case code('T', 'R'):
    case code('A', 'E'): case code('S', 'A'): case code('I', 'L'):
    case code('Z', 'A'):
        return Domain::ETSI_EU;
    default:
        return Domain::WW;
    }
}

inline const char *domainName(Domain d) {
    switch (d) {
    case Domain::FCC:       return "FCC";
    case Domain::ETSI_EU:   return "ETSI-EU";
    case Domain::ETSI_APAC: return "ETSI-APAC";
    case Domain::MKK:       return "MKK";
    case Domain::WW:
    default:                return "WW";
    }
}

inline int freqToChannel(int freqMhz) {
    if (freqMhz == 2484) return 14;
    if (freqMhz >= 2412 && freqMhz <= 2472 && ((freqMhz - 2407) % 5) == 0)
        return (freqMhz - 2407) / 5;
    if (freqMhz >= 5180 && freqMhz <= 5825 && ((freqMhz - 5000) % 5) == 0)
        return (freqMhz - 5000) / 5;
    return 0;
}

// Returns regulatory bitmask (subset of RegdFlagMask) for a channel frequency.
inline uint32_t channelRegFlags(Domain d, int freqMhz) {
    const int ch = freqToChannel(freqMhz);
    if (ch <= 0) return ChanDisabled;

    if (ch <= 14) {
        if (ch <= 11) return 0;  // 2.4 GHz 1..11 active worldwide
        if (ch <= 13) {
            switch (d) {
            case Domain::ETSI_EU:
            case Domain::ETSI_APAC:
            case Domain::MKK:
                return 0;        // Active on ch 12..13
            case Domain::FCC:
                return ChanDisabled;
            case Domain::WW:
            default:
                return ChanNoIR; // Passive scan only until country is known
            }
        }
        // Channel 14 (2484 MHz): legal only in Japan (CCK/DSSS, no OFDM)
        return (d == Domain::MKK) ? ChanNoOFDM : ChanDisabled;
    }

    // 5 GHz UNII-1 (36..48): active in all supported domains
    if ((ch < 149 && (ch % 4) != 0) || (ch >= 149 && (ch - 149) % 4 != 0))
        return ChanDisabled;
    if (ch >= 36 && ch <= 48) return 0;
    // 5 GHz UNII-2A (52..64) & UNII-2C (100..144): DFS + passive initiation
    if ((ch >= 52 && ch <= 64) || (ch >= 100 && ch <= 144))
        return ChanRadar | ChanNoIR;
    // 5 GHz UNII-3 (149..165)
    if (ch >= 149 && ch <= 165) {
        switch (d) {
        case Domain::FCC:
        case Domain::ETSI_APAC:
            return 0;
        case Domain::WW:          // Only listen until the country is known.
        case Domain::ETSI_EU:
            return ChanNoIR;     // SRD passive in EU/GB
        case Domain::MKK:
            return ChanDisabled; // Not allocated in JP
        }
    }
    return ChanDisabled;
}

inline uint32_t applyToFlags(Domain d, int freqMhz, uint32_t hardwareFlags) {
    return hardwareFlags | channelRegFlags(d, freqMhz);
}

inline void accountChannel(Stats &st, int freqMhz, uint32_t newFlags) {
    const int ch = freqToChannel(freqMhz);
    if (ch <= 0) return;
    if (newFlags & ChanDisabled) {
        st.disabledCount++;
        return;
    }
    if (ch <= 14) st.total2g++;
    else st.total5g++;
    if (newFlags & ChanRadar) st.dfsCount++;
    if (newFlags & ChanNoIR) st.passiveCount++;
    else st.activeCount++;
}

inline bool parseBootArgAlpha2(const char *arg, char out[2]) {
    if (!arg || !isAlpha2(arg) || arg[2] != '\0') return false;
    const char a = upperAscii(arg[0]), b = upperAscii(arg[1]);
    if (a == 'X' || domainForAlpha2(arg) == Domain::WW) return false;
    out[0] = a;
    out[1] = b;
    return true;
}

}  // namespace RTW88Regd
