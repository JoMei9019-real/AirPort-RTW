/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#pragma once
#include <stdint.h>
#include <stddef.h>

/* Pure, bounded RSN validation shared by the ioctl and MLME paths. */
namespace RTW88Enterprise {
constexpr uint32_t Ccmp = 0x000fac04, Tkip = 0x000fac02;
constexpr uint32_t Psk = 0x000fac02, Dot1x = 0x000fac01;
constexpr uint32_t FtDot1x = 0x000fac03, FtPsk = 0x000fac04;
constexpr uint32_t Dot1xSha256 = 0x000fac05, Sae = 0x000fac08, Owe = 0x000fac12;
/* The Ventura SDK stops at PMKSA; later Apple headers define MSK as 9.
 * apple80211_key carries the first 32 bytes of MSK (the WPA2 PMK). */
constexpr uint32_t AppleMsk = 9;
struct Rsn {
    uint32_t group = 0;
    uint16_t pairwiseCount = 0, akmCount = 0, caps = 0, pmkids = 0;
    bool ccmp = false, psk = false, ftPsk = false;
    bool dot1x = false, ftDot1x = false, dot1xSha256 = false;
    bool sae = false, owe = false, otherAkm = false, groupMgmt = false;
};
inline uint16_t le16(const uint8_t *p) { return p[0] | (uint16_t(p[1]) << 8); }
inline uint32_t suite(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | p[3];
}
inline bool parse(const uint8_t *p, size_t n, Rsn &out) {
    out = {};
    if (!p || n < 8 || le16(p) != 1) return false;
    out.group = suite(p + 2);
    out.pairwiseCount = le16(p + 6); p += 8; n -= 8;
    if (!out.pairwiseCount || out.pairwiseCount > n / 4) return false;
    for (unsigned i = 0; i < out.pairwiseCount; ++i, p += 4, n -= 4)
        out.ccmp |= suite(p) == Ccmp;
    if (n < 2) return false;
    out.akmCount = le16(p); p += 2; n -= 2;
    if (!out.akmCount || out.akmCount > n / 4) return false;
    for (unsigned i = 0; i < out.akmCount; ++i, p += 4, n -= 4) {
        const uint32_t a = suite(p);
        if (a == Psk) out.psk = true;
        else if (a == FtPsk) out.ftPsk = true;
        else if (a == Dot1x) out.dot1x = true;
        else if (a == FtDot1x) out.ftDot1x = true;
        else if (a == Dot1xSha256) out.dot1xSha256 = true;
        else if (a == Sae) out.sae = true;
        else if (a == Owe) out.owe = true;
        else out.otherAkm = true;
    }
    if (!n) return true;
    if (n < 2) return false;
    out.caps = le16(p); p += 2; n -= 2;
    if (!n) return true;
    if (n < 2) return false;
    out.pmkids = le16(p); p += 2; n -= 2;
    if (out.pmkids > n / 16) return false;
    p += 16 * out.pmkids; n -= 16 * out.pmkids;
    if (!n) return true;
    if (n != 4) return false;
    out.groupMgmt = true;
    return true;
}
/* Accept real-world WPA2-Enterprise RSNs:
 *   - CCMP pairwise (including mixed CCMP+TKIP suites)
 *   - CCMP or TKIP group cipher
 *   - 802.1X (00-0F-AC:01), optionally paired with FT-802.1X (03) or SHA256-802.1X (05)
 *   - PMF-Capable (MFPC 0x0080) allowed when PMF-Required (MFPR 0x0040) is clear
 * Strictly reject MFPR=1 without BIP/IGTK, standalone 03/05, SAE/PSK/OWE, PMKIDs, or groupMgmt. */
inline bool selectedDot1x(const uint8_t *ie, size_t n) {
    Rsn r;
    return ie && n >= 2 && n <= 257 && ie[0] == 48 && size_t(ie[1]) + 2 == n &&
        parse(ie + 2, n - 2, r) && r.ccmp && r.dot1x &&
        !r.psk && !r.ftPsk && !r.sae && !r.owe && !r.otherAkm &&
        (r.group == Ccmp || r.group == Tkip) &&
        !(r.caps & 0x0040) && !r.pmkids && !r.groupMgmt;
}
// Only advertise the supported 802.1X and CCMP selection in the association
// request and M2, even if the input also lists FT or SHA-256 alternatives.
// Preserve the validated AP group cipher. This path does not negotiate PMF.
inline bool selectEnterpriseIE(const uint8_t *ie, size_t n, uint8_t out[22]) {
    if (!out || !selectedDot1x(ie, n)) return false;
    const uint8_t selected[22] = {48,20,1,0,0,15,172,ie[7],1,0,0,15,172,4,
                                  1,0,0,15,172,1,0,0};
    for (unsigned i = 0; i < sizeof(selected); ++i) out[i] = selected[i];
    return true;
}
/* Truthful detection for Enhanced Open (OWE, AKM 00-0F-AC:12, suite 18 decimal) so callers report
 * an accurate unsupported status rather than failing ambiguously. */
inline bool isOweRsn(const uint8_t *ie, size_t n) {
    Rsn r;
    return ie && n >= 2 && n <= 257 && ie[0] == 48 && size_t(ie[1]) + 2 == n &&
        parse(ie + 2, n - 2, r) && r.owe && !r.psk && !r.dot1x && !r.sae;
}
/* Positive evidence for a WPA2-only password target (including mixed CCMP+TKIP
 * pairwise and WPA2-PSK + FT-PSK mesh routers). Never infer PSK from an absent
 * or malformed scan record, and never downgrade a PSK/SAE transition or MFPR=1 AP. */
inline bool pskOnly(const uint8_t *ie, size_t n) {
    Rsn r;
    return ie && n >= 2 && n <= 257 && ie[0] == 48 && size_t(ie[1]) + 2 == n &&
        parse(ie + 2, n - 2, r) && r.ccmp && r.psk &&
        !r.dot1x && !r.ftDot1x && !r.dot1xSha256 && !r.sae && !r.owe && !r.otherAkm &&
        (r.group == Ccmp || r.group == Tkip) && !(r.caps & 0x0040);
}
inline bool eapol(const uint8_t *p, size_t n, uint8_t &type) {
    if (!p || n < 4 || p[0] < 1 || p[0] > 3 || p[1] > 3) return false;
    const size_t body = (size_t(p[2]) << 8) | p[3];
    if (body > n - 4) return false;
    type = p[1];
    return true;
}
inline bool dataAllowed(bool enterprise, bool authorized, uint16_t etherType) {
    return !enterprise || authorized || etherType == 0x888e;
}
// RX owns exchange creation and completion. Firmware TX status can arrive on
// another workloop, including after a reconnect to the same BSSID.
class M4Delivery {
    uint64_t generation = 0;
    uint64_t status = 0;  // zero = idle, even = waiting, odd = acknowledged
public:
    void reset() { __atomic_store_n(&status, uint64_t(0), __ATOMIC_RELEASE); }
    uint64_t ticket() {
        uint64_t current = __atomic_load_n(&status, __ATOMIC_ACQUIRE);
        if (current) return current & ~uint64_t(1);
        generation += 2;
        __atomic_store_n(&status, generation, __ATOMIC_RELEASE);
        return generation;
    }
    bool acknowledge(uint64_t ticket, bool acked) {
        if (!ticket || !acked) return false;
        return __atomic_compare_exchange_n(&status, &ticket, ticket | 1, false,
                                           __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
    bool consume() {
        uint64_t current = __atomic_load_n(&status, __ATOMIC_ACQUIRE);
        return (current & 1) && __atomic_compare_exchange_n(&status, &current, uint64_t(0),
                                                            false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
};
enum class Auth { Invalid, Open, Personal, Enterprise };
inline Auth auth(uint32_t lower, uint32_t upper, uint32_t keylen,
                 const uint8_t *ie, size_t capacity) {
    if (lower != 1) return Auth::Invalid; // Apple OPEN authentication
    if (!upper) return keylen ? Auth::Invalid : Auth::Open;
    constexpr uint32_t personal = (1u << 1) | (1u << 3) | (1u << 7);
    constexpr uint32_t enterprise = (1u << 2) | (1u << 5);
    if ((upper & enterprise) && !(upper & personal)) {
        if ((upper & ~(enterprise | 1u)) || keylen || !ie || capacity < 2)
            return Auth::Invalid;
        size_t n = size_t(ie[1]) + 2;
        return n <= capacity && selectedDot1x(ie, n) ? Auth::Enterprise : Auth::Invalid;
    }
    if ((upper & personal) && !(upper & ((1u << 5) | (1u << 8))))
        return keylen == 32 ? Auth::Personal : Auth::Invalid;
    return Auth::Invalid;
}
} // namespace RTW88Enterprise
