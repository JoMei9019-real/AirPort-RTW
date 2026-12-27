#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Sequoia 900-byte and Tahoe 908-byte ASSOCIATE envelopes.
// Validate the shared prefix independently of the Tahoe station address.
// Mode and both auth fields use 32 bits rather than the Ventura controller ABI.
// Never cast this wire prefix to apple80211_assoc_data.
// The optional extended key slot is read only for explicitly typed passwords.
// The unknown tail is never interpreted as RSN or credentials.
namespace RTW88AssocWire {
constexpr size_t RequestSize = 900, TahoeRequestSize = 908, PrefixSize = 108, PasswordPrefixSize = 140;
// Apple80211Associate2 on Intel Tahoe 25G342, before Legacy translation.
constexpr size_t TahoeFlagsOffset = 0x1d4, TahoeStationAddressOffset = 0x200;
constexpr uint8_t TahoePrivateAddressPresent = 0x08;
inline bool supportedRequestSize(size_t n) {
    return n == RequestSize || n == TahoeRequestSize;
}
struct StationAddress {
    enum class Mode : uint8_t { Unspecified, Default, Private };
    Mode mode = Mode::Unspecified;
    uint8_t bytes[6] = {};
};
struct Personal {
    uint32_t mode, lower, upper, ssidLength, keyLength, cipher;
    uint8_t ssid[32], bssid[6], key[64];
    StationAddress station;
};
inline bool decodeTahoeStationAddress(const uint8_t *p, size_t n, StationAddress &out) {
    out = {};
    if (!p || n != TahoeRequestSize) return false;
    if (!(p[TahoeFlagsOffset] & TahoePrivateAddressPresent)) {
        out.mode = StationAddress::Mode::Default;
        return true;
    }
    const uint8_t *mac = p + TahoeStationAddressOffset;
    if ((mac[0] & 3) != 2) return false; // Locally administered unicast.
    out.mode = StationAddress::Mode::Private;
    memcpy(out.bytes, mac, sizeof(out.bytes));
    return true;
}
inline uint32_t le32(const uint8_t *p) {
    return uint32_t(p[0]) | uint32_t(p[1])<<8 | uint32_t(p[2])<<16 | uint32_t(p[3])<<24;
}
inline bool decode(const uint8_t *p, size_t n, Personal &out) {
    if (!p || (n != PrefixSize && n != PasswordPrefixSize) || le32(p)!=1 || le32(p+4)!=2 || le32(p+8)!=1)
        return false;
    const uint32_t upper=le32(p+12), ssidLength=le32(p+16), keyLength=le32(p+64);
    const uint32_t cipher=le32(p+68);
    const bool password=cipher==10 && (upper==8 || upper==4096 || upper==(4096|8));
    const uint32_t keyVersion=le32(p+60);
    // Sequoia can send version 0 for a truly open, keyless association.
    // Never relax the required key version for secured requests.
    const bool openWithoutKey = keyVersion==0 && upper==0 &&
                                keyLength==0 && cipher==0;
    if (!ssidLength || ssidLength>32 ||
        (keyVersion!=1 && !openWithoutKey)) return false;
    if (password) {
        if (!keyLength || keyLength>63 || keyLength>n-76) return false;
        for(uint32_t i=0;i<keyLength;++i)if(!p[76+i])return false;
    } else {
        if ((upper!=0 && upper!=8 && upper!=(4096|8)) || (upper ? keyLength!=32 : keyLength!=0)) return false;
        if (upper && cipher!=6 && cipher!=7) return false;
    }
    for (uint32_t i=0;i<ssidLength;++i) if (!p[20+i]) return false;
    if (p[52]&1) return false; // A selected BSSID must be unicast (zero is allowed).
    out={};out.mode=2;out.lower=1;out.upper=upper;out.ssidLength=ssidLength;
    out.keyLength=keyLength;out.cipher=le32(p+68);
    memcpy(out.ssid,p+20,ssidLength);memcpy(out.bssid,p+52,6);
    if (keyLength) memcpy(out.key,p+76,keyLength);
    return true;
}
inline void wipe(void *p,size_t n) {
    volatile uint8_t *q=static_cast<volatile uint8_t *>(p);while(n--) *q++=0;
}
}
