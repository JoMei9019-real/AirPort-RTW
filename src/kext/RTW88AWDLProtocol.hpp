/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Wire-format facts: AWDL action header and TLVs, independently implemented.
 * References and supported subset are documented in V22_AWDL.md.
 * This header deliberately has no IOKit dependency so production parsing and
 * time arithmetic can run under ASan/UBSan with malformed radio frames. */
namespace RTW88AWDL {
constexpr uint8_t BSSID[6] = {0x00,0x25,0x00,0xff,0x94,0x73};
constexpr unsigned MaxFrame = 4096;
// Decode an MSDU independently of the 802.11/QoS envelope. A-MSDU carries
// one such envelope per subframe, preceded by DA, SA and a big-endian length.
inline bool dataPayload(const uint8_t *p, size_t n, uint16_t &etherType) {
    static const uint8_t snap[8] = {0xaa,0xaa,3,0,0x17,0xf2,8,0};
    if (!p || n < 16 || memcmp(p, snap, sizeof(snap)) ||
        p[8] != 3 || p[9] != 4) return false;
    etherType = uint16_t(p[14]) << 8 | p[15];
    return true;
}

/* iOS 27 can put an RFC 1042 length prefix before the AWDL MSDU in
 * a non-aggregated QoS frame. The length excludes the eight-byte prefix. */
inline bool unwrapLengthPrefixedMSDU(const uint8_t *&p, size_t &length)
{
    static const uint8_t rfc1042[6] = {0xaa, 0xaa, 3, 0, 0, 0};
    if (!p || length < 24 || memcmp(p, rfc1042, sizeof(rfc1042)))
        return false;
    const size_t innerLength = (size_t(p[6]) << 8) | p[7];
    uint16_t etherType;
    if (innerLength >= 1536 || innerLength > length - 8 ||
        !dataPayload(p + 8, innerLength, etherType))
        return false;
    p += 8;
    length = innerLength;
    return true;
}

/* Apple can hand TX down as Ethernet II or as 802.3 with the AWDL
 * SNAP/data envelope already in place (AirPort_RTW89 f98563e). */
inline bool txPayload(const uint8_t *prefix, size_t copied, size_t length,
                      uint16_t &etherType, size_t &networkOffset)
{
    if (!prefix || copied < 14 || length < 14) return false;
    etherType = uint16_t(prefix[12]) << 8 | prefix[13];
    networkOffset = 14;
    if (etherType >= 1536) return true;
    if (etherType > 1500 || etherType != length - 14 ||
        !dataPayload(prefix + 14, copied - 14, etherType) || etherType < 1536)
        return false;
    networkOffset = 30;
    return true;
}

template <typename Deliver>
bool receiveAggregate(const uint8_t *p, size_t n, const uint8_t *local, Deliver deliver) {
    if (!p || !local || !n) return false;
    // Validate the complete aggregate before delivering any of its packets.
    // A malformed trailing subframe must not produce a partial delivery.
    for (unsigned pass = 0; pass < 2; ++pass) {
        size_t offset = 0;
        while (offset < n) {
            if (n - offset < 14) return false;
            const uint8_t *sub = p + offset;
            const size_t length = size_t(sub[12]) << 8 | sub[13];
            uint16_t type = 0;
            if (length > n - offset - 14) return false;
            const uint8_t *msdu = sub + 14;
            size_t msduLength = length;
            // The RFC 1042 length envelope belongs to the MSDU, so handle
            // it inside each subframe as well as in standalone QoS data.
            unwrapLengthPrefixedMSDU(msdu, msduLength);
            if (!dataPayload(msdu, msduLength, type)) return false;
            if (pass && ((sub[0] & 1) || !memcmp(sub, local, 6)))
                deliver(sub, sub + 6, type, msdu + 16, msduLength - 16);
            offset += 14 + length;
            if (offset == n) break;
            const size_t padding = (4 - ((14 + length) & 3)) & 3;
            if (n - offset < padding + 14) return false;
            offset += padding;
        }
    }
    return true;
}
inline uint16_t le16(const uint8_t *p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
inline uint32_t le32(const uint8_t *p) { return uint32_t(le16(p)) | uint32_t(le16(p+2))<<16; }
inline void put16(uint8_t *p, uint16_t v) { p[0]=uint8_t(v); p[1]=uint8_t(v>>8); }
inline void put32(uint8_t *p, uint32_t v) { for (unsigned i=0;i<4;++i) p[i]=uint8_t(v>>(8*i)); }
inline bool unicast(const uint8_t *p) {
    uint8_t any=0; for (unsigned i=0;i<6;++i) any|=p[i];
    return any && !(p[0]&1);
}
// The PCIe firmware exposes ACK/no-ACK for management TX, but no per-peer
// retry histogram here. Use the signal of the destination's own AWDL frames.
struct PeerDataRate {
    uint64_t sampleUS = 0, changedUS = 0;
    int signalTimes8 = 0;
    uint8_t mbps = 12;

    void observe(int8_t dbm, uint64_t now) {
        if (dbm >= 0 || dbm == -128) return;
        if (!sampleUS || now < sampleUS || now - sampleUS >= 5000000) {
            signalTimes8 = 8 * dbm;
            mbps = 12;
            changedUS = now;
        } else {
            signalTimes8 += dbm - signalTimes8 / 8;
        }
        sampleUS = now;
        // Lower the selected rate immediately on a weakening signal. Require
        // 3 dB of margin and one second before raising it again.
        const int signal = signalTimes8 / 8;
        const uint8_t ceiling = signal < -80 ? 6 : signal < -70 ? 12 : 24;
        const uint8_t next = signal < -77 ? 6 : signal < -67 ? 12 : 24;
        if (mbps > ceiling || (next > mbps && now - changedUS >= 1000000)) {
            mbps = mbps > ceiling ? ceiling : next;
            changedUS = now;
        }
    }

    uint8_t forUnicast(uint64_t now) const {
        return sampleUS && now >= sampleUS && now - sampleUS < 5000000 ? mbps : 12;
    }
};

struct Sequence {
    uint8_t channel[16] = {};
    uint8_t count = 0, stride = 0, encoding = 0;
    uint16_t fillChannel = 0;
};
inline bool parseSequence(const uint8_t *p, size_t n, Sequence &out) {
    if (!p || n<6 || p[0]!=15 || p[2]!=0 || p[3]>15) return false;
    const unsigned width=p[1]==0 ? 1 : (p[1]==1 || p[1]==3 ? 2 : 0);
    if (!width || n<6+16*width) return false;
    // 0xffff means no fill beyond the sequence; support the common full list.
    if (le16(p+4)!=0xffff) return false;
    Sequence value; value.count=16; value.stride=uint8_t(p[3]+1);
    value.encoding=p[1]; value.fillChannel=le16(p+4);
    for (unsigned i=0;i<16;++i) {
        uint8_t ch=p[6+i*width+(p[1]==1 ? 1 : 0)];
        if (ch>196) return false; // 0 explicitly means unavailable.
        value.channel[i]=ch;
    }
    out=value;
    return true;
}
struct Action {
    uint16_t actionOffset=0, syncOffset=0;
    uint16_t awPeriod=0, afPeriod=0, countdown=0, awCounter=0, commonLength=0;
    uint8_t subtype=0, presence=0, nextAwChannel=0, masterChannel=0, master[6]={};
    Sequence sequence;
    bool electionValid=false, electionMasterMismatch=false, versionValid=false;
    bool serviceResponse=false, serviceParams=false, dataPathState=false, arpa=false, bloom=false;
    uint32_t tlvMask=0;
    uint16_t serviceResponseLength=0, serviceParamsLength=0, dataPathStateLength=0, arpaLength=0, bloomLength=0;
    uint16_t serviceResponseValueLength=0, serviceResponseFragmentOffset=0;
    uint8_t servicePtrCount=0, serviceTxtCount=0, serviceSrvCount=0, serviceOtherCount=0;
    uint16_t dataPathFlags=0, dataPathSocialChannels=0, dataPathExtFlags=0;
    uint16_t dataPathInfraChannel=0, dataPathUmi=0, dataPathUnicastOptionsLength=0;
    uint8_t dataPathInfraBSSID[6]={}, dataPathInfraAddress[6]={}, dataPathAWDLAddress[6]={};
    bool dataPathLayoutValid=false;
    uint16_t serviceUpdateIndex=0; uint32_t serviceBitmask=0;
    uint8_t serviceResponseKeyLength=0, serviceResponseDnsType=0, serviceResponseCount=0;
    uint8_t arpaFlags=0, arpaNameLength=0;
    uint8_t trailingPaddingBytes=0;
    uint8_t version=0, deviceClass=0;
    uint8_t syncAddress[6]={};
    uint32_t masterCounter=0, masterMetric=0, height=0;
};
inline bool actionHeader(const uint8_t *p, size_t n) {
    return p && n>=16 && p[0]==127 && p[1]==0 && p[2]==0x17 &&
        p[3]==0xf2 && p[4]==8 && p[5]==0x10 && (p[6]==0 || p[6]==3);
}
/* RTW89 found that older IO80211 can panic while decompressing Service
 * Response and ARPA TLVs. Keep them in our own parser; omit them only
 * from the experimental Apple action handoff. */
inline size_t copyAppleActionBody(uint8_t *out, const uint8_t *body, size_t length)
{
    if (!out || !actionHeader(body, length)) return 0;
    memcpy(out, body, 16);
    size_t written = 16;
    for (size_t offset = 16; length - offset >= 3;) {
        const uint8_t type = body[offset];
        const size_t field = 3 + le16(body + offset + 1);
        if (field > length - offset) return 0;
        if (type != 2 && type != 0x10) {
            memcpy(out + written, body + offset, field);
            written += field;
        }
        offset += field;
    }
    return written;
}

struct ParseFailure { const char *reason="ok"; size_t offset=0; };
inline bool parseAction(const uint8_t *p, size_t n, Action &out, ParseFailure *failure=nullptr) {
    if (failure) *failure=ParseFailure{};
    auto reject=[&](const char *reason, size_t offset)->bool {
        if (failure) { failure->reason=reason; failure->offset=offset; }
        return false;
    };
    if (!p || n>MaxFrame) return reject("frame-size",0);
    Action a;
    if (!actionHeader(p,n)) {
        if (n<40 || p[0]!=0xd0 || (p[1]&0xc7) ||
            memcmp(p+16,BSSID,6) || !unicast(p+10) || !actionHeader(p+24,n-24)) return reject("action-header",0);
        a.actionOffset=24;
    }
    a.subtype=p[a.actionOffset+6];
    bool haveSync=false, haveSequence=false, haveElection=false, haveVersion=false;
    uint8_t electedMaster[6]={};
    Sequence embedded;
    size_t pos=a.actionOffset+16;
    while (pos<n) {
        if (n-pos<3) {
            /* Real Apple AWDL action frames may carry up to two NUL pad bytes
             * after the final TLV. They are not another TLV header and must
             * not invalidate an otherwise complete MIF/PSF. Be deliberately
             * strict: only 1-2 zero bytes are accepted. */
            const size_t rem = n-pos;
            bool zeroPad = rem <= 2;
            for (size_t i=0; zeroPad && i<rem; ++i) zeroPad = p[pos+i] == 0;
            if (!zeroPad) return reject("trailing-tlv-header",pos);
            a.trailingPaddingBytes = (uint8_t)rem;
            pos = n;
            break;
        }
        const unsigned type=p[pos], len=le16(p+pos+1);
        if (type < 32) a.tlvMask |= (1u << type);
        pos+=3;
        if (len>n-pos) return reject("truncated-tlv",pos-3);
        const uint8_t *v=p+pos;
        if (type==4) {
            if (haveSync || len<33) return reject("sync-size-or-duplicate",pos);
            haveSync=true; a.syncOffset=uint16_t(pos);
            /* OpenAWDL's synchronization-parameters TLV carries the concrete
             * next-AW and master channel in bytes 0 and 3 respectively. Keep
             * them separate from the channel-sequence fill sentinel: 0xff is
             * not a real channel. */
            a.nextAwChannel=v[0]; a.masterChannel=v[3];
            a.countdown=le16(v+1); a.awPeriod=le16(v+5); a.afPeriod=le16(v+7);
            a.commonLength=le16(v+13); a.presence=v[27]; a.awCounter=le16(v+29);
            memcpy(a.master,v+21,6);
            if (!a.awPeriod || a.awPeriod>1024 || !a.afPeriod || a.afPeriod>4096 ||
                !a.presence || a.presence>16 || (a.presence&(a.presence-1)) ||
                a.countdown>uint32_t(a.awPeriod)*a.presence ||
                a.commonLength>a.awPeriod*a.presence || !unicast(a.master)) return reject("sync-fields",pos);
            if (len>33 && !parseSequence(v+33,len-33,embedded)) return reject("embedded-sequence",pos+33);
        } else if (type==24) {
            if (haveElection || len<40) return reject("election-size-or-duplicate",pos);
            haveElection=true;
            memcpy(electedMaster,v,6); memcpy(a.syncAddress,v+6,6);
            a.masterCounter=le32(v+12); a.height=le32(v+16); a.masterMetric=le32(v+20);
            if (!unicast(electedMaster) || !unicast(a.syncAddress) || a.height>10) return reject("election-fields",pos);
        } else if (type==18) {
            if (haveSequence || !parseSequence(v,len,a.sequence)) return reject("sequence",pos);
            haveSequence=true;
        } else if (type==21) {
            if (haveVersion || len<2) return reject("version-size-or-duplicate",pos);
            haveVersion=true; a.version=v[0]; a.deviceClass=v[1];
        } else if (type==2) {
            a.serviceResponse = true;
            if (a.serviceResponseCount != 0xff) ++a.serviceResponseCount;
            if (!a.serviceResponseLength) a.serviceResponseLength=(uint16_t)len;
            /* Service Response Descriptor: key-length + key (DNS name plus
             * one-byte RR type) + total value length + fragment offset +
             * fragment. Keep only bounded scalar metadata; payload stays
             * opaque and is never trusted for allocation sizes. */
            if (len >= 8) {
                const uint16_t keyLen=le16(v);
                if (keyLen && keyLen <= 255 && size_t(keyLen)+6 <= len) {
                    a.serviceResponseKeyLength=(uint8_t)keyLen;
                    a.serviceResponseDnsType=v[1+keyLen];
                    if (a.serviceResponseDnsType==12 && a.servicePtrCount!=0xff) ++a.servicePtrCount;
                    else if (a.serviceResponseDnsType==16 && a.serviceTxtCount!=0xff) ++a.serviceTxtCount;
                    else if (a.serviceResponseDnsType==33 && a.serviceSrvCount!=0xff) ++a.serviceSrvCount;
                    else if (a.serviceOtherCount!=0xff) ++a.serviceOtherCount;
                    a.serviceResponseValueLength=le16(v+2+keyLen);
                    a.serviceResponseFragmentOffset=le16(v+4+keyLen);
                }
            }
        } else if (type==6) {
            a.serviceParams = true; a.serviceParamsLength=(uint16_t)len;
            if (len >= 9) { a.serviceUpdateIndex=le16(v+3); a.serviceBitmask=le32(v+5); }
        } else if (type==12) {
            a.dataPathState = true; a.dataPathStateLength=(uint16_t)len;
            if (len >= 2) {
                a.dataPathFlags=le16(v);
                size_t dp=2;
                bool ok=true;
                if (a.dataPathFlags & 0x0100) {
                    if (dp+3>len) ok=false; else dp+=3;
                }
                if (ok && (a.dataPathFlags & 0x0200)) {
                    if (dp+2>len) ok=false;
                    else { a.dataPathSocialChannels=le16(v+dp); dp+=2; }
                }
                if (ok && (a.dataPathFlags & 0x0001)) {
                    if (dp+8>len) ok=false;
                    else {
                        memcpy(a.dataPathInfraBSSID,v+dp,6); dp+=6;
                        a.dataPathInfraChannel=le16(v+dp); dp+=2;
                    }
                }
                if (ok && (a.dataPathFlags & 0x0002)) {
                    if (dp+6>len) ok=false;
                    else { memcpy(a.dataPathInfraAddress,v+dp,6); dp+=6; }
                }
                if (ok && (a.dataPathFlags & 0x0004)) {
                    if (dp+6>len) ok=false;
                    else { memcpy(a.dataPathAWDLAddress,v+dp,6); dp+=6; }
                }
                if (ok && (a.dataPathFlags & 0x0010)) {
                    if (dp+2>len) ok=false;
                    else { a.dataPathUmi=le16(v+dp); dp+=2; }
                }
                if (ok && (a.dataPathFlags & 0x1000)) {
                    if (dp+2>len) ok=false;
                    else {
                        a.dataPathUnicastOptionsLength=le16(v+dp); dp+=2;
                        if (dp+a.dataPathUnicastOptionsLength>len) ok=false;
                        else dp+=a.dataPathUnicastOptionsLength;
                    }
                }
                if (ok && (a.dataPathFlags & 0x8000)) {
                    if (dp+2>len) ok=false;
                    else {
                        a.dataPathExtFlags=le16(v+dp); dp+=2;
                        if (a.dataPathExtFlags & 0x0001) { if (dp+2>len) ok=false; else dp+=2; }
                        if (ok && (a.dataPathExtFlags & 0x0004)) { if (dp+4>len) ok=false; else dp+=4; }
                        if (ok && (a.dataPathExtFlags & 0x0040)) { if (dp+12>len) ok=false; else dp+=12; }
                    }
                }
                a.dataPathLayoutValid=ok && dp<=len;
            }
        } else if (type==16) {
            a.arpa = true; a.arpaLength=(uint16_t)len;
            if (len >= 2) { a.arpaFlags=v[0]; a.arpaNameLength=v[1]; }
        } else if (type==22) {
            a.bloom = true; a.bloomLength=(uint16_t)len;
        }
        pos+=len;
    }
    if (!haveSync) return reject("missing-sync",n);
    /* Election-v2 and Sync-Parameters can legitimately straddle an election
     * transition and momentarily name different masters.  Do not discard the
     * whole MIF/PSF: timing, channel sequence, Version TLV and peer identity
     * are still useful.  Mark Election-v2 unusable for this frame instead of
     * trusting either conflicting master. */
    if (haveElection && memcmp(electedMaster,a.master,6))
        a.electionMasterMismatch=true;
    a.electionValid=haveElection && !a.electionMasterMismatch;
    a.versionValid=haveVersion;
    if (!haveSequence) a.sequence=embedded;
    if (!a.sequence.count || a.sequence.stride!=a.presence) return reject("sequence-presence",n);
    out=a;
    return true;
}

// Driver-owned fallback when IO80211 never submits SYNC_FRAME_TEMPLATE.
// Wire layout references: seemoo-lab/owl src/frame.h and protocol paper,
// https://owlink.org/wiki/ (see V43_AWDL.md). No private Apple payload layout.
constexpr size_t NativeFrameSize = 320;
inline uint8_t opClassForChannel(uint8_t channel) {
    if (!channel) return 0;
    return channel <= 14 ? 0x51 : 0x80;
}
inline size_t buildNativeAction(uint8_t *out, size_t capacity, const uint8_t *local,
                               const Action &a, uint8_t subtype,
                               const uint8_t *airDropServiceId=nullptr,
                               uint8_t airDropServiceIdLength=0,
                               const uint8_t *infraAddress=nullptr,
                               const uint8_t *infraBSSID=nullptr,
                               uint16_t infraChannel=0) {
    if (!out || capacity<NativeFrameSize || !local || !unicast(local) ||
        !unicast(a.master) || !unicast(a.syncAddress) || a.sequence.count!=16 ||
        a.sequence.stride!=a.presence || !a.presence || a.presence>16 ||
        (a.presence&(a.presence-1)) || !a.awPeriod || a.awPeriod>1024 ||
        !a.afPeriod || a.afPeriod>4096 || a.commonLength>a.awPeriod*a.presence ||
        a.height>10 || (subtype!=0 && subtype!=3)) return 0;
    for(unsigned i=0;i<16;++i) if(a.sequence.channel[i]>196) return 0;
    memset(out,0,NativeFrameSize);
    out[0]=0xd0; memset(out+4,255,6); memcpy(out+10,local,6); memcpy(out+16,BSSID,6);
    const uint8_t header[]={127,0,0x17,0xf2,8,0x10,subtype,0};
    memcpy(out+24,header,sizeof(header));
    size_t offset=40;
    auto tlv=[&](uint8_t type, unsigned length)->uint8_t* {
        if (offset + 3 + length > capacity) return nullptr;
        out[offset]=type;put16(out+offset+1,uint16_t(length));
        uint8_t *v=out+offset+3;offset+=3+length;return v;
    };
    // OpenAWDL/OWL transmits the 16-entry channel sequence using the
    // operating-class representation.  The social channels used by AWDL are
    // 6/44/149 -> operating classes 0x51/0x80/0x80 respectively.
    auto sequence=[&](uint8_t *v) {
        v[0]=15;v[1]=3;v[2]=0;v[3]=a.presence-1;put16(v+4,0xffff);
        for (unsigned i=0;i<16;++i) {
            v[6+i*2]=a.sequence.channel[i];
            v[7+i*2]=opClassForChannel(a.sequence.channel[i]);
        }
    };
    // 33-byte fixed synchronization payload + 38-byte OPCLASS sequence +
    // two padding bytes, matching the public OWL wire layout.
    uint8_t *v=tlv(4,73); if(!v) return 0;
    v[0]=a.sequence.channel[0];put16(v+1,a.awPeriod*a.presence);
    v[3]=a.sequence.channel[0];put16(v+5,a.awPeriod);put16(v+7,a.afPeriod);
    put16(v+9,0x1800);put16(v+11,a.awPeriod);put16(v+13,a.commonLength);
    v[17]=v[18]=v[19]=v[20]=a.presence-1;memcpy(v+21,a.master,6);v[27]=a.presence;
    sequence(v+33);
    v=tlv(5,21); if(!v) return 0; v[3]=uint8_t(a.height);memcpy(v+5,a.master,6);
    put32(v+11,a.masterMetric);put32(v+15,60);
    // 38-byte sequence plus the three padding bytes used by OWL.
    v=tlv(18,41); if(!v) return 0; sequence(v);
    v=tlv(24,40); if(!v) return 0; memcpy(v,a.master,6);memcpy(v+6,a.syncAddress,6);
    put32(v+12,a.masterCounter);put32(v+16,a.height);put32(v+20,a.masterMetric);put32(v+24,60);
    /* Service Parameters are retained even with an empty legacy bitmap.
     * Modern AirDrop service discovery itself is Bonjour/mDNS over awdl0; this
     * TLV still advertises the service update index/control-plane presence. */
    v=tlv(6,9); if(!v) return 0;
    v[0]=v[1]=v[2]=0; put16(v+3,0); put32(v+5,0);

    /* Beta 10: when macOS has actually emitted its local _airdrop._tcp
     * Bonjour instance, mirror that exact 12-hex service ID into the native
     * MIF Service Response descriptor. This avoids inventing AirDrop identity:
     * until the host stack provides a service ID, no Service Response is sent.
     *
     * Descriptor value (Wireshark/Project Zero compatible):
     *   key = compressed "_airdrop._tcp.local" (C007) + PTR type
     *   value = <service-id>._airdrop._tcp.local
     */
    if (subtype==3 && airDropServiceId && airDropServiceIdLength==12) {
        v=tlv(2,24); if(!v) return 0;
        put16(v,3);                 // key length includes DNS RR type
        v[2]=0xc0; v[3]=0x07;      // _airdrop._tcp.local
        v[4]=12;                    // PTR
        put16(v+5,15);              // total PTR value length
        put16(v+7,0);               // fragment offset
        v[9]=12;
        memcpy(v+10,airDropServiceId,12);
        v[22]=0xc0; v[23]=0x07;
    }
    // OWL advertises HT capabilities and ARPA only in MIFs, not PSFs.  Keeping
    // that distinction matters because MIF is the peer-promotion frame.
    if (subtype==3) {
        v=tlv(7,8); if(!v) return 0;
        put16(v,0);put16(v+2,0x11ce);v[4]=0x1b;v[5]=0xff;put16(v+6,0);
        v=tlv(16,22); if(!v) return 0; v[0]=3;v[1]=18;memcpy(v+2,"rtw88-",6);
        const char digits[]="0123456789abcdef";
        for(unsigned i=0;i<6;++i){v[8+2*i]=digits[local[i]>>4];v[9+2*i]=digits[local[i]&15];}
        v[20]=0xc0;v[21]=0x0c; // compressed .local suffix
    }
    /* Data Path State: emit only capabilities whose fields we actually
     * provide. Beta 10 advertised bits 10/11 without their modern Apple
     * semantics. Beta 11 switches to a self-consistent variable layout:
     * country + social map + optional infrastructure identity + AWDL address
     * + extension flags declaring that the social-channel map is supported. */
    uint16_t social=0;
    for(unsigned i=0;i<16;++i) social |= a.sequence.channel[i]==6 ? 1 : a.sequence.channel[i]==44 ? 2 : a.sequence.channel[i]==149 ? 4 : 0;
    const bool haveInfraAddr = infraAddress && unicast(infraAddress);
    const bool haveInfra = infraBSSID && unicast(infraBSSID) && infraChannel>0 && infraChannel<=196;
    uint16_t dpFlags = 0x8324; // ext flags, country, social map, dualband, AWDL addr
    unsigned dpLength = 15;
    if (haveInfra) { dpFlags |= 0x0001; dpLength += 8; }
    if (haveInfraAddr) { dpFlags |= 0x0002; dpLength += 6; }
    v=tlv(12,dpLength); if(!v) return 0;
    put16(v,dpFlags);
    unsigned dp=2;
    v[dp++]='X'; v[dp++]='0'; v[dp++]=0;
    put16(v+dp,social); dp+=2;
    if (haveInfra) {
        memcpy(v+dp,infraBSSID,6); dp+=6;
        put16(v+dp,infraChannel); dp+=2;
    }
    if (haveInfraAddr) { memcpy(v+dp,infraAddress,6); dp+=6; }
    memcpy(v+dp,local,6); dp+=6;
    put16(v+dp,0x0008); dp+=2; // social-channel-map supported
    v=tlv(21,2); if(!v) return 0; v[0]=0x34;v[1]=1; // AWDL 3.4 / macOS
    return offset;
}

struct Clock {
    uint64_t epochUS=0;
    uint16_t epochAW=0, periodTU=0;
    uint8_t presence=0;
    bool set(const Action &a, uint64_t now) {
        const uint64_t elapsed=(uint64_t(a.awPeriod)*a.presence-a.countdown)*1024;
        if (now<elapsed) return false;
        epochUS=now-elapsed;
        epochAW=uint16_t(a.awCounter-(a.awCounter%a.presence));
        periodTU=a.awPeriod; presence=a.presence;
        return true;
    }
};
struct Window {
    uint16_t aw=0, remainingTU=0;
    uint8_t slot=0, channel=0;
    uint64_t elapsedUS=0, remainingUS=0;
};
inline Window window(const Clock &clock, const Sequence &seq, uint64_t now) {
    Window w;
    if (!clock.periodTU || !clock.presence || !seq.count || !seq.stride || now<clock.epochUS) return w;
    const uint64_t periodUS=uint64_t(clock.periodTU)*1024;
    const uint64_t eawUS=periodUS*clock.presence;
    const uint64_t elapsed=now-clock.epochUS;
    w.aw=uint16_t(clock.epochAW+elapsed/periodUS);
    w.slot=uint8_t((w.aw/seq.stride)%seq.count);
    w.channel=seq.channel[w.slot];
    w.elapsedUS=elapsed%eawUS; w.remainingUS=eawUS-w.elapsedUS;
    w.remainingTU=uint16_t((w.remainingUS+1023)/1024);
    return w;
}
inline bool useHomeChannelForEmptySlot(Window &window, uint16_t home, uint8_t nextAW) {
    if (window.channel || !window.remainingUS || !nextAW || nextAW == 255 || nextAW != home)
        return false;
    window.channel = nextAW;
    return true;
}
inline bool insideGuard(const Window &w) {
    return w.channel && w.elapsedUS>=3*1024 && w.remainingUS>3*1024;
}
inline bool multicastWindow(const Window &w) { return w.slot==0 || w.slot==10; }
inline void stamp(uint8_t *frame, const Action &a, const Window &w, uint64_t now, uint16_t sequence) {
    uint8_t *hdr=frame+a.actionOffset;
    put32(hdr+8,uint32_t(now)); put32(hdr+12,uint32_t(now));
    uint8_t *sync=frame+a.syncOffset;
    sync[0]=w.channel;
    put16(sync+1,w.remainingTU); put16(sync+29,w.aw); put16(sync+31,w.aw);
    const uint64_t commonUS=uint64_t(a.commonLength)*1024;
    put16(sync+15,uint16_t(w.elapsedUS<commonUS ? (commonUS-w.elapsedUS)/1024 : 0));
    if (a.actionOffset==24) put16(frame+22,uint16_t((sequence&4095)<<4));
}
} // namespace RTW88AWDL
