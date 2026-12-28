/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#pragma once
#include "RTW88Roaming.hpp"
#include "RTW88WPA3.hpp"
namespace RTW88RoamSwitch {
constexpr uint64_t FreshMs=30000, AttemptMs=15000, CooldownMs=60000;
constexpr uint64_t RefreshIntervalMs=5000, ScanIntervalMs=5000;
constexpr uint16_t DiscoveryChannel=0xffff;
constexpr unsigned MaxDiscoveryChannels=64;
constexpr int Prefer5GHzRSSI=-70, Keep5GHzRSSI=-77, MinimumRSSI=-80, SameBandGain=6;
inline bool band5(unsigned frequency) { return frequency>=5000 && frequency<=5900; }
// DS/HT operation describes the AP's primary channel. RX frequency may be
// the adjacent scan channel on which a 2.4 GHz management frame was heard.
inline unsigned channelFrequency(unsigned channel) {
    if(channel==14)return 2484;
    if(channel>=1 && channel<=13)return 2407+5*channel;
    if(channel>=32 && channel<=177)return 5000+5*channel;
    return 0;
}
// Compare bands by suitability first, RSSI only within a class. A weak 5 GHz
// link must not outrank usable 2.4 GHz merely because of the frequency band.
inline int rank(unsigned frequency,int rssi,bool current5=false) {
    if(rssi<MinimumRSSI || rssi>=0)return -10000;
    if(band5(frequency) && rssi>=(current5?Keep5GHzRSSI:Prefer5GHzRSSI))return 1000+rssi;
    if(frequency>=2400 && frequency<=2500)return 500+rssi;
    return band5(frequency)?rssi:-10000;
}
inline bool beaconProof(uint16_t fc,uint16_t sequence,uint32_t caps,unsigned channel,
                        unsigned frequency,bool complete,const uint8_t *sender,const uint8_t *bssid) {
    const unsigned expected=channel==14?2484:channel<=13?2407+5*channel:5000+5*channel;
    return (fc&0xc7ff)==0x0080 && !(sequence&15) && (caps&3)==1 && channel &&
        complete && frequency==expected && sender && bssid &&
        !memcmp(sender,bssid,6) && RTW88Roaming::unicast(bssid);
}
enum Reason : unsigned {
    Ready, Disabled, PowerBlocked, NotConnected, SecurityMode, KeysMissing,
    AuthBusy, InvalidTarget, CurrentTarget, SwitchBusy, Cooldown,
    NeighborMissing, NeighborStale, TargetNotListed, ScanMissing, SSIDMismatch,
    ChannelMismatch, SignalWeak, ScanStale, TargetSecurity, ChannelMissing,
    ChannelDisabled, ChannelNoIR, ChannelDFS, CurrentSecurity, RefreshPending,
    RefreshLimited, APNoNeighbor, RefreshTxFailed, ScanBusy, ScanLimited,
    ScanStartFailed, BeaconMissing, NoCandidate, KeepCurrent,
    LinkInvisible, AuthCancelled, AWDLOffChannel, HomeChannelMismatch
};
inline const char *reasonName(unsigned reason) {
    static const char *const names[] = {
        "ready", "disabled", "power-transition-or-off", "not-connected",
        "unsupported-security-mode", "keys-not-ready", "authentication-worker-busy",
        "invalid-target", "target-is-current-ap", "switch-in-progress", "switch-cooldown",
        "neighbor-report-missing", "neighbor-report-stale", "target-not-in-neighbor-report",
        "target-not-in-scan-cache", "ssid-mismatch", "neighbor-scan-channel-mismatch",
        "signal-too-weak-or-invalid", "target-scan-stale", "target-security-incompatible",
        "channel-not-in-regulatory-table", "channel-disabled", "channel-no-ir",
        "dfs-channel-excluded", "current-security-incompatible", "neighbor-request-pending",
        "neighbor-request-rate-limited", "ap-no-neighbor-report", "neighbor-request-tx-failed",
        "scan-busy", "scan-rate-limited", "scan-start-failed",
        "fresh-ap-beacon-required", "no-eligible-candidate", "current-ap-preferred",
        "link-not-visible", "authentication-cancelled", "awdl-off-channel", "home-channel-not-restored"
    };
    return reason < sizeof(names)/sizeof(names[0]) ? names[reason] : "unknown";
}
inline uint64_t age(uint64_t now, uint64_t observed) {
    return observed && now>=observed ? now-observed : ~uint64_t(0);
}
struct Transaction {
    unsigned phase=0;
    uint64_t started=0;
    uint8_t oldAP[6]={}, target[6]={}, pmk[32]={};
    // A personal PSK may be reused only by this internal transaction.
    // The target was validated against the original SSID and security mode.
    uint64_t cachedAt=0;
    uint8_t station[6]={};
    void rememberPMK(const uint8_t *key,const uint8_t *mac,uint64_t now) {
        memcpy(pmk,key,sizeof(pmk));memcpy(station,mac,6);cachedAt=now;
    }
    bool reusable(const uint8_t *mac,uint64_t now) const {
        return !sae && (phase==1 || phase==2) && ssid[0] && cachedAt && now>=cachedAt &&
            now-cachedAt<2*AttemptMs && !memcmp(mac,station,6);
    }
    bool sae=false;
    char password[64]={};
    char ssid[33]={};
    void clear() {
        volatile uint8_t *p=pmk;
        for(unsigned i=0;i<sizeof(pmk);++i)p[i]=0;
        volatile char *secret=password;
        for(unsigned i=0;i<sizeof(password);++i)secret[i]=0;
        sae=false;cachedAt=0;memset(station,0,sizeof(station));
        memset(oldAP,0,sizeof(oldAP));memset(target,0,sizeof(target));
        memset(ssid,0,sizeof(ssid));phase=0;started=0;
    }
};
inline bool fresh(uint64_t now,uint64_t observed) {
    return observed && now>=observed && now-observed<FreshMs;
}
// Limit the first automatic pass only. The caller still enforces the radio's
// enabled-channel table, passive dwell and fresh beacon requirements.
struct NeighborPlan {
    static constexpr unsigned Limit=4;
    unsigned count=0;
    uint8_t channels[Limit]={};
    template<class Allowed>
    void build(const RTW88Roaming::Session &session,uint64_t now,const uint8_t *home,Allowed allowed) {
        count=0;
        if(!session.ap.neighborReport || !fresh(now,session.neighborsMs))return;
        unsigned scores[Limit]={};
        for(unsigned i=0;i<session.neighbors.count && i<RTW88Roaming::MaxCandidates;++i) {
            const auto &n=session.neighbors.entries[i];
            unsigned freq=channelFrequency(n.channel);
            if(!RTW88Roaming::unicast(n.bssid) || !memcmp(n.bssid,home,6) ||
               (n.hasPreference && !n.preference) || !freq || !allowed(n.channel,freq))continue;
            unsigned score=2U*(n.hasPreference?n.preference:0U)+unsigned(band5(freq));
            unsigned pos=0;
            while(pos<count && channels[pos]!=n.channel)++pos;
            if(pos<count && scores[pos]>=score)continue;
            if(pos==Limit) {
                if(score<=scores[Limit-1])continue;
                --pos;
            } else if(pos==count)++count;
            while(pos && scores[pos-1]<score) {
                scores[pos]=scores[pos-1];channels[pos]=channels[pos-1];--pos;
            }
            scores[pos]=score;channels[pos]=n.channel;
        }
    }
    template<class Channel> int narrow(Channel **list,int size) const {
        Channel *picked[Limit]={};
        int used=0;
        for(unsigned i=0;i<count;++i) {
            for(int j=0;j<size;++j) {
                if(unsigned(list[j]->hw_value)==channels[i] &&
                   unsigned(list[j]->center_freq)==channelFrequency(channels[i])) {
                    picked[used++]=list[j];break;
                }
            }
        }
        if(!used || used==size)return size;
        for(int i=0;i<used;++i)list[i]=picked[i];
        return used;
    }
};

// One handoff spans at most one target and one fallback. Only retain the
// last unicast timestamp. Convert raw ticks to microseconds at handoff.
struct Handoff {
    enum Stage : unsigned { Idle, Joining, AwaitData, Complete, Aborted };
    unsigned stage=Idle,attempts=0,targetOK=0,fallbackOK=0,pmkReuses=0;
    unsigned hintScans=0,hintChannels=0,fullFallbacks=0;
    uint64_t lastTicks=0,beforeUs=0,startUs=0,keyUs=0,rxUs=0,gapUs=0;
    uint8_t expected[6]={};
    void begin(uint64_t now,const uint8_t *ap,uint64_t lastUs) {
        beforeUs=lastUs<=now?lastUs:0;
        ++attempts;stage=Joining;startUs=now;gapUs=keyUs=rxUs=0;memcpy(expected,ap,6);
    }
    void fallback(const uint8_t *ap) {
        stage=Joining;gapUs=keyUs=rxUs=0;memcpy(expected,ap,6);
    }
    bool ready(uint64_t now,const uint8_t *ap,unsigned phase,bool sae) {
        if(stage!=Joining || (phase!=1 && phase!=2) || now<startUs || memcmp(ap,expected,6))return false;
        keyUs=now-startUs;stage=AwaitData;
        if(phase==1)++targetOK;else ++fallbackOK;
        if(!sae)++pmkReuses;
        return true;
    }
    void received(uint64_t now,const uint8_t *ap) {
        if(stage!=AwaitData || now<startUs || now-startUs<keyUs || memcmp(ap,expected,6))return;
        rxUs=now-startUs;gapUs=beforeUs?now-beforeUs:0;stage=Complete;
    }
    void stop() { if(stage==Joining || stage==AwaitData)stage=Aborted; }
};

inline bool security(const uint8_t *ies,size_t length,bool sae=false) {
    if(!ies || length>512)return false;
    if(sae){
        // Reject duplicate/truncated security IEs before selecting SAE. A
        // transition AP is eligible only through its SAE/CCMP/PMF profile.
        bool rsn=false,rsnxe=false;
        for(size_t o=0;o<length;){
            if(length-o<2 || ies[o+1]>length-o-2)return false;
            if(ies[o]==48){if(rsn)return false;rsn=true;}
            if(ies[o]==244){if(rsnxe)return false;rsnxe=true;}
            o+=size_t(ies[o+1])+2;
        }
        RTW88WPA3::Profile profile;
        return RTW88WPA3::profile(ies,length,profile);
    }
    bool selected=false;
    while(length){
        if(length<2 || ies[1]>length-2)return false;
        if(ies[0]==48){
            RTW88Enterprise::Rsn r;
            if(selected || !RTW88Enterprise::parse(ies+2,ies[1],r) ||
               !r.psk || !r.ccmp || r.group!=RTW88Enterprise::Ccmp ||
               (r.caps&0x40))return false;
            selected=true;
        }
        size_t n=size_t(ies[1])+2;ies+=n;length-=n;
    }
    return selected;
}
}
