// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#pragma once
#include "RTW88Enterprise.hpp"
#include <string.h>

// The AP's RSNE is authoritative. Apple may supply a passphrase even with
// its SAE auth bit set, or a cached PMK without a usable association IE.
namespace RTW88Personal {
using namespace RTW88Enterprise;
// Temporary test policy. Set to false to restore SAE on transition BSSes.
constexpr bool TestWPA2 = true;
constexpr uint32_t Sha256 = 0x000fac06;
struct Selection {
    uint32_t akm=0, group=0;
    bool mixed=false, pmf=false, plain=false;
    uint8_t md[5]={};
    bool ft() const { return akm==FtPsk; }
    bool cmac() const { return ft() || akm==Sha256; }
    unsigned descriptor() const { return cmac()?3:2; }

    size_t rsn(uint8_t *p,const uint8_t *name=nullptr) const {
        const uint8_t ie[]={48,20,1,0,0,15,172,uint8_t(group),1,0,0,15,172,4,
                            1,0,0,15,172,uint8_t(akm),uint8_t(pmf?0x80:0),0};
        memcpy(p,ie,sizeof(ie));
        size_t n=sizeof(ie);
        if(name || pmf){ p[n++]=name?1:0;p[n++]=0; }
        if(name){memcpy(p+n,name,16);n+=16;}
        if(pmf){memcpy(p+n,"\x00\x0f\xac\x06",4);n+=4;}
        p[1]=uint8_t(n-2);return n;
    }
};
struct Offer {
    Selection selected;
    bool sae=false;
    bool useSAE(bool test=TestWPA2) const {
        return sae && (!test || !selected.mixed);
    }
    bool usePSK(bool test=TestWPA2) const {
        return selected.akm && (test || !selected.mixed);
    }
};
inline Offer inspect(const uint8_t *p,size_t n,bool enableFT=true) {
    Offer o;
    if(!p || n>512)return {};
    const uint8_t *rsn=nullptr,*md=nullptr;
    bool xe=false;
    while(n) {
        if(n<2 || p[1]>n-2)return {};
        if(p[0]==48){if(rsn)return {};rsn=p;}
        if(p[0]==54){if(md || p[1]!=3)return {};md=p;}
        if(p[0]==244){if(xe || !p[1] || (p[2]&15)+1!=p[1])return {};xe=true;}
        const size_t l=size_t(p[1])+2;p+=l;n-=l;
    }
    Rsn r;
    if(!rsn || !parse(rsn+2,rsn[1],r) || !r.ccmp ||
       r.dot1x || r.ftDot1x || r.dot1xSha256 || r.owe)return {};
    bool sha=false,ftSae=false;
    const uint8_t *a=rsn+12+4*r.pairwiseCount;
    for(unsigned i=0;i<r.akmCount;++i,a+=4) {
        sha |= suite(a)==Sha256;
        ftSae |= suite(a)==0x000fac09;
    }
    o.sae=r.sae;
    Selection &s=o.selected;
    s.mixed=(r.sae || ftSae) && (r.psk || sha || r.ftPsk);
    if(r.group!=Ccmp && r.group!=Tkip)return o;
    if((r.caps&0x40) && !(r.caps&0x80))return o;
    s.group=r.group;
    s.plain=r.psk;
    if(enableFT && md && r.ftPsk && r.group==Ccmp){
        memcpy(s.md,md,5);s.akm=FtPsk;
    } else if(sha && (!r.psk || (r.caps&0x40)))s.akm=Sha256;
    else if(r.psk)s.akm=Psk;
    s.pmf=(r.caps&0x40) || (s.akm==Sha256 && (r.caps&0x80));
    if(s.pmf && (r.group!=Ccmp || (r.groupMgmt && suite(rsn+rsn[1]-2)!=0x000fac06)))
        s.akm=0; // BIP-CMAC-128 only
    return o;
}
}

namespace RTW88Personal {
// Only call after verifying the EAPOL MIC and unwrapping its key data.
// Reuse the management-only part of the existing CCMP/BIP session.
struct Integrity {
    const uint8_t *key=nullptr;
    unsigned slot=0;
    uint64_t ipn=0;
    template<class Session>
    bool parse(const uint8_t *p,size_t n,const Session &s,bool duplicate){
        while(n){
            if(p[0]==221 && (n==1 || !p[1]))break;
            if(n<2 || p[1]>n-2)return false;
            if(p[0]==221 && p[1]>=4 && suite(p+2)==0x000fac09){
                if(key || p[1]!=28 || le16(p+6)<4 || le16(p+6)>5)return false;
                slot=le16(p+6)-4;key=p+14;
                for(unsigned i=0;i<6;++i)ipn|=uint64_t(p[8+i])<<(8*i);
            }
            size_t len=2u+p[1];p+=len;n-=len;
        }
        if(!key)return false;
        return !duplicate || (s.iv[slot] && !memcmp(s.igtk[slot],key,16));
    }
    template<class Session>
    void install(Session &s,const uint8_t *sta,const uint8_t *ap,const uint8_t *tk) const {
        memcpy(s.own,sta,6);memcpy(s.peer,ap,6);
        if(!s.authorized || memcmp(s.tk,tk,16)){
            memcpy(s.tk,tk,16);s.txpn=0;memset(s.rx[4],0,sizeof(s.rx[4]));
        }
        if(!s.iv[slot] || memcmp(s.igtk[slot],key,16)){
            memcpy(s.igtk[slot],key,16);s.ipn[slot]=ipn;s.iv[slot]=true;
        }
        s.authorized=true;
    }
};
}
