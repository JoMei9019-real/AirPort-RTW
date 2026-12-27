// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#pragma once
#include "RTW88Personal.hpp"
#include "RTW88WPA3.hpp"

// 802.11r FT-PSK, over the air, CCMP-128. No FT-EAP or FT-SAE.
// Keep only public mobility parameters between APs. Derive temporary keys
// from the current profile's PMK and station address, including private MACs.
namespace RTW88FT {
using RTW88WPA3::ScopeWipe;
using RTW88Personal::Selection;
struct Origin {
    uint8_t mdid[2]={},id[48]={},len=0;
    bool matches(const Selection &s) const {
        return s.ft() && len && len<=48 && !memcmp(mdid,s.md+2,2);
    }
};
struct Elements {
    const uint8_t *rsn=nullptr,*md=nullptr,*ft=nullptr,*r0=nullptr,*r1=nullptr,*gtk=nullptr,*igtk=nullptr,*xe=nullptr;
    static size_t size(const uint8_t *p){return p?2u+p[1]:0;}
    bool parse(const uint8_t *p,size_t n,bool padded=false) {
        *this={};
        while(n){
            if(padded && p[0]==221 && (n==1 || !p[1])){
                while(--n)if(*++p)return false;
                break;
            }
            if(n<2 || size(p)>n)return false;
            switch(p[0]){
            case 48: if(rsn)return false;rsn=p;break;
            case 54: if(md || p[1]!=3)return false;md=p;break;
            case 55: if(ft || p[1]<82)return false;ft=p;break;
            case 57: return false; // no RIC negotiation
            case 244: if(xe || !p[1] || (p[2]&15)+1!=p[1])return false;xe=p;break;
            }
            size_t len=size(p);p+=len;n-=len;
        }
        if(!md || !ft)return false;
        p=ft+84;n=size(ft)-84;
        while(n){
            if(n<2 || size(p)>n)return false;
            switch(p[0]){
            case 1: if(r1 || p[1]!=6)return false;r1=p;break;
            case 2: if(gtk || p[1]!=35 || p[4]!=16 || (p[2]&0xfc) || p[3])return false;gtk=p;break;
            case 3: if(r0 || !p[1] || p[1]>48)return false;r0=p;break;
            case 4:
                if(igtk || p[1]!=33 || p[10]!=16 || p[3] || (p[2]!=4 && p[2]!=5))return false;
                igtk=p;break;
            }
            size_t len=size(p);p+=len;n-=len;
        }
        return r0 && r1;
    }
    bool named(const uint8_t name[16],bool pmf) const {
        RTW88Enterprise::Rsn r;
        if(!rsn || !RTW88Enterprise::parse(rsn+2,rsn[1],r) ||
           !r.ftPsk || !r.ccmp || r.group!=RTW88Enterprise::Ccmp ||
           (!pmf && (r.caps&0x40)) || (pmf && !(r.caps&0x80)) ||
           (pmf && r.groupMgmt && RTW88Enterprise::suite(rsn+rsn[1]-2)!=0x000fac06) ||
           r.pmkids!=1 ||
           r.dot1x || r.ftDot1x || r.dot1xSha256 || r.owe)return false;
        return !memcmp(rsn+16+4*(r.pairwiseCount+r.akmCount),name,16);
    }
    void mic(const uint8_t *kck,const uint8_t *sta,const uint8_t *ap,
             uint8_t seq,uint8_t out[16]) const {
        const uint8_t zeros[16]={};
        const uint8_t *pieces[]={sta,ap,&seq,rsn,md,ft,zeros,ft+20,xe};
        const size_t lens[]={6,6,1,size(rsn),5,4,16,size(ft)-20,size(xe)};
        rtw_sae_aes_cmac_vector(kck,9,pieces,lens,out);
    }
};

inline void deriveR0(const uint8_t *pmk,const uint8_t *ssid,unsigned sn,
                     const Origin &origin,const uint8_t *sta,uint8_t key[48],uint8_t name[16]){
    uint8_t ctx[90],salt[22],hash[32];
    ScopeWipe w{salt,sizeof(salt)},v{hash,sizeof(hash)};
    ctx[0]=uint8_t(sn);memcpy(ctx+1,ssid,sn);memcpy(ctx+1+sn,origin.mdid,2);
    ctx[3+sn]=origin.len;memcpy(ctx+4+sn,origin.id,origin.len);
    memcpy(ctx+4+sn+origin.len,sta,6);
    rtw_sae_kdf_sha256(pmk,32,"FT-R0",ctx,10+sn+origin.len,key,48);
    memcpy(salt,"FT-R0N",6);memcpy(salt+6,key+32,16);
    rtw_sae_sha256(salt,sizeof(salt),hash);memcpy(name,hash,16);
}

// Scoped to a single reassociation response. Install only after MIC,
// both wraps and the hardware pairwise and group keys have succeeded.
struct ManagementKey {
    RTW88Personal::Integrity integrity;
    uint8_t bytes[16]={};
    ~ManagementKey(){RTW88WPA3::wipe(bytes,sizeof(bytes));}
    bool unwrap(const uint8_t *ie,const uint8_t *kek){
        if(!ie || !rtw_sae_aes_unwrap(kek,ie+11,24,bytes))return false;
        integrity.slot=ie[2]-4;integrity.key=bytes;integrity.ipn=0;
        for(unsigned i=0;i<6;++i)integrity.ipn|=uint64_t(ie[4+i])<<(8*i);
        return true;
    }
};
struct State {
    Origin origin;
    uint8_t r1[6]={},name0[16]={},name1[16]={},previous[6]={};
    uint8_t response[262]={};
    uint16_t responseLen=0;
    bool overAir=false,authenticated=false,established=false,pmf=false;

    bool initial(const Selection &s,const uint8_t *p,size_t n){
        Elements e;
        if(!e.parse(p,n) || memcmp(e.md+2,s.md+2,2) || e.gtk || e.igtk)return false;
        pmf=s.pmf;
        memcpy(origin.mdid,e.md+2,2);origin.len=e.r0[1];memcpy(origin.id,e.r0+2,origin.len);
        memcpy(r1,e.r1+2,6);
        responseLen=uint16_t(5+e.size(e.ft));
        memcpy(response,e.md,5);memcpy(response+5,e.ft,e.size(e.ft));
        return true;
    }
    bool derive(const uint8_t *pmk,const uint8_t *ssid,unsigned sn,const uint8_t *sta,
                const uint8_t *ap,const uint8_t *snonce,const uint8_t *anonce,uint8_t *ptk){
        if(!sn || sn>32 || !origin.len || origin.len>48)return false;
        uint8_t key[48],r1key[32],ctx[76],hash[32];
        ScopeWipe w{key,sizeof(key)},v{r1key,sizeof(r1key)};
        deriveR0(pmk,ssid,sn,origin,sta,key,name0);
        memcpy(ctx,"FT-R1N",6);memcpy(ctx+6,name0,16);memcpy(ctx+22,r1,6);memcpy(ctx+28,sta,6);
        rtw_sae_sha256(ctx,34,hash);memcpy(name1,hash,16);
        rtw_sae_kdf_sha256(key,32,"FT-R1",ctx+22,12,r1key,32);
        memcpy(ctx,snonce,32);memcpy(ctx+32,anonce,32);memcpy(ctx+64,ap,6);memcpy(ctx+70,sta,6);
        rtw_sae_kdf_sha256(r1key,32,"FT-PTK",ctx,76,ptk,48);
        return true;
    }
    bool same(const Elements &e) const {
        return !memcmp(e.md+2,origin.mdid,2) && e.r0[1]==origin.len &&
               !memcmp(origin.id,e.r0+2,origin.len);
    }
    bool checkM3(const uint8_t *p,size_t n) const {
        Elements e;
        return e.parse(p,n,true) && same(e) && !memcmp(e.r1+2,r1,6) && !e.gtk && !e.igtk &&
               e.named(name1,pmf) && responseLen==5+e.size(e.ft) &&
               !memcmp(e.md,response,5) && !memcmp(e.ft,response+5,e.size(e.ft));
    }
    size_t message2(const Selection &s,uint8_t *p,size_t capacity) const {
        if(!responseLen || capacity<(s.pmf?44u:40u)+responseLen)return 0;
        size_t n=s.rsn(p,name1);memcpy(p+n,response,responseLen);return n+responseLen;
    }
    // RSNE + MDIE + FTIE, at most 44 + 5 + 84 + 8 + 50 bytes.
    size_t request(const Selection &s,uint8_t *p,size_t capacity,const uint8_t *sta,
                   const uint8_t *ap,const uint8_t *sn,const uint8_t *an=nullptr,
                   const uint8_t *kck=nullptr) const {
        if(!origin.matches(s) || capacity<(s.pmf?191u:187u) || pmf!=s.pmf || (an && (!authenticated || !kck)))return 0;
        Elements e;e.rsn=p;uint8_t *q=p+s.rsn(p,an?name1:name0);
        e.md=q;memcpy(q,s.md,5);q+=5;
        e.ft=q;uint8_t *ft=q;memset(q,0,84);q[0]=55;memcpy(q+52,sn,32);q+=84;
        if(an){
            memcpy(ft+20,an,32);ft[3]=3;
            *q++=1;*q++=6;memcpy(q,r1,6);q+=6;
        }
        *q++=3;*q++=origin.len;memcpy(q,origin.id,origin.len);q+=origin.len;
        ft[1]=uint8_t(q-ft-2);
        if(an)e.mic(kck,sta,ap,5,ft+4);
        return size_t(q-p);
    }
    bool authResponse(const uint8_t *p,size_t n,const uint8_t *sn,uint8_t *an){
        Elements e;
        if(!overAir || authenticated || !e.parse(p,n) || !same(e) || e.gtk || e.igtk ||
           !e.named(name0,pmf) || memcmp(e.ft+52,sn,32))return false;
        const uint8_t zero[32]={};if(!memcmp(e.ft+20,zero,32))return false;
        memcpy(an,e.ft+20,32);memcpy(r1,e.r1+2,6);authenticated=true;
        return true;
    }
    bool reassoc(const uint8_t *p,size_t n,const uint8_t *sta,const uint8_t *ap,
                 const uint8_t *sn,const uint8_t *an,const uint8_t *ptk,uint8_t *gtk,uint8_t &index,
                 ManagementKey &management){
        Elements e;
        if(!overAir || !authenticated || established || !e.parse(p,n) || !same(e) ||
           !e.named(name1,pmf) || !e.gtk || pmf!=bool(e.igtk) || memcmp(r1,e.r1+2,6) || (e.ft[2]&0xfe) ||
           ((e.ft[2]&1) && !e.xe) ||
           e.ft[3]!=(e.xe?4:3) || memcmp(e.ft+20,an,32) || memcmp(e.ft+52,sn,32))return false;
        uint8_t mic[16];e.mic(ptk,sta,ap,6,mic);
        if(!rtw_sae_crypto_equal(mic,e.ft+4,16) ||
           !rtw_sae_aes_unwrap(ptk+16,e.gtk+13,24,gtk) ||
           (pmf && !management.unwrap(e.igtk,ptk+16)))return false;
        index=e.gtk[2]&3;
        responseLen=uint16_t(5+e.size(e.ft));memcpy(response,e.md,5);
        memcpy(response+5,e.ft,e.size(e.ft));
        return true;
    }
};

inline void shaPTK(const uint8_t *pmk,const uint8_t *sta,const uint8_t *ap,
                   const uint8_t *sn,const uint8_t *an,uint8_t *ptk) {
    uint8_t ctx[76];bool first=memcmp(sta,ap,6)<0;
    memcpy(ctx,first?sta:ap,6);memcpy(ctx+6,first?ap:sta,6);
    first=memcmp(sn,an,32)<0;memcpy(ctx+12,first?sn:an,32);memcpy(ctx+44,first?an:sn,32);
    rtw_sae_kdf_sha256(pmk,32,"Pairwise key expansion",ctx,76,ptk,48);
}
inline bool validMic(const uint8_t *kck,const uint8_t *e,size_t n){
    if(n<99)return false;
    const uint8_t zeros[16]={};uint8_t out[16];
    const uint8_t *parts[]={e,zeros,e+97};const size_t lens[]={81,16,n-97};
    rtw_sae_aes_cmac_vector(kck,3,parts,lens,out);
    return rtw_sae_crypto_equal(e+81,out,16);
}
}
