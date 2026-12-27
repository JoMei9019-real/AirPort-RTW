#!/usr/bin/env python3
"""Verify production EAPOL, auth and reassociation logic against independent answers."""
from pathlib import Path
import os,subprocess,tempfile
root=Path(__file__).resolve().parents[1]
# Use the same mock driver as the enterprise suite, replacing all crypto
# and packet-send stubs with production code or a capture at the TX boundary.
fixture=root/'tests/check_enterprise.py'
ns={'__file__':str(fixture)}
exec(compile(fixture.read_text().split("\ntests = r'''")[0],str(fixture),'exec'),ns)
source,method,pre=ns['source'],ns['method'],ns['pre'].replace('__READY__','')
crypto=source[source.index('typedef struct {',source.index('WPA2 cryptographic')):source.index('/* PCI device-ID')]
pre=pre[:pre.index('void derivePTK(')]+pre[pre.index('void IOFree('):]
pre=pre.replace('struct Ops {',r'''
#include "wpa2_ft_vectors.hpp"
#include "RTW88MgmtValidation.hpp"
void *IOMalloc(size_t n){return malloc(n);}
mbuf_t rtw88_make_packet_mbuf(const uint8_t *p,size_t n){return new Packet{{p,p+n}};}
void thread_call_enter(void*){}
'''+crypto+'\nstruct Ops {')
pre=pre.replace('enum State {','enum State {RTW88_STATE_AUTHENTICATING, RTW88_STATE_ASSOCIATING,')
pre=pre[:pre.index(' bool sendEAPOLKey(')]+r'''
 bool _eapolTxProtect=false;
 uint8_t _assocRsnIE[258]={};uint16_t _assocRsnIELen=0;
 bool sendEAPOLKey(int,const uint8_t*,bool,bool,bool,uint64_t=0);
 std::vector<uint8_t> last;
 bool txDataFrame(mbuf_t m,uint64_t){last.assign(m->bytes.begin()+14,m->bytes.end());delete m;return true;}
 unsigned _ftSuccess=0,_ftFallbacks=0,_authAttempts=1;
 void *_connectTC=this;
 bool retryPlainPSK();
 bool finishFT(const uint8_t*,uint8_t,const RTW88FT::ManagementKey &);
 bool sendFTAuth();
 void receiveFTAuth(const uint8_t*,size_t);
 void buildAuthReq(uint8_t *p,uint32_t *l){p[0]=0xb0;p[26]=1;*l=30;}
 bool txMgmtFrame(const uint8_t *p,size_t len){last.assign(p,p+len);return true;}
 void failJoin(const char*){assert(false);}
 void doAssociate(){_state=RTW88_STATE_ASSOCIATING;}
'''+pre[pre.index(' void handleEAPOL('):]
pre=pre.replace('uint32_t group_cipher','uint32_t akm=0;uint32_t group_cipher')
methods=''.join(method(s+' RTW88IEEE80211::'+f+'(') for s,f in [
    ('void','handleEAPOL'),('bool','sendEAPOLKey'),('bool','sendFTAuth'),
    ('void','receiveFTAuth'),('bool','finishFT'),('bool','retryPlainPSK'),('void','clearKeys')])
cases=r"""
using namespace answers;
using B=RTW88IEEE80211;
void init(B &b,const uint8_t *ies,size_t n){
 b._personal=RTW88Personal::inspect(ies,n).selected;
 b._enterprise=b._externalSupplicant=b._associatedVisible=false;b._pmkProvided=true;
 memcpy(b._macAddr,sta,6);memcpy(b._targetBSS.bssid,old,6);
 derivePMK((const uint8_t*)"password",(const uint8_t*)"test",4,b._pmk);
 assert(!memcmp(b._pmk,pmk,32));b._state=RTW88_STATE_HANDSHAKING;
}
int main(){
 using namespace RTW88Personal;
 B b;init(b,mixed,sizeof(mixed));
 const auto offer=inspect(mixed,sizeof(mixed));
 assert(offer.usePSK()&&!offer.useSAE()&&offer.useSAE(false)&&!offer.usePSK(false));
 assert(b._personal.ft()&&b._personal.mixed&&!b._personal.pmf);
 assert(inspect(mixed,sizeof(mixed),false).selected.akm==Psk);
 assert(b._ft.initial(b._personal,initial,sizeof(initial)));
 b.handleEAPOL(pskM1,sizeof(pskM1));assert(b.last.empty()); // wrong descriptor
 b.handleEAPOL(m1,sizeof(m1));
 assert(b.last.size()==sizeof(m2)&&!memcmp(b.last.data(),m2,sizeof(m2)));
 assert(!memcmp(b._ptk,ptk,48)&&!b._associatedVisible);
 auto copy=std::vector<uint8_t>(m3,m3+sizeof(m3));copy[81]^=1;b.handleEAPOL(copy.data(),copy.size());
 assert(!b._ptkConf&&!b._associatedVisible);
 b.handleEAPOL(m3,sizeof(m3));assert(b.last.size()==sizeof(m4)&&!memcmp(b.last.data(),m4,sizeof(m4)));
 assert(b._ft.established&&b._associatedVisible&&b._gtkConf&&!memcmp(b._gtkConf->key,gtk,16));
 b._state=RTW88_STATE_SCANNING;b._scanReturnState=RTW88_STATE_CONNECTED;
 b.handleEAPOL(m3,sizeof(m3));assert(b._state==RTW88_STATE_SCANNING&&b._associatedVisible);
 auto origin=b._ft.origin;b.clearKeys();assert(!b._ft.established&&!b._ft.origin.len);
 B f;init(f,mixed,sizeof(mixed));f._ft.origin=origin;f._ft.overAir=true;
 f._state=RTW88_STATE_AUTHENTICATING;memcpy(f._targetBSS.bssid,answers::newAP,6);
 assert(f.sendFTAuth()&&f.last.size()==30+sizeof(authReq)&&!memcmp(f.last.data()+30,authReq,sizeof(authReq)));
 std::vector<uint8_t> auth(30);auth[0]=0xb0;auth[24]=2;auth[26]=2;
 memcpy(auth.data()+4,sta,6);memcpy(auth.data()+10,newAP,6);memcpy(auth.data()+16,newAP,6);
 auth.insert(auth.end(),authResp,authResp+sizeof(authResp));
 for(size_t n=0;n<auth.size();++n){f.receiveFTAuth(auth.data(),n);assert(!f._ft.authenticated);}
 for(unsigned i:{4,10,16,24,26,30+36,30+49,30+52+2,30+52+5+52}){
   auto wrong=auth;wrong[i]^=1;f.receiveFTAuth(wrong.data(),wrong.size());assert(!f._ft.authenticated);
 }
 f.receiveFTAuth(auth.data(),auth.size());assert(f._ft.authenticated&&f._state==RTW88_STATE_ASSOCIATING);
 assert(!memcmp(f._ptk,nextPTK,48)&&!f._associatedVisible);
 RTW88FT::ManagementKey management;
 uint8_t req[192]={},group[16]={},idx=0;
 assert(f._ft.request(f._personal,req,sizeof(req),sta,newAP,f._snonce,f._anonce,f._ptk)==sizeof(reassocReq));
 assert(!memcmp(req,reassocReq,sizeof(reassocReq)));
 for(size_t n=0;n<sizeof(reassocResp);++n)
   assert(!f._ft.reassoc(reassocResp,n,sta,newAP,sn,an2,f._ptk,group,idx,management));
 for(size_t i=0;i<sizeof(reassocResp);++i){
   auto bad=std::vector<uint8_t>(reassocResp,reassocResp+sizeof(reassocResp));bad[i]^=1;
   assert(!f._ft.reassoc(bad.data(),bad.size(),sta,newAP,sn,an2,f._ptk,group,idx,management));
 }
 assert(f._ft.reassoc(reassocResp,sizeof(reassocResp),sta,newAP,sn,an2,f._ptk,group,idx,management));
 assert(idx==1&&!memcmp(gtk,group,16)&&f.finishFT(group,idx,management));
 assert(f._associatedVisible&&f._ftSuccess==1&&f._ft.established&&!f.finishFT(group,idx,management));
 assert(!memcmp(f._ptkConf->key,nextPTK+32,16));f.clearKeys();
 assert(inspect(groupTKIP,sizeof(groupTKIP)).selected.group==Tkip);
 assert(!inspect(protectedFT,sizeof(protectedFT),false).usePSK());
 assert(!inspect(protectedFT,sizeof(protectedFT)-5).usePSK());
 B z;init(z,protectedFT,sizeof(protectedFT));assert(z._personal.pmf&&z._personal.ft());
 assert(z._ft.initial(z._personal,initial,sizeof(initial))&&!z.retryPlainPSK());
 z.handleEAPOL(m1,sizeof(m1));assert(z.last.size()==99+44+sizeof(initial));
 z.handleEAPOL(m3,sizeof(m3));assert(!z._associatedVisible&&!z._ptkConf);
 z.handleEAPOL(protectedM3,sizeof(protectedM3));assert(z._ft.established&&z._sae.authorized&&z._sae.iv[0]);
 z.clearKeys();
 B y;init(y,protectedFT,sizeof(protectedFT));y._ft.origin=origin;y._ft.overAir=y._ft.pmf=true;
 y._state=RTW88_STATE_AUTHENTICATING;memcpy(y._targetBSS.bssid,newAP,6);
 assert(y.sendFTAuth());auth.resize(30);auth.insert(auth.end(),protectedAuth,protectedAuth+sizeof(protectedAuth));
 y.receiveFTAuth(auth.data(),auth.size());assert(y._ft.authenticated);
 assert(!y._ft.reassoc(missingIGTK,sizeof(missingIGTK),sta,newAP,sn,an2,y._ptk,group,idx,management));
 assert(!y._ft.reassoc(badIGTK,sizeof(badIGTK),sta,newAP,sn,an2,y._ptk,group,idx,management));
 assert(!y._associatedVisible&&!y._sae.authorized&&!management.integrity.key);
 assert(y._ft.reassoc(protectedResponse,sizeof(protectedResponse),sta,newAP,sn,an2,y._ptk,group,idx,management));
 assert(y.finishFT(group,idx,management)&&y._sae.authorized&&y._sae.iv[1]&&y._sae.ipn[1]==23);
 assert(y._sae.igtk[1][0]==15&&y._sae.igtk[1][15]==0);y.clearKeys();
 B retry;init(retry,mixed,sizeof(mixed));retry._sta=nullptr;
 assert(retry.retryPlainPSK()&&!retry.retryPlainPSK()&&retry._personal.akm==Psk&&retry._ftFallbacks==1);
 B p;init(p,pskRSN,sizeof(pskRSN));p.handleEAPOL(pskM1,sizeof(pskM1));
 assert(!memcmp(p._ptk,legacyPTK,48)&&p.last.size()==121&&p.last[99+19]==2);
 p.handleEAPOL(pskM3,sizeof(pskM3));assert(p._associatedVisible&&p._gtkConf&&!p._ft.established);p.clearKeys();
 B h;init(h,shaRSN,sizeof(shaRSN));assert(h._personal.pmf&&h._personal.akm==Sha256);
 h.handleEAPOL(m1,sizeof(m1));assert(!memcmp(h._ptk,answers::shaPTK,48));
 h.handleEAPOL(shaBad,sizeof(shaBad));assert(!h._associatedVisible&&!h._ptkConf);
 h.handleEAPOL(shaM3,sizeof(shaM3));assert(h._associatedVisible&&h._sae.iv[0]&&h._sae.authorized);
 h._sae.ipn[0]=55;h.handleEAPOL(shaM3,sizeof(shaM3));assert(h._sae.ipn[0]==55);
 h.clearKeys();
 puts("PASS: real PSK + SHA256/PMF + FT EAPOL, PMKR0/1, OTA auth and reassociation, negative MIC, replay, key and length cases");
}
"""
with tempfile.TemporaryDirectory() as td:
    p=Path(td)
    (p/'test.cpp').write_text(pre+methods+cases)
    san=['-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer']
    subprocess.run([os.environ.get('CC','cc'),*san,'-c',str(root/'experimental/wpa3/rtw80211/sae/rtw_sae_crypto.c'),'-o',str(p/'crypto.o')],check=True)
    subprocess.run([os.environ.get('CXX','c++'),'-std=c++17','-O1','-g',*san,'-I'+str(root/'src/kext'),'-I'+str(root/'tests'),str(p/'test.cpp'),str(p/'crypto.o'),'-o',str(p/'test')],check=True)
    subprocess.run([str(p/'test')],check=True,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'})
