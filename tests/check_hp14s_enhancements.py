#!/usr/bin/env python3
"""hp14s enhancements: RTL8822CE RX-SNR noise, 8822CE roaming personality,
hidden-AP Probe-Response SSID IE preservation, directed probe requests,
one-shot hidden-SSID join (including WPA3-SAE & StationAddress), and SSID-free logs.
"""
from pathlib import Path
import os, plistlib, re, subprocess, tempfile

root = Path(__file__).resolve().parents[1]
info = plistlib.loads((root / 'AirPortRTW.kext/Contents/Info.plist').read_bytes())
p8821 = info['IOKitPersonalities']['AirPortRTW_8821CE']
assert p8821['IOPCIMatch'] == '0xC82110EC 0xB82110EC'
assert all(p8821[key] for key in ('RoamingAssistEnabled','RoamingSwitchEnabled','RoamingAutoEnabled'))
p8822 = info['IOKitPersonalities']['AirPortRTW_8822CE']
assert p8822['IOPCIMatch'] == '0xC82210EC 0xC82F10EC'
for k in ('RoamingAssistEnabled', 'RoamingSwitchEnabled', 'RoamingAutoEnabled'):
    assert p8822.get(k) is True, f'Missing {k} on AirPortRTW_8822CE'

backend = (root / 'src/kext/RTW88IEEE80211.cpp').read_text()
controller = (root / 'src/kext/AirPortRTW.cpp').read_text()
rx = (root / 'src/compat/rtw88_rx.c').read_text()

# No plaintext SSID format leaks in RTW88IEEE80211.cpp logs.
assert not re.search(r'IOLog\([^;]*ssid=%s', backend), 'Plaintext ssid=%s leaked in IOLog'
assert 'chip == &rtw8822c_hw_spec' in backend
assert 'chip == &rtw8822b_hw_spec' in backend
assert 'setProperty("DriverBuild", "1.4.0-beta.1")' in controller
assert 'auto-skip-scan-strong-5g' in backend
assert 'strong-5g-reject-2g' in backend
assert '_awdlReceiveMode && _awdlChannel && !_awdlHopsDisabled' in backend
assert 'frame[24] != 5 && frame[24] != 10' in backend
assert 'setProperty("AUTH_CAPS_SUMMARY"' in controller
assert 'owe-detected-unsupported' in controller
assert 'applyCountryCode(' in controller
assert 'setProperty("RADIO_CURRENT_IE_INFO"' in controller
assert 'RTW_CHIP_TYPE_8822C' in rx and 'RTW_CHIP_TYPE_8822B' in rx
# Hidden-AP SSID restoration must NOT be gated on beacon_named.
assert 'if (!ssidNamed && bss->ssid_len)' in backend
assert 'if (!ssidNamed && bss->beacon_named && bss->ssid_len)' not in backend
# Directed probes must NOT fire on ordinary connected or RRM scans,
# only on disconnected or explicitly allowed connected directed scans.
assert '!_rm.scanOwned && (_scanReturnState != RTW88_STATE_CONNECTED || _scanDirectConnectedAllowed) && _scanDirectSsidCount > 0' in backend

def method(source, signature):
    start = source.index(signature)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end] + '\n'

hw_sup = method(controller, 'IOReturn AirPortRTW::handleRequestHW_SUPPORTED_CHANNELS(')
assert 'if (!channels[i].passive)' in hw_sup and 'APPLE80211_C_FLAG_ACTIVE' in hw_sup
assert 'if (channels[i].radar)' in hw_sup and 'APPLE80211_C_FLAG_DFS' in hw_sup
assert 'if (channels[i].ht40)' in hw_sup and 'APPLE80211_C_FLAG_40MHZ' in hw_sup
assert 'if (channels[i].vht80)' in hw_sup and 'APPLE80211_C_FLAG_80MHZ' in hw_sup

# Exercise real cmdConnect hidden-network one-shot probe + retry + disconnect reset
# and real txProbeRequest / txDirectedProbeRequest framing.
code = r'''
#include "RTW88Enterprise.hpp"
#include "RTW88RoamSwitch.hpp"
#include "RTW88AssocWire.hpp"
#include "RTW88Roaming.hpp"
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
using IOReturn=int;using RTW88State=int;
enum {RTW88_STATE_IDLE,RTW88_STATE_SCANNING,RTW88_STATE_AUTHENTICATING,
 RTW88_STATE_ASSOCIATING,RTW88_STATE_HANDSHAKING,RTW88_STATE_CONNECTED};
enum {kIOReturnSuccess=0,kIOReturnBadArgument=1,kIOReturnBusy=2,kIOReturnNotReady=3,
 kIOReturnNotFound=4,kIOReturnUnsupported=5};
constexpr unsigned WLAN_EID_SSID=0,WLAN_EID_SUPP_RATES=1,WLAN_EID_RSN=48,
 WLAN_CIPHER_SUITE_CCMP=0x000fac04,NL80211_BAND_5GHZ=1,
 IEEE80211_FTYPE_MGMT=0,IEEE80211_STYPE_PROBE_REQ=0x40;
uint16_t cpu_to_le16(uint16_t v){return v;}
void IOLog(const char*,...){}
void bzero(void*p,size_t n){memset(p,0,n);}
size_t strlcpy(char*d,const char*s,size_t n){size_t l=strlen(s);if(n){size_t c=l<n-1?l:n-1;memcpy(d,s,c);d[c]=0;}return l;}
void IOLockLock(void*){}void IOLockUnlock(void*){}
void thread_call_enter(void*){}
bool rtw88RsnSelectCcmpPsk(const uint8_t*,uint8_t,uint32_t*,uint32_t*){return false;}
struct ieee80211_hdr_3addr{uint16_t frame_control,duration_id;uint8_t addr1[6],addr2[6],addr3[6];uint16_t seq_ctrl;};
struct ieee80211_channel{int band=0;};
struct ieee80211_ops{int(*tx)(void*,void*,void*)=nullptr;void(*cancel_hw_scan)(void*,void*)=nullptr;};
struct ieee80211_hw{ieee80211_ops *ops=nullptr;struct{struct{ieee80211_channel *chan=nullptr;}chandef;}conf;};
struct RTW88BSS{
 RTW88BSS *next=nullptr;uint8_t bssid[6]={},ssid_len=0;char ssid[33]={};
 uint16_t capabilities=0,ies_len=0;uint8_t ies[512]={};int rssi=-50;
 uint32_t cipher=0,group_cipher=0,akm=0;
};
struct Parent{
 RTW88AssocWire::StationAddress lastStation;
 IOReturn prepareJoinStationAddress(const RTW88AssocWire::StationAddress &s){lastStation=s;return 0;}
 void setLinkStatus(int){}
};
enum {kIONetworkLinkValid=1};
struct RTW88IEEE80211{
 bool _ftEnabled=true;RTW88Personal::Selection _personal;RTW88FT::State _ft;
 RTW88RoamSwitch::Transaction _roamSwitch;
 uint32_t _deferredMenu=0,_ftAttempts=0;
 struct {bool scanOwned=false;unsigned scanMode=0,index=0;struct{struct{uint8_t ssidLength=0,ssid[32]={};}entries[1];}requests;} _rm;
 RTW88State _state=RTW88_STATE_IDLE,_scanReturnState=RTW88_STATE_IDLE;
 bool _powered=true,_hiddenProbeAttempted=false,_roamSwitchInternal=false;
 bool _deferredConnectPending=false,_deferredPMKValid=false,_deferredBSSIDValid=false;
 bool _deferredExternalSupplicant=false,_deferredSAE=false,_curBssTim=false;
 bool _saeMode=false,_externalSupplicant=false,_enterprise=false,_pmkProvided=false,_wpa2=false;
 bool _manualScanAbort=false,_disconnectVoluntary=false,_connectCancelled=false,_associatedVisible=false;
 bool _roamScanWorkerPending=false;unsigned _manualScanChannelCount=0;uint64_t _rxNoiseSample=0;void *_vif=nullptr;
 void roamTrace(const char*,unsigned=0){}
 bool cachedJoinTargetReady(const char*,const uint8_t*,bool){return false;}
 char _deferredSSID[33]={},_deferredPassword[64]={},_password[64]={};
 uint8_t _deferredPMK[32]={},_deferredBSSID[6]={},_pmk[32]={},_macAddr[6]={2,1,2,3,4,5};
 uint8_t _assocRsnIE[257]={};uint16_t _assocRsnIELen=0,_txSeq=0;
 uint32_t _deauthReason=0,_authAttempts=0;int _rssi=-50;
 char _scanDirectSsids[16][33]={};uint8_t _scanDirectSsidLens[16]={};uint32_t _scanDirectSsidCount=0;
 bool _scanDirectConnectedAllowed=false;
 RTW88AssocWire::StationAddress _deferredStationAddress;
 RTW88BSS _targetBSS={},*_bssList=nullptr;
 void *_bssLock=this,*_connectTC=this;
 Parent parent;Parent *_parent=&parent;
 ieee80211_ops ops;ieee80211_hw hw;ieee80211_hw *_hw=&hw;
 std::vector<std::vector<uint8_t>> txFrames;
 std::string lastDirected;unsigned directedScans=0;
 IOReturn scanRet=kIOReturnSuccess;
 void cancelRoamSwitch(){}void clearKeys(){}void releaseSta(){}
 void clearDeferredJoin(){_deferredConnectPending=false;_deferredSAE=false;_deferredStationAddress={};bzero(_deferredSSID,33);bzero(_deferredPassword,64);bzero(_deferredPMK,32);bzero(_deferredBSSID,6);}
 IOReturn cmdScanDirected(const char(*ssids)[33],const uint8_t*lens,uint32_t count){
  ++directedScans;assert(count==1);lastDirected.assign(ssids[0],lens[0]);
  memcpy(_scanDirectSsids[0],ssids[0],lens[0]);_scanDirectSsidLens[0]=lens[0];_scanDirectSsidCount=1;
  return scanRet;
 }
 bool txMgmtFrame(const uint8_t*frame,uint32_t len){
  txFrames.emplace_back(frame,frame+len);return true;
 }
 IOReturn cmdConnect(const char*,const char*,const uint8_t*,const uint8_t*,bool,bool=false,
                     const RTW88AssocWire::StationAddress & = {},uint32_t = 0);
 bool txProbeRequest();
 bool txDirectedProbeRequest(const char*,uint8_t);
};
''' + method(backend, 'IOReturn RTW88IEEE80211::cmdConnect(') \
    + method(backend, 'bool RTW88IEEE80211::txProbeRequest(') \
    + method(backend, 'bool RTW88IEEE80211::txDirectedProbeRequest(') + r'''
int main(){
 const uint8_t saeRsn[]={48,26,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,8,192,0,0,0,0,15,172,6};
 // 1. Hidden WPA3-SAE network absent from cache -> one-shot directed scan preserves SAE & private MAC.
 {
  RTW88IEEE80211 b;b.ops.tx=[](void*,void*,void*){return 0;};b.hw.ops=&b.ops;
  RTW88AssocWire::StationAddress st{RTW88AssocWire::StationAddress::Mode::Private,{2,9,8,7,6,5}};
  assert(b.cmdConnect("MyHidden","supersecret",nullptr,nullptr,false,true,st)==kIOReturnSuccess);
  assert(b.directedScans==1 && b.lastDirected=="MyHidden");
  assert(b._deferredConnectPending && b._deferredSAE);
  assert(b._deferredStationAddress.mode==RTW88AssocWire::StationAddress::Mode::Private);
  assert(b._hiddenProbeAttempted);
  // txProbeRequest emits broadcast + directed Probe Request when disconnected.
  b._scanReturnState=RTW88_STATE_IDLE;
  assert(b.txProbeRequest());
  assert(b.txFrames.size()==2);
  assert(b.txFrames[0][24]==0 && b.txFrames[0][25]==0); // broadcast SSID IE len=0
  assert(b.txFrames[1][24]==0 && b.txFrames[1][25]==8); // directed SSID IE len=8
  assert(memcmp(&b.txFrames[1][26],"MyHidden",8)==0);
  // Connected or RRM scan must NOT emit directed probe requests unless explicitly allowed.
  b.txFrames.clear();b._scanReturnState=RTW88_STATE_CONNECTED;b._scanDirectConnectedAllowed=false;
  assert(b.txProbeRequest());assert(b.txFrames.size()==1);
  // Explicitly allowed connected directed scan (hidden AP join) MUST emit directed probe.
  b.txFrames.clear();b._scanDirectConnectedAllowed=true;
  assert(b.txProbeRequest());assert(b.txFrames.size()==2);
  assert(b.txFrames[1][24]==0 && b.txFrames[1][25]==8 && memcmp(&b.txFrames[1][26],"MyHidden",8)==0);
  b.txFrames.clear();b._scanDirectConnectedAllowed=false;b._scanReturnState=RTW88_STATE_IDLE;b._rm.scanOwned=true;
  assert(b.txProbeRequest());assert(b.txFrames.size()==1);
  b._rm.scanOwned=false;
  // Retry with AP still absent -> no infinite loop, resets flag.
  assert(b.cmdConnect("MyHidden","supersecret",nullptr,nullptr,false,true,st)==kIOReturnNotFound);
  assert(b.directedScans==1 && !b._hiddenProbeAttempted);
  // Retry after AP responds with Probe Response -> connects with SAE + private MAC!
  RTW88BSS ap={};strlcpy(ap.ssid,"MyHidden",33);ap.ssid_len=8;ap.bssid[0]=2;ap.bssid[5]=7;
  memcpy(ap.ies,saeRsn,sizeof(saeRsn));ap.ies_len=sizeof(saeRsn);
  b._bssList=&ap;b._deferredConnectPending=false;
  assert(b.cmdConnect("MyHidden","supersecret",nullptr,nullptr,false,true,st)==kIOReturnSuccess);
  assert(b._state==RTW88_STATE_AUTHENTICATING && b._saeMode && !b._hiddenProbeAttempted);
  assert(b.parent.lastStation.mode==RTW88AssocWire::StationAddress::Mode::Private);
 }
 // 2. Visible WPA2-only AP requested with explicit SAE must NOT trigger hidden scan.
 {
  RTW88IEEE80211 b;RTW88BSS ap={};strlcpy(ap.ssid,"Visible",33);ap.ssid_len=7;
  const uint8_t psk[]={48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
  memcpy(ap.ies,psk,sizeof(psk));ap.ies_len=sizeof(psk);b._bssList=&ap;
  assert(b.cmdConnect("Visible","password123",nullptr,nullptr,false,true)==kIOReturnNotFound);
  assert(b.directedScans==0 && !b._hiddenProbeAttempted);
 }
 // 3. Scan start failure cleans up deferred join and flag cleanly.
 {
  RTW88IEEE80211 b;b.scanRet=kIOReturnBusy;
  assert(b.cmdConnect("Gone","password123",nullptr,nullptr,false,false)==kIOReturnNotFound);
  assert(!b._deferredConnectPending && !b._hiddenProbeAttempted);
 }
 puts("PASS: hp14s enhancements (8822C/B RX-SNR, 8822CE roaming, hidden-AP SSID IE, directed probe, connected directed policy, one-shot hidden join, SSID-free logs)");
}
'''
allow_connected = method(controller, 'bool AirPortRTW::allowConnectedDirectedScan(')
code = code.replace('using IOReturn=int;using RTW88State=int;', r'''using IOReturn=int;using RTW88State=int;
enum {APPLE80211_SCAN_TYPE_NONE=0,APPLE80211_SCAN_TYPE_ACTIVE=1,APPLE80211_SCAN_TYPE_PASSIVE=2,APPLE80211_SCAN_TYPE_FAST=3,APPLE80211_SCAN_TYPE_BACKGROUND=4};
uint64_t mockNowNs=10000000000ULL;
uint64_t mach_absolute_time(){return mockNowNs;}
void absolutetime_to_nanoseconds(uint64_t t,uint64_t*out){*out=t;}
struct AirPortRTW{
 uint64_t _lastConnectedDirectedScanNs=0;uint32_t _connectedDirectedScans=0;
 void setProperty(const char*,uint32_t,unsigned){}void setProperty(const char*,const char*){}
 bool allowConnectedDirectedScan(uint32_t,uint32_t,const char*);
};
''' + allow_connected)
code = code.replace(' // 3. Scan start failure cleans up deferred join and flag cleanly.', r''' // 3. Connected directed scan policy: only single-SSID ACTIVE/NONE with 3s cooldown.
 {
  AirPortRTW c;
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_ACTIVE,0,"single"));
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_ACTIVE,2,"multi"));
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_PASSIVE,1,"single"));
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_FAST,1,"single"));
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_BACKGROUND,1,"single"));
  assert(c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_ACTIVE,1,"single") && c._connectedDirectedScans==1);
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_ACTIVE,1,"multi"));
  mockNowNs += 1000000000ULL; // within 3s cooldown
  assert(!c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_ACTIVE,1,"multi"));
  mockNowNs += 3000000000ULL; // past cooldown
  assert(c.allowConnectedDirectedScan(APPLE80211_SCAN_TYPE_NONE,1,"multi") && c._connectedDirectedScans==2);
 }
 // 4. Scan start failure cleans up deferred join and flag cleanly.''')

with tempfile.TemporaryDirectory() as td:
    p = Path(td)
    (p / 'test.cpp').write_text(code)
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-fsanitize=address,undefined',
                    '-I' + str(root / 'src/kext'), str(p / 'test.cpp'), '-o', str(p / 'test')], check=True)
    subprocess.run([str(p / 'test')], check=True, env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=0'})
