#!/usr/bin/env python3
"""Execute native TX gating/restart and backend AWDL retune policy with OS/RF mocks."""
import os,re,subprocess,tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
controller=(root/'src/kext/AirPortRTW.cpp').read_text()
backend=(root/'src/kext/RTW88IEEE80211.cpp').read_text()
def method(source,signature):
 start=source.index(signature);end=source.index('{',start)+1;depth=1
 while depth:
  depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]+'\n'
constants=controller[controller.index('static constexpr unsigned int kRTW88TxStallAvail'):controller.index('/* APPLE80211_IOC_RATE reports')]
pre=r'''
#include "RTW88Lifecycle.hpp"
#include "RTW88TxBatchScope.hpp"
#include <cassert>
#include <cstdio>
using UInt32=uint32_t;using IOOptionBits=unsigned;using IOReturn=int;
constexpr int kIOReturnSuccess=0,kIOReturnBusy=1,kIOReturnNotReady=2,kIOReturnUnsupported=3,kIOReturnNoResources=4;
constexpr int RTW88_STATE_IDLE=0,RTW88_STATE_CONNECTED=5;
constexpr int NL80211_NUM_BANDS=1,NL80211_CHAN_WIDTH_20_NOHT=0;
constexpr unsigned IEEE80211_CHAN_DISABLED=1,IEEE80211_CHAN_NO_IR=2,IEEE80211_CHAN_RADAR=4;
struct ieee80211_channel {unsigned hw_value=6,flags=0,band=0,center_freq=2437;};
struct ieee80211_supported_band {int n_channels=2,band=0;ieee80211_channel channels[2]={{6,0,0,2437},{36,4,0,5180}};};
struct Wiphy {ieee80211_supported_band *bands[1];};
struct Hw {Wiphy*wiphy;struct {struct {ieee80211_channel*chan;int width=0;unsigned center_freq1=0;} chandef;} conf;};
unsigned retunes=0;bool *ownership=nullptr;
void IOSleep(unsigned ms){assert(ms==6&&ownership&&*ownership);}
void rtw88_awdl_timeslice_switch_channel(Hw*){++retunes;}
void rtw88_awdl_switch_channel(Hw*){++retunes;}
struct RTW88IEEE80211 {
 bool _powered=true,_associatedVisible=true,_awdlOffChannel=false,_awdlHopsDisabled=false,scan=false,nullOK=true;
 unsigned _state=5,_btmPhase=0,_roamScanWorkerPending=0,_awdlChannel=0,_awdlPreparedChannel=0;
 uint32_t _awdlHopsBlocked=0,_awdlHopsPerformed=0;
 uint32_t _awdlHopPolicyChanges=0;bool _authenticationWorkerActive=false,restoreOK=true;
 struct Parent {bool allowed=true;unsigned resumes=0;bool roamingActionsAllowed(){return allowed;}void scanTxReady(){++resumes;}} parent;
 Parent*_parent=&parent;ieee80211_channel*home=nullptr;
 struct {unsigned phase=0;} _roamSwitch,_rm;
 struct {unsigned channel=116;} _targetBSS;
 Hw*_hw=nullptr;void*_vif=this;
 RTW88Lifecycle::Queue counters;
 unsigned submits=0,rc=0;
 UInt32 outputPacket(void*){++submits;return rc;}
 bool isPowered(){return _powered;}
 bool staTxBlockedByAWDL(){return _awdlOffChannel;}
 bool staTxBlockedByScan(){return scan;}
 bool roamScanActive(){return scan;}
 bool txNullFunc(bool){return nullOK;}
 void restoreSTAChannelAfterAWDL(){_awdlOffChannel=false;if(restoreOK&&home)_hw->conf.chandef.chan=home;}
 void roamTrace(const char*){}
 bool beginTxBatch(){return true;}void endTxBatch(){}
 void recordTxEvent(unsigned i){++counters.events[i];}
 IOReturn setAWDLChannel(uint16_t);
 IOReturn configureAWDLHops(bool);
};
using mbuf_t=void*; using ifnet_t=void*;
constexpr unsigned kIOReturnOutputSuccess=0,kIOReturnOutputStall=1,kIOReturnOutputDropped=2,kRTW88PowerStateOff=0;
void mbuf_freem(mbuf_t){assert(false);}
void ifnet_stat_increment_out(ifnet_t,int,int,int){}
unsigned avail=255;
void (*afterRead)()=nullptr;
unsigned rtw88_be_tx_avail(){
 unsigned snapshot=avail;
 if(afterRead){auto callback=afterRead;afterRead=nullptr;callback();}
 return snapshot;
}
bool preemption_enabled(){return true;}
struct IONetworkInterface {ifnet_t getIfnet(){return this;}unsigned signals=0;void signalOutputThread(){++signals;}};
struct IOBasicOutputQueue {static constexpr int kServiceAsync=1;};
struct IOOutputQueue {
 unsigned size=0,services=0,capacity=256,sets=0;
 bool reject=false,clamp=false;
 unsigned getSize(){return size;}
 unsigned getCapacity(){return capacity;}
 bool setCapacity(unsigned limit){
   ++sets;
   if(reject)return false;
   capacity=clamp?256:limit;
   return true;
 }
 void service(int flag){assert(flag==1);++services;}
};
struct Manager {bool suspended=false;bool powerSuspended(){return suspended;}};
struct IO80211Controller {unsigned pulls=0;IOReturn outputStart(IONetworkInterface*,IOOptionBits){++pulls;return 0;}};
#define super IO80211Controller
struct AirPortRTW:IO80211Controller {
 RTW88IEEE80211 *_ieee80211;Manager manager;Manager*_awdlManager=&manager;
 IONetworkInterface netif;IONetworkInterface *_netif=&netif;IOOutputQueue queue;
 bool _shutdown=false,_pmTransition=false,_dmaStopped=false,_txStalled=false,_txGated=false;
 uint32_t _txGateCount=0,_txCapacityFailures=0,reportedCapacity=0;
 bool noQueue=false;
 void configureTxQueue();
 void setProperty(const char*key,uint32_t val,unsigned bits){
   assert(bits==32);
   if(!strcmp(key,"TX_QUEUE_CAPACITY"))reportedCapacity=val;
 }
 IOOutputQueue*getOutputQueue(){return noQueue?nullptr:&queue;}void drainPendingFree(){}
 IOReturn outputStartBatched(IONetworkInterface*,IOOptionBits);
 UInt32 outputPacket(mbuf_t,void*);unsigned _pmPowerState=1;bool txResumeReady();
 bool txGateWanted();bool releaseTxStall();void kickGatedOutput();void resumeTxIfStalled();
};
'''
methods=method(backend,'IOReturn RTW88IEEE80211::setAWDLChannel(')+method(backend,'IOReturn RTW88IEEE80211::configureAWDLHops(')+''.join(method(controller,s) for s in (
 'void AirPortRTW::configureTxQueue(', 'IOReturn AirPortRTW::outputStartBatched(', 'bool AirPortRTW::txGateWanted(',
 'bool AirPortRTW::txResumeReady(', 'UInt32 AirPortRTW::outputPacket(',
 'bool AirPortRTW::releaseTxStall(', 'void AirPortRTW::kickGatedOutput(',
 'void AirPortRTW::resumeTxIfStalled('))
cases=r'''
AirPortRTW *current;
unsigned recovered;
void complete(){avail=recovered;current->resumeTxIfStalled();}
int main(){
 ieee80211_supported_band band;ieee80211_channel home{116,4,0,5580};Wiphy w{{&band}};Hw hw{&w,{{&home}}};
 RTW88IEEE80211 b;b._hw=&hw;ownership=&b._awdlOffChannel;
 b._awdlHopsDisabled=true;
 assert(b.setAWDLChannel(6)==kIOReturnBusy&&retunes==0&&!b._awdlOffChannel&&b._awdlHopsBlocked==1);
 b._state=RTW88_STATE_IDLE;assert(b.setAWDLChannel(6)==kIOReturnBusy&&retunes==0);
 b._state=5;b._awdlHopsDisabled=false;b.nullOK=false;
 assert(b.setAWDLChannel(6)==kIOReturnNotReady&&!b._awdlOffChannel&&!retunes);
 b.nullOK=true;assert(b.setAWDLChannel(6)==0&&b._awdlOffChannel&&retunes==1&&b._awdlHopsPerformed==1);
 b._awdlHopsDisabled=true;assert(b.setAWDLChannel(6)==0&&retunes==1); // same-channel use
 b._awdlOffChannel=false;b._hw->conf.chandef.chan=&home;b._awdlHopsDisabled=false;
 assert(b.setAWDLChannel(36)==kIOReturnUnsupported&&retunes==1); // no DFS bypass
 b.scan=true;assert(b.setAWDLChannel(6)==kIOReturnBusy&&retunes==1);b.scan=false;
 b._powered=false;assert(b.setAWDLChannel(6)==kIOReturnNotReady&&retunes==1);b._powered=true;
 b.home=&home;b._hw->conf.chandef.chan=&band.channels[0];b._awdlOffChannel=true;
 assert(b.configureAWDLHops(true)==0&&b._awdlHopsDisabled&&!b._awdlOffChannel&&b._hw->conf.chandef.chan==&home);
 assert(b.parent.resumes==1&&b._awdlHopPolicyChanges==1&&b.setAWDLChannel(6)==kIOReturnBusy);
 assert(b.configureAWDLHops(false)==0&&!b._awdlHopsDisabled&&b._awdlHopPolicyChanges==2);
 b.scan=true;assert(b.configureAWDLHops(true)==kIOReturnBusy&&!b._awdlHopsDisabled);b.scan=false;
 b.parent.allowed=false;assert(b.configureAWDLHops(true)==kIOReturnNotReady&&!b._awdlHopsDisabled);b.parent.allowed=true;
 b._hw->conf.chandef.chan=&band.channels[0];b._awdlOffChannel=true;b.restoreOK=false;
 assert(b.configureAWDLHops(true)==kIOReturnNotReady&&b._awdlOffChannel&&b.parent.resumes==1);
 b.restoreOK=true;assert(b.configureAWDLHops(true)==0&&!b._awdlOffChannel&&b.parent.resumes==2);
 assert(b.configureAWDLHops(false)==0&&!b._awdlHopsDisabled);
 AirPortRTW a;a._ieee80211=&b;b._awdlOffChannel=true;
 // The family may restore its default at enable or reassociation. Read
 // back the live limit even when setCapacity() claims success.
 a.noQueue=true;a.configureTxQueue();assert(!a.reportedCapacity&&!a.queue.sets);
 a.noQueue=false;a.queue.size=47;a.configureTxQueue();a.configureTxQueue();
 assert(a.queue.sets==1&&a.reportedCapacity==1024&&a.queue.size==47);
 a.queue.capacity=2048;a.configureTxQueue();assert(a.queue.sets==1&&a.reportedCapacity==2048);
 a.queue.capacity=256;a.queue.reject=true;a.configureTxQueue();
 assert(a._txCapacityFailures==1&&a.reportedCapacity==256);
 a.queue.reject=false;a.queue.clamp=true;a.configureTxQueue();
 assert(a._txCapacityFailures==2&&a.reportedCapacity==256);
 a.queue.clamp=false;a.configureTxQueue();assert(a.reportedCapacity==1024&&a.queue.size==47);
 a.queue.size=0;
 assert(a.outputStartBatched(a._netif,0)==kIOReturnNoResources&&a.pulls==0&&a._txGated);
 a._txStalled=true;a.resumeTxIfStalled();assert(a.queue.services==0&&a.netif.signals==0);
 b._awdlOffChannel=false;a.resumeTxIfStalled();
 assert(a.queue.services==1&&a.netif.signals==1&&!a._txStalled&&!a._txGated);
 assert(a.outputStartBatched(a._netif,0)==0&&a.pulls==1);
 a.queue.size=128;assert(a.outputStartBatched(a._netif,0)==kIOReturnNoResources&&a.pulls==1);
 a.queue.size=65;a.kickGatedOutput();assert(a.netif.signals==1);
 a.queue.size=64;a.kickGatedOutput();assert(a.netif.signals==2);
 avail=95;assert(a.outputStartBatched(a._netif,0)==kIOReturnNoResources&&a.pulls==1);
 a._txStalled=true;avail=127;a.resumeTxIfStalled();assert(a._txStalled);
 avail=128;a._pmTransition=true;a.resumeTxIfStalled();assert(a._txStalled);
 a._pmTransition=false;a.manager.suspended=true;a.resumeTxIfStalled();assert(a._txStalled);
 a.manager.suspended=false;a.resumeTxIfStalled();assert(!a._txStalled);
 assert(a._txGated&&a.netif.signals==2); // drain existing queue first
 avail=159;a.resumeTxIfStalled();assert(a._txGated&&a.netif.signals==2);
 avail=160;a.resumeTxIfStalled();a.resumeTxIfStalled();
 assert(!a._txGated&&a.netif.signals==3);
 // Every admitted pull must fit all four ACs without crossing the reserve.
 for(unsigned slots=0;slots<256;slots++){
   avail=slots;
   unsigned pulls=a.pulls,signals=a.netif.signals;
   auto rc=a.outputStartBatched(a._netif,0);
   if(slots<160){
     assert(rc==kIOReturnNoResources&&a.pulls==pulls&&a._txGated);
     a.kickGatedOutput();assert(a.netif.signals==signals);
     avail=160;a.kickGatedOutput();a.kickGatedOutput();
     assert(a.netif.signals==signals+1&&!a._txGated);
   }else{
     assert(rc==0&&a.pulls==pulls+1&&!a._txGated);
     for(unsigned pkt=0;pkt<4*kRTW88DataQueueDepth;++pkt){
       assert(a.outputPacket(&b,nullptr)==kIOReturnOutputSuccess);--avail;
     }
     assert(avail>=96);
   }
 }
 assert(b.counters.events[RTW88Lifecycle::GateAWDLChecks]>=1&&b.counters.events[RTW88Lifecycle::QueueResumes]==2);
 current=&a;
 // A reclaim between the initial gate check and publication must not park ifnet.
 avail=159;recovered=160;afterRead=complete;
 assert(a.outputStartBatched(a._netif,0)==0&&!a._txGated&&!afterRead);
 for(unsigned before=0;before<96;++before)for(recovered=before;recovered<=255;++recovered){
   avail=before;afterRead=complete;
   unsigned n=b.submits, services=a.queue.services;
   auto result=a.outputPacket(&b,nullptr);
   assert(!afterRead);
   if(recovered>=128){
     assert(result==kIOReturnOutputSuccess&&!a._txStalled&&b.submits==n+1);
     assert(a.queue.services==services);
   }else{
     assert(result==kIOReturnOutputStall&&a._txStalled&&b.submits==n);
     avail=128;a.resumeTxIfStalled();a.resumeTxIfStalled();
     assert(!a._txStalled&&a.queue.services==services+1);
   }
 }
 assert(b.counters.events[RTW88Lifecycle::StallRecovered]==96*128);
 // Backend reports ENOSPC after the early check. Only the queue may retry it.
 unsigned n=b.submits,services=a.queue.services;b.rc=kIOReturnOutputStall;
 assert(a.outputPacket(&b,nullptr)==kIOReturnOutputStall);
 assert(b.submits==n+1&&!a._txStalled&&a.queue.services==services+1);
 puts("PASS: effective output capacity, bounded four-AC pulls and separate queue/pull wakeups");
 puts("PASS: TX completion between ring read and stall publication; single-owner retries");
 puts("PASS: production AWDL early gate, retained backlog, asynchronous home/reclaim resume, hysteresis, PM fence and boot retune policy");
}
'''
assert controller.index('setAWDLHopsDisabled(true)')<controller.index('_ieee80211->start()')
enable=method(controller,'IOReturn AirPortRTW::enable(')
assert enable.index('super::enable(iface)') < enable.index('configureTxQueue();') < enable.index('q->service(')
assert 'return kRTW88DataQueueDepth;' in method(controller,'UInt32 AirPortRTW::getDataQueueDepth(')
control=method(controller,'IOReturn AirPortRTW::setProperties(')
branch=control[control.index('} else if(request->operation==11'):control.index('} else if(request->operation!=5)')]
assert branch.index('_diagnosticsInHardware,true')<branch.index('->configureAWDLHops(')<branch.index('_diagnosticsInHardware,false')
assert 'pauseAutoRoaming' not in branch and 'IOSleep' not in branch
with tempfile.TemporaryDirectory() as d:
 p=Path(d);(p/'test.cpp').write_text(pre+constants+methods+cases)
 subprocess.run([os.environ.get('CXX','c++'),'-std=c++17','-fsanitize=address,undefined','-g','-I'+str(root/'src/kext'),str(p/'test.cpp'),'-o',str(p/'test')],check=True)
 subprocess.run([str(p/'test')],check=True,timeout=30,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'})
