#!/usr/bin/env python3
"""Run production AWDL power/queue methods against host timer/ownership stubs."""
import pathlib, subprocess, tempfile, os
root = pathlib.Path(__file__).resolve().parents[1]
s = (root/'src/kext/RTW88AWDLManager.cpp').read_text()
def method(name):
    import re
    match = re.search(r'(?:void|bool|IOReturn) RTW88AWDLManager::'+name+r'\([^\n]*\)\n\{', s)
    start = match.start(); pos = s.index('{', match.start()); depth = 1; end = pos+1
    while depth:
        if s[end] == '{': depth += 1
        elif s[end] == '}': depth -= 1
        end += 1
    return s[start:end]+'\n'
header = (root/'src/kext/RTW88AWDLManager.hpp').read_text()
event_fields = header[header.index('    bool _legacyEvents'):header.index('    struct Peer {')]
pre = r'''
#include <cassert>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <thread>
#include <iostream>
#include <vector>
#include <functional>
#include "RTW88AWDLLegacy.hpp"
struct apple80211_awdl_sync_channel_sequence { uint8_t bytes[400]; };
constexpr unsigned APPLE80211_VERSION=1, APPLE80211_C_FLAG_20MHZ=1, APPLE80211_C_FLAG_5GHZ=16, APPLE80211_C_FLAG_2GHZ=8;
#define OSSwapHostToBigInt32 __builtin_bswap32
using UInt = unsigned;
using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnNotReady, kIOReturnNoMemory, kIOReturnNoSpace, kIOReturnBadArgument, kIOReturnUnsupported };
enum { APPLE80211_VIF_AWDL, APPLE80211_VIF_P2P_DEVICE, APPLE80211_VIF_P2P_GO };
constexpr char kPendingAppleSync[] = "AirPortRTWPendingSyncRequest";
static const bool enabledValue=true, disabledValue=false;
static auto kOSBooleanTrue=&enabledValue, kOSBooleanFalse=&disabledValue;
struct IO80211VirtualInterface {
 std::vector<unsigned> events;
 std::function<void(unsigned)> onEvent;
 void postMessage(unsigned kind, void *data, size_t len) {
     assert(data && ((kind==41 && len==36) || (kind==43 && len==40) ||
                     (kind==51 && len==464) || (kind==69 && len==7)));
     events.push_back(kind);
     if (onEvent) onEvent(kind);
 }
 const bool *pending=nullptr;
 const bool *getProperty(const char *) { return pending; }
 bool setProperty(const char *, const bool *value) { pending=value; return true; }
 void removeProperty(const char *) { pending=nullptr; }
};
struct Packet { unsigned length; uint8_t dst; };
using mbuf_t = Packet *;
unsigned freed = 0;
void mbuf_freem(mbuf_t m) { ++freed; delete m; }
size_t mbuf_pkthdr_len(mbuf_t m) { return m->length; }
int mbuf_copydata(mbuf_t m, int, int, void *p) { *(uint8_t*)p=m->dst; return 0; }
struct Timer { bool armed=false; unsigned arms=0, cancels=0;
 void setTimeoutMS(unsigned) { armed=true; ++arms; }
 void cancelTimeout() { armed=false; ++cancels; } };
struct Backend { bool powered=true; unsigned restores=0;
 unsigned generation=0; bool statusAvailable=false;
 void resetMIStatus(unsigned g) { generation=g; statusAvailable=false; }
 bool takeMIStatus(unsigned g, uint8_t *s) {
     if (!statusAvailable || g!=generation) return false;
     memset(s,0,7); statusAvailable=false; return true;
 }
 bool isPowered() const { return powered; }
 void restoreSTAChannelAfterAWDL() { ++restores; } };
template <typename R, typename F> R awdlGated(std::recursive_mutex *m, void *, F f) {
 std::lock_guard<std::recursive_mutex> guard(*m); return f();
}
struct RTW88AWDLManager {
 std::recursive_mutex gate; std::recursive_mutex *_workLoop=&gate; void *_owner=nullptr;
 Backend backend; Backend *_backend=&backend; Timer timer; Timer *_timer=&timer;
 bool _timerAttached=true, _syncEnabled=true, _powerSuspended=false;
 IO80211VirtualInterface vif, *_awdlInterface=&vif, *_p2pInterface=nullptr;
 void *_airTemplate=this;
 bool _appleSyncRequested=false;
 unsigned _appleControlMask=0, _syncChannelSequenceLength=0;
 static constexpr unsigned kAppleCtlVIF=1;
 uint64_t _vifEnabledUS=0, _lastAppleControlUS=0;
 struct { RTW88AWDL::PeerDataRate rate; } _peers[2];
 EVENT_FIELDS
 RTW88AWDL::Action _action;
 RTW88AWDL::Clock _clock;
 uint8_t _syncChannelSequence[512]={}, _localAddress[6]={2,0,0,0,0,1};
 void endEventSession(bool);
 void publishWindow(bool, const RTW88AWDL::Window &, uint64_t);
 IOReturn cacheRequest(IO80211VirtualInterface *,const void *);
 void deliverCompletions();
 bool reportedSyncEnabled(IO80211VirtualInterface *vif=nullptr);
 IOReturn setSyncEnabled(IO80211VirtualInterface *vif, bool enabled);
 void setVirtualInterface(UInt role, IO80211VirtualInterface *vif);
 void clearVirtualInterface(IO80211VirtualInterface *vif);
 unsigned _powerSuspends=0, _powerResumes=0, _lastMIFEAW=0; bool _lastMIFEAWValid=false;
 uint64_t _nextActionUS=0,_nextPSFUS=0,_nextSocialSweepUS=0,_fallbackDeadlineUS=0;
 struct Pending { mbuf_t packet=nullptr; uint64_t queuedUS=0; } _pending[128];
 unsigned _queueHead=0,_queueCount=0,_dataDropped=0,_dataEnqueueFailure=0;
 unsigned _dataMulticastQueued=0,_dataUnicastQueued=0,_dataEnqueueSuccess=0,_dataQueueHighWater=0;
 unsigned actionFlushes=0;
 bool powerSuspended() const { return __atomic_load_n(&_powerSuspended,__ATOMIC_ACQUIRE); }
 static uint64_t nowUS() { return 1000; }
 void publishStats() {}
 void flushActions() { assert(!timer.armed); ++actionFlushes; }
 void scheduleDiscovery(); void suspendForPowerTransition(); void resumeAfterPowerTransition();
 void arm(uint32_t); bool enqueueData(mbuf_t); void flushData();
};
'''
post = r'''
void testAppleSyncRequests() {
 RTW88AWDLManager m;
 IO80211VirtualInterface other;
 assert(m._syncEnabled && m.reportedSyncEnabled());
 assert(m.setSyncEnabled(&m.vif,true)==kIOReturnSuccess);
 assert(m.reportedSyncEnabled() && m.reportedSyncEnabled(&m.vif));
 m.setVirtualInterface(APPLE80211_VIF_AWDL,&m.vif);
 assert(m.reportedSyncEnabled() && !m.reportedSyncEnabled(&other));
 assert(m.setSyncEnabled(&other,false)==kIOReturnNotReady && m.reportedSyncEnabled());
 assert(m.setSyncEnabled(&m.vif,false)==kIOReturnSuccess);
 assert(!m._syncEnabled && !m.reportedSyncEnabled() && !m.timer.armed);
 m.clearVirtualInterface(&m.vif);
 assert(m.setSyncEnabled(&other,true)==kIOReturnSuccess && m.reportedSyncEnabled(&other));
 assert(!m.reportedSyncEnabled() && m.reportedSyncEnabled(&m.vif));
 m.setVirtualInterface(APPLE80211_VIF_AWDL,&other);
 assert(m.reportedSyncEnabled() && m._syncEnabled && !other.pending);
 m.clearVirtualInterface(&other);
 m.setVirtualInterface(APPLE80211_VIF_AWDL,&other);
 assert(m.reportedSyncEnabled() && m._syncEnabled);
 m.clearVirtualInterface(&other);
 assert(m.setSyncEnabled(&m.vif,false)==kIOReturnSuccess);
 m.setVirtualInterface(APPLE80211_VIF_AWDL,&m.vif);
 assert(!m._syncEnabled && !m.reportedSyncEnabled());
 std::cout << "PASS: bootstrap, early SET 117, enable/disable and VIF replacement\n";
}
void testWindowAndCompletions() {
 RTW88AWDLManager m;
 m._legacyEvents=true;
 memcpy(m._action.syncAddress,m._localAddress,6);
 memcpy(m._action.master,m._localAddress,6);
 m._clock.periodTU=16; m._clock.presence=4;
 RTW88AWDL::Window w; w.channel=44; w.elapsedUS=4000;
 m.publishWindow(true,w,6000); m.publishWindow(true,w,6001);
 m.publishWindow(false,w,6002); m.publishWindow(true,w,6003);
 assert((m.vif.events==std::vector<unsigned>{41,43}));
 m._syncChannelSequenceLength=400; m._syncChannelSequence[5]=1;
 w.slot=1; w.aw=4;
 m.publishWindow(true,w,72000); // Apple did not schedule this slot.
 assert(m.vif.events.size()==2);
 w.aw=0; w.slot=0; m._syncChannelSequence[16]=44;
 m.publishWindow(true,w,138000);
 uint8_t req[16] = {0}; req[8]=2;
 for (unsigned i=0; i<8; ++i) {
     req[13]=i; assert(m.cacheRequest(&m.vif,req)==kIOReturnSuccess);
 }
 req[13]=9; assert(m.cacheRequest(&m.vif,req)==kIOReturnNoSpace);
 m.vif.onEvent=[&](unsigned kind){ if (kind==51) m.endEventSession(true); };
 m.deliverCompletions();
 assert((m.vif.events==std::vector<unsigned>{41,43,41,51,43}));
 assert(!m._replyCount && !m._cached[0][0] && !m._postedValid);
 m.vif.onEvent={};
 m.backend.statusAvailable=true; m.deliverCompletions();
 assert(m._umiAck==1 && m._cacheEvents==1 && m.vif.events.back()==69);
}
int main() {
 testWindowAndCompletions();
 testAppleSyncRequests();
 RTW88AWDLManager m;
 assert(m.enqueueData(new Packet{100,1}));
 assert(m._queueCount==1 && m.timer.armed);
 m.suspendForPowerTransition();
 assert(m.powerSuspended() && !m.timer.armed && m._queueCount==0 && freed==1);
 assert(m.backend.restores==1 && m.actionFlushes==1);
 unsigned arms=m.timer.arms;
 for(unsigned i=0;i<100;++i) { m.scheduleDiscovery(); m.arm(1); }
 assert(m.timer.arms==arms && !m.timer.armed);
 assert(!m.enqueueData(new Packet{100,1}) && freed==2 && m._queueCount==0);
 m.suspendForPowerTransition(); assert(m.backend.restores==1 && m._powerSuspends==1);
 m.backend.powered=false;
 m.resumeAfterPowerTransition(); assert(m.powerSuspended() && m._powerResumes==0);
 m.backend.powered=true;
 m.resumeAfterPowerTransition(); assert(!m.powerSuspended() && m.timer.armed && m._powerResumes==1);
 m.resumeAfterPowerTransition(); assert(m._powerResumes==1);
 assert(m.enqueueData(new Packet{100,1}));
 // Late discovery races with suspend: the shared gate orders cancel and re-arm.
 std::thread late([&]{ for(int i=0;i<10000;++i)m.scheduleDiscovery(); });
 m.suspendForPowerTransition(); late.join();
 assert(m.powerSuspended() && !m.timer.armed && m._queueCount==0 && freed==3);
 m.backend.powered=false; arms=m.timer.arms;
 m.scheduleDiscovery(); m.arm(1); m.resumeAfterPowerTransition();
 assert(m.timer.arms==arms && m.powerSuspended());
 std::cout << "PASS: suspend cancels timers/flushes ownership, blocks late re-arm/enqueue, idempotent stop, powered-only resume, discovery/suspend race\n";
}
'''
methods=''.join(method(n) for n in ['endEventSession','publishWindow','cacheRequest','deliverCompletions','reportedSyncEnabled','setSyncEnabled','setVirtualInterface','clearVirtualInterface','scheduleDiscovery','suspendForPowerTransition','resumeAfterPowerTransition','arm','flushData','enqueueData'])
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d); (p/'test.cpp').write_text(pre.replace('EVENT_FIELDS',event_fields)+methods+post)
    subprocess.run([os.environ.get('CXX','c++'),'-I',str(root/'src/kext'),'-std=c++17','-pthread','-fsanitize=address,undefined','-fno-omit-frame-pointer','-g',str(p/'test.cpp'),'-o',str(p/'test')],check=True)
    subprocess.run([str(p/'test')],check=True,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'})
