#!/usr/bin/env python3
"""Exercise the actual association monitor, privilege gate and workloop controls."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
src = root / 'src/kext'
controller = (src / 'AirPortRTW.cpp').read_text()
headers = (src / 'RTW88IEEE80211.hpp').read_text()
monitor = (src / 'RTW88Watchdog.hpp').read_text()


def section(source, start, end):
    a = source.index(start)
    return source[a:source.index(end, a)]


control = section(controller, 'IOReturn AirPortRTW::watchdogControl(', 'IOReturn AirPortRTW::setProperties(')
dispatch = section(controller, 'IOReturn AirPortRTW::setProperties(', 'void AirPortRTW::waitForDiagnosticsIdle()')
assert dispatch.index('getObject("RTWWatchdogCommand")') < dispatch.index('getObject("WPA3Connect")')
assert control.index('clientHasPrivilege(') < control.index('_workLoop->runAction(')
timer = section(controller, 'void AirPortRTW::diagnosticsTimerFired(', 'bool AirPortRTW::scheduleBtmControl(')
start = section(controller, '    int watchdogArg = 0;', '    int noAutoRoam')
sample = section(timer, '        if (self->_watchdog.enabled)', '        /* Safety net:')
assert timer.index('_diagnosticsInHardware, true') < timer.index(sample) < timer.index('_diagnosticsInHardware, false')
assert timer.index('_watchdog.pause()') < timer.index('_diagnosticsInHardware, false')
assert 'if (self->_watchdog.enabled) self->publishWatchdog()' in timer
assert 'PE_parse_boot_argn("-rtwwatchdog"' in start
assert '_watchdogLinkEpoch, 1U' in controller
for forbidden in ['cmdPower', 'powerOff(', 'powerOn(', 'cmdDisconnect', 'cmdConnect', 'doDisconnect',
                  'cmdScan', 'requestRoam', 'kickGatedOutput', 'releaseTxStall', 'setLinkStatus',
                  'pauseAutoRoaming', 'IOSleep', 'setTimeoutMS', 'setRxQueueEnabled', 'postMessage']:
    assert forbidden not in control + sample + start + monitor, forbidden

ready = section(headers, '    bool watchdogLinkReady() const {', '\n    }') + '\n    }\n'
pre = r'''
#include "RTW88Watchdog.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
using namespace RTW88Watchdog;
using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnNotReady, kIOReturnBadArgument, kIOReturnNotPrivileged };
constexpr int kIOClientPrivilegeAdministrator=1, kRTW88PowerStateOn=1;
static bool privileged=true, boot=false;
int current_task(){return 1;}
bool PE_parse_boot_argn(const char *arg,void*,int){
    assert(!strcmp(arg,"-rtwwatchdog"));return boot;
}
struct IOUserClient {
    static int clientHasPrivilege(int,int p){assert(p==1);return privileged?0:3;}
};
struct OSObject { virtual ~OSObject()=default; };
struct OSString: OSObject {
    const char *s="on";
    bool isEqualTo(const char *v) const {return !strcmp(s,v);}
};
#define OSDynamicCast(type,value) dynamic_cast<type*>(value)
struct OSDictionary {
    OSObject *value=nullptr; unsigned count=1;
    unsigned getCount()const{return count;}
    OSObject *getObject(const char *key){assert(!strcmp(key,"RTWWatchdogCommand"));return value;}
};
constexpr bool kOSBooleanTrue=true,kOSBooleanFalse=false;
struct Loop {
    unsigned calls=0;
    template<class Action> int runAction(Action fn,OSObject *o,void *v){
        ++calls;return fn(o,v,nullptr,nullptr,nullptr);
    }
};
static unsigned logged=0;
template<class... Args> void IOLog(const char *s,Args...){assert(strstr(s,"WATCHDOG"));++logged;}
struct Backend {
    bool associated=true,awdl=false,scan=false,roam=false,_roamScanWorkerPending=false;
    unsigned _manualScanChannelCount=0;struct {unsigned phase=0;} _roamSwitch;
    bool staAssociatedForAWDL()const{return associated;}
    bool staTxBlockedByAWDL()const{return awdl;}
    bool staTxBlockedByScan()const{return scan;}
    bool roamScanActive()const{return roam;}
    unsigned generation=1;
    unsigned scanGeneration()const{return generation;}
    unsigned receivedFrameCount()const{return 50;}
    unsigned dataRxDelivered()const{return 20;}
''' + ready + r'''
};
struct AirPortRTW: OSObject {
    Monitor _watchdog;
    Loop loop; Loop *_workLoop=&loop;
    bool _diagnosticsTimer=true, _shutdown=false, _watchdogBoot=false, allowed=true;
    unsigned _watchdogLinkEpoch=1, _pmPowerState=1;
    std::map<std::string,std::string> props;
    bool roamingActionsAllowed()const{return allowed;}
    void setProperty(const char *k,const char *v){props[k]=v;}
    void setProperty(const char *k,bool v){props[k]=v?"yes":"no";}
    void setProperty(const char *k,uint64_t v,int){props[k]=std::to_string(v);}
    IOReturn watchdogControl(OSDictionary*);
    void publishWatchdog();
    void init(){
''' + start + r'''
    }
    void tick(uint64_t ms,const Backend *backend){
        auto *self=this; uint64_t nowNs=ms*1000000;
        uint32_t submitted=1,beAvail=100; uint64_t posted=1,reclaimed=1;bool stalled=false;
''' + sample + r'''
    }
};
'''
cases = r'''
int main(){
    AirPortRTW a; Backend b; a.init();
    OSString op; OSDictionary d; d.value=&op;
    assert(a.props.at("WATCHDOG_MODE")=="off" && a.props.at("WATCHDOG_BOOT_ENABLED")=="no");
    a.tick(0,&b);assert(!a._watchdog.samples);
    privileged=false;assert(a.watchdogControl(&d)==kIOReturnNotPrivileged);privileged=true;
    op.s="restart";assert(a.watchdogControl(&d)==kIOReturnBadArgument);
    d.value=&a;assert(a.watchdogControl(&d)==kIOReturnBadArgument);
    d.value=&op;op.s="on";d.count=2;assert(a.watchdogControl(&d)==kIOReturnBadArgument);
    assert(!a.loop.calls&&!a._watchdog.enabled);d.count=1;
    a._shutdown=true;assert(a.watchdogControl(&d)==kIOReturnNotReady);a._shutdown=false;
    assert(a.watchdogControl(&d)==0 && a.props.at("WATCHDOG_ENABLED")=="yes");
    for(int t=0;t<=75000;t+=5000) {
        a.tick(t,&b);
        if(t==30000)assert(!a.watchdogControl(&d)); // idempotent on
        assert(logged==unsigned(t>=60000));
    }
    a.publishWatchdog();
    assert(a.props.at("WATCHDOG_ALERTS")=="1" && a.props.at("WATCHDOG_STATE")=="rx-silence");
    assert(a.props.at("WATCHDOG_DIAGNOSTICS").find("mode=diagnostic ")==0);
    op.s="off";assert(!a.watchdogControl(&d));a.tick(80000,&b);
    assert(a.props.at("WATCHDOG_STATE")=="off" && a._watchdog.alerts==1 && !a._watchdog.e.prev.eligible);
    op.s="reset";assert(!a.watchdogControl(&d) && !a._watchdog.alerts && !a._watchdog.enabled);
    boot=true;AirPortRTW c;c.init();assert(c._watchdog.enabled && c.props.at("WATCHDOG_BOOT_ENABLED")=="yes");
    c.tick(0,&b);assert(c._watchdog.samples==1);
    assert(!c.watchdogControl(&d) && c._watchdog.enabled && !c._watchdog.samples);
    c.allowed=false;c.tick(5000,&b);assert(!c._watchdog.samples);c.allowed=true;
    c._pmPowerState=0;c.tick(10000,&b);assert(!c._watchdog.samples);c._pmPowerState=1;
    for(bool *gate:{&b.awdl,&b.scan,&b.roam,&b._roamScanWorkerPending}){
        *gate=true;c.tick(15000,&b);*gate=false;assert(!c._watchdog.samples);
    }
    b.associated=false;c.tick(20000,&b);b.associated=true;
    b._roamSwitch.phase=1;c.tick(25000,&b);b._roamSwitch.phase=0;
    b._manualScanChannelCount=1;c.tick(30000,&b);assert(!c._watchdog.samples);
    op.s="off";assert(!c.watchdogControl(&d)&&!c._watchdog.enabled&&c._watchdogBoot);

    // A short neighbor scan or AP change can finish between two ticks.
    // Neither should carry 55 seconds of silence into the new observation.
    AirPortRTW r;r.init();Backend ap;
    for(unsigned t=0;t<60000;t+=5000)r.tick(t,&ap);
    ++ap.generation;r.tick(60000,&ap);
    assert(r._watchdog.e.age()==0 && r._watchdog.alerts==0);
    for(unsigned t=65000;t<120000;t+=5000)r.tick(t,&ap);
    ++r._watchdogLinkEpoch;r.tick(120000,&ap);
    assert(r._watchdog.e.age()==0 && r._watchdog.alerts==0);
    for(unsigned t=125000;t<180000;t+=5000)r.tick(t,&ap);
    ap._roamSwitch.phase=1;r.tick(180000,&ap);
    assert(!strcmp(r._watchdog.state(),"waiting") && !r._watchdog.alerts);
    ap._roamSwitch.phase=0;
    for(unsigned t=185000;t<245000;t+=5000)r.tick(t,&ap);
    assert(!r._watchdog.alerts);
    r.tick(245000,&ap);
    assert(r._watchdog.alerts==1 && r._watchdog.last==Reason::RxSilence);

    // Link grace, one alert per episode, ring reclaim and restart after progress.
    Monitor m; m.setEnabled(true); Sample s;
    s.eligible=true;s.posted=55;s.available=95;s.stalled=true;
    for(unsigned t=0;t<=60000;t+=5000) {
        s.nowMs=t;++s.rx;++s.delivered;
        if(t==45000)++s.reclaimed;
        assert(m.sample(s)==(t==30000 || t==60000));
    }
    assert(m.alerts==2 && m.last==Reason::TxStall);
    m.reset();s.available=96;
    for(unsigned t=0;t<=120000;t+=5000) {
        s.nowMs=t;++s.rx;++s.tx;
        assert(m.sample(s)==(t==65000));
    }
    assert(m.last==Reason::TxNoDelivery && m.alerts==1);
    ++s.delivered;s.nowMs+=5000;assert(!m.sample(s) && !m.e.sent);
    // The campus case (delivered traffic still increases) must not be a warning.
    for(unsigned i=0;i<36;++i) {
        s.nowMs+=5000;s.tx+=85;s.rx+=50;s.delivered+=2;
        assert(!m.sample(s));
    }
    m.reset();
    for(unsigned i=0;i<=24;++i) {
        s.nowMs+=5000;++s.rx;
        if(i%4==0)s.tx+=20; // idle gap of 20 s always ends the episode
        assert(!m.sample(s));
    }
    m.reset();s.tx=0xfffffffeU;s.rx=0xffffffffU;m.sample(s);
    s.nowMs+=5000;s.tx+=4;++s.rx;assert(!m.sample(s) && m.e.sent==4);
    s.nowMs+=5000;s.tx=0;assert(!m.sample(s) && !m.e.age());
    for(unsigned i=0;i<7;++i) {
        s.nowMs+=5000;assert(!m.sample(s));
        if(i==0)++s.scan;
        if(i==1)++s.link;
        if(i==2)s.nowMs+=15000;
        if(i==3)s.nowMs-=7000;
        if(i==4)s.eligible=false;
        if(i==5)s.eligible=true;
        if(i==6)--s.posted;
        assert(!m.sample(s) && !m.e.age() && !m.alerts);
    }
    puts("PASS: watchdog thresholds, wrap, interrupted measurements, diagnostics, boot and privileged runtime controls");
}
'''

with tempfile.TemporaryDirectory() as d:
    p = Path(d)
    (p / 'monitor.cpp').write_text(pre + control + cases)
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-I'+str(src), str(p/'monitor.cpp'),
                    '-o', str(p/'monitor')], check=True)
    subprocess.run([str(p/'monitor')], check=True, timeout=30,
                   env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=0', 'UBSAN_OPTIONS':'halt_on_error=1'})
