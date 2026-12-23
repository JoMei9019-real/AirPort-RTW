#!/usr/bin/env python3
"""Exercise the actual RX BA window, including stale timer fires and wraparound."""
from pathlib import Path
import os, subprocess, tempfile

root = Path(__file__).resolve().parents[1]
src = (root / 'src/kext/RTW88IEEE80211.cpp').read_text()
hdr = (root / 'src/kext/RTW88IEEE80211.hpp').read_text()
assert '_rxBa[tid]' not in src[:src.index('void RTW88IEEE80211::rxBaSetup(')]
pre = r'''
#include <cassert>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <vector>
struct OSObject {};
#define OSDynamicCast(type, p) static_cast<type *>(p)
using IOLock=bool;
bool held=false;
void IOLockLock(IOLock*){assert(!held);held=true;}
void IOLockUnlock(IOLock*){assert(held);held=false;}
void *IOMallocZero(size_t n){return calloc(1,n);}
void IOFree(void *p,size_t){free(p);}
struct sk_buff{unsigned sn;};
int live=0;
void kfree_skb(sk_buff *p){delete p;--live;}
uint64_t clockMs=0;
uint64_t mach_absolute_time(){return clockMs*1000000ULL;}
void absolutetime_to_nanoseconds(uint64_t a,uint64_t *n){*n=a;}
struct IOTimerEventSource{
 uint64_t due=0;
 void setTimeoutMS(uint32_t delay){assert(!held&&delay>0&&delay<=60);due=clockMs+delay;}
};
struct RTW88IEEE80211:OSObject{
 std::vector<unsigned> got;
 IOTimerEventSource timer;
 RTW88IEEE80211(){_reorderTimer=&timer;}
 ~RTW88IEEE80211(){rxBaTeardownAll();}
 void deliverDataFrame(sk_buff *p){assert(!held);got.push_back(p->sn);kfree_skb(p);}
 void send(unsigned sn,unsigned tid=0){++live;rxReorderInput(tid,new sk_buff{sn},sn);}
 void fire(uint64_t ms){assert(_reorderTimerArmed&&timer.due==ms);clockMs=ms;reorderTimerFired(this,&timer);}
'''
decl = (hdr[hdr.index('    enum ReorderStat'):hdr.index('    uint64_t rxQoSHtControlFrames')]
        + hdr[hdr.index('    void      rxBaSetup'):hdr.index('    /* Frame transmission helpers')]
        + hdr[hdr.index('    static const uint16_t kRxBaMaxBuf'):hdr.index('    /* RSSI tracking */')])
methods = src[src.index('void RTW88IEEE80211::rxBaSetup('):src.index('/*  TX status')]
cases = r'''
int main(){
 using R=RTW88IEEE80211;
 {
  R r;r.rxBaSetup(0,0,64);r.send(1);clockMs=58;r.send(0);
  clockMs=59;r.send(3);r.send(3);r.send(1);
  r.fire(60);assert((r.got==std::vector<unsigned>{0,1}));
  assert(r.reorderStat(R::ReorderLate)==1&&r.reorderStat(R::ReorderDuplicate)==1);
  r.fire(119);assert(r.got.back()==3&&!r._reorderTimerArmed);
  assert(r.reorderStat(R::ReorderTimeouts)==1&&r.reorderStat(R::ReorderSkipped)==1);
  assert(r.reorderStat(R::ReorderMaxWaitMs)==60);
 }
 {
  R r;clockMs=0;
  for(unsigned tid=0;tid<8;++tid){
   r.rxBaSetup(tid,4094,64);
   for(unsigned n=1;n<64;n+=2) r.send((4094+n)&4095,tid);
  }
  r.fire(60);assert(r.got.size()==256&&!r._reorderTimerArmed);
  for(unsigned i=0;i<256;++i)assert(r.got[i]==((4095+2*(i%32))&4095));
  assert(r.reorderStat(R::ReorderTimeouts)==8&&r.reorderStat(R::ReorderSkipped)==256);
 }
 {
  R r;clockMs=0;r.rxBaSetup(0,0,64);r.send(5);
  clockMs=50;r.send(3);r.send(6);r.send(8);r.fire(60);
  assert((r.got==std::vector<unsigned>{3,5,6}));
  r.fire(110);assert(r.got.back()==8);
  clockMs=200;r.send(10);r.rxBaTeardown(0);
  assert(!live);r.send(11);assert(r.got.back()==11);
  clockMs=259;r.rxBaSetup(0,20,7);r.send(22);r.fire(260);
  assert(r.got.back()==11);r.fire(319);assert(r.got.back()==22);
 }
 for(unsigned size=1;size<=64;++size){
  R r;clockMs=0;r.rxBaSetup(0,0,size);
  for(unsigned n=1;n<size;++n) r.send(n);
  r.send(size);assert(r.got.size()==size);
  for(unsigned n=1;n<=size;++n)assert(r.got[n-1]==n);
  r.send(size+2048); // last valid forward displacement
  if(r._reorderTimerArmed)r.fire(60);
  assert(r.got.back()==size+2048);
 }
 assert(!live);
 puts("PASS: RX BA per-slot deadlines, stale fires, 8 TIDs, window sizes 1..64, 12-bit wrap, teardown");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path/'test.cpp').write_text(pre + decl + '};\n' + methods + cases)
    subprocess.run([os.environ.get('CXX','c++'), '-std=c++17', '-fsanitize=address,undefined',
                    '-g', str(path/'test.cpp'), '-o', str(path/'test')], check=True)
    subprocess.run([str(path/'test')], check=True, timeout=30,
                   env={**os.environ, 'ASAN_OPTIONS':'detect_leaks=0'})
