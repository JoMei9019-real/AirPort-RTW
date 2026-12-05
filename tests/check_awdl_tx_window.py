#!/usr/bin/env python3
"""Run the production data drain with a radio that consumes the window."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / 'src/kext/RTW88AWDLManager.cpp').read_text()
start = source.index('void RTW88AWDLManager::drainData(')
end = source.index('\nvoid RTW88AWDLManager::publishStats()', start)
fixture = r'''
#include "RTW88AWDLProtocol.hpp"
#include <cassert>
#include <cstring>
#include <iostream>
using mbuf_t = unsigned char *;
uint64_t clockUS = 100000;
unsigned freed = 0;
void mbuf_freem(mbuf_t m) { ++freed; delete[] m; }
int mbuf_copydata(mbuf_t m, unsigned, unsigned n, void *p) { memcpy(p,m,n);return 0; }
constexpr uint64_t kAWDLPeerLifetimeUS = 3000000;
struct Backend {
    unsigned sent = 0, costUS = 5000;
    uint16_t channel = 44;
    bool awdlAckPortActive() { return false; }
    bool canTransmitAWDL() { return true; }
    uint16_t currentRadioChannel() { return channel; }
    bool txAWDLDataFrame(mbuf_t m, uint8_t) {
        ++sent; clockUS += costUS; mbuf_freem(m); return true;
    }
};
struct RTW88AWDLManager {
    struct Pending { mbuf_t packet=nullptr; uint64_t queuedUS=0; } _pending[128];
    struct Peer {
        uint64_t seenUS=0; uint8_t mac[6]={};
        RTW88AWDL::Clock clock; RTW88AWDL::Sequence sequence;
        RTW88AWDL::PeerDataRate rate;
    } _peers[32];
    unsigned _queueCount=0,_queueHead=0;
    unsigned _dataDropped=0,_dataExpired=0,_dataTxAttempts=0,_dataTx=0,_dataTxFailures=0;
    unsigned _dataPeerDeferred=0,_dataWindowDeferred=0,_dataRadioDeferred=0;
    uint8_t _lastDataRateMbps=0;
    bool _legacyEvents=false;
    Backend backend; Backend *_backend=&backend;
    static uint64_t nowUS() { return clockUS; }
    void drainData(uint64_t, const RTW88AWDL::Window &, uint64_t = 0);
    void enqueue() {
        auto &e=_pending[(_queueHead+_queueCount++)%128];
        e.packet=new unsigned char[6]{0x33}; e.queuedUS=clockUS;
    }
};
'''
post = r'''
int main() {
    RTW88AWDLManager m;
    RTW88AWDL::Window w; w.channel=44; w.slot=0;
    for (unsigned i=0;i<4;++i) m.enqueue();
    m.drainData(clockUS,w,10000);
    assert(m.backend.sent==2 && m._queueCount==2 && freed==2);
    // Expiration-only callers cannot transmit, even in a multicast slot.
    m.drainData(clockUS,w);
    assert(m.backend.sent==2 && m._queueCount==2);
    // A changed channel invalidates an otherwise open time budget.
    m.backend.channel=6;
    m.drainData(clockUS,w,10000);
    assert(m.backend.sent==2 && m._queueCount==2);
    // A delayed call must account for time spent in management transmission.
    m.backend.channel=44;
    m.drainData(clockUS-10000,w,10000);
    assert(m.backend.sent==2 && m._queueCount==2);
    // Time moving backwards invalidates the window as well.
    m.drainData(clockUS+1,w,10000);
    assert(m.backend.sent==2 && m._queueCount==2);
    clockUS+=5000001;
    m.drainData(clockUS,w);
    assert(m._queueCount==0 && m._dataExpired==2 && freed==4);
    m.enqueue();
    m.drainData(clockUS,w,10000);
    assert(m.backend.sent==3 && !m._queueCount && freed==5);
    std::cout << "PASS: production AWDL drain stops at deadline/channel change, expires without TX, preserves ownership and resumes\n";
}
'''
with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / 'window.cpp'
    binary = Path(tmp) / 'window'
    cpp.write_text(fixture + source[start:end] + post)
    subprocess.run([os.environ.get('CXX','c++'), '-std=c++17', '-Wall', '-Wextra',
                    '-Werror', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                    '-I', str(root/'src/kext'), str(cpp), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
