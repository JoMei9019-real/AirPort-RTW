#!/usr/bin/env python3
"""Exercise production channel policy, negotiation and restore with a 1x1 band table."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
src = (root / 'src/kext/RTW88IEEE80211.cpp').read_text()
header = (root / 'src/kext/RTW88IEEE80211.hpp').read_text()

def method(signature):
    start = src.index(signature)
    return src[start:src.index('\n}', start) + 2] + '\n'

code = r"""
#include <cassert>
#include <cstdio>
#include "RTW88Regd.hpp"
#include "RTW88ChanWidth.hpp"
enum nl80211_band {NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_NUM_BANDS};
enum {IEEE80211_CHAN_DISABLED=1, IEEE80211_CHAN_NO_IR=2,
      IEEE80211_CHAN_NO_OFDM=64, IEEE80211_CHAN_RADAR=128,
      IEEE80211_CHAN_NO_HT40PLUS=512, IEEE80211_CHAN_NO_HT40MINUS=1024,
      IEEE80211_CHAN_NO_80MHZ=2048, IEEE80211_HT_CAP_SUP_WIDTH_20_40=2};
enum {NL80211_CHAN_WIDTH_20_NOHT,NL80211_CHAN_WIDTH_40,NL80211_CHAN_WIDTH_80};
using IOReturn=int;
enum {RTW88_STATE_SCANNING=1,kIOReturnBusy=2};
enum {kIOReturnSuccess=0,kIOReturnNotReady,kIOReturnBadArgument,kIOReturnNoSpace};
struct ieee80211_channel {
 int hw_value,center_freq;
 unsigned flags=0,rtw_base_flags=0;
 bool rtw_base_valid=false;
};
struct ieee80211_supported_band {
 nl80211_band band;
 ieee80211_channel *channels;
 int n_channels;
 struct {bool ht_supported=true; unsigned cap=2;} ht_cap{};
 struct {bool vht_supported=true;} vht_cap{};
};
struct Wiphy {ieee80211_supported_band *bands[2];};
struct Hw {
 Wiphy *wiphy;
 struct {struct {ieee80211_channel *chan; unsigned width,center_freq1;} chandef;} conf{};
};
""" + header[header.index('struct RTW88Channel {'):header.index('struct RTW88BSS {')] + r"""
struct RTW88IEEE80211 {
 Hw *_hw;
 unsigned _state=0,_manualScanChannelCount=0;bool _roamScanWorkerPending=false;
 struct {unsigned channel=36;uint8_t ies[9]={61,2,36,5,192,3,1,42,0};unsigned ies_len=9;} _targetBSS{};
 unsigned _connChanWidth=0,_connCenterFreq1=0;
 RTW88ChanWidth::Ops _assocOps{};
 bool htAllowed(){return true;}
 void setConnectedChandef(ieee80211_channel*);
 IOReturn applyCountryCode(const char[2], RTW88Regd::Stats*);
 IOReturn copyChannels(RTW88Channel*,uint32_t,uint32_t*);
};
""" + src[src.index("struct RTW88Widths {"):src.index("void RTW88IEEE80211::setConnectedChandef(")]
code += method('void RTW88IEEE80211::setConnectedChandef(')
code += method('IOReturn RTW88IEEE80211::applyCountryCode(')
code += method('IOReturn RTW88IEEE80211::copyChannels(')
code += r"""
int main() {
 ieee80211_channel low[]={{1,2412},{5,2432},{9,2452},{13,2472}};
 ieee80211_channel high[]={{36,5180},{40,5200},{44,5220},{48,5240},
     {52,5260},{149,5745},{153,5765},{157,5785},{161,5805},{165,5825,1024}};
 ieee80211_supported_band bg{NL80211_BAND_2GHZ,low,4},ac{NL80211_BAND_5GHZ,high,10};
 Wiphy w{{&bg,&ac}};Hw hw{&w};RTW88IEEE80211 d{&hw};
 RTW88Channel channels[20]{};uint32_t count=0;
 assert(!d.applyCountryCode("DE",nullptr));
 assert(!d.copyChannels(channels,20,&count) && count==14);
 assert(channels[3].ht40 && !channels[3].vht80);
 assert(channels[4].vht80 && channels[4].ht40 && !channels[4].passive);
 assert(channels[8].radar && channels[8].passive && channels[9].passive);
 assert(!channels[13].ht40 && !channels[13].vht80);
 d._state=RTW88_STATE_SCANNING;
 assert(d.applyCountryCode("US",nullptr)==kIOReturnBusy && !low[3].flags);
 d._state=0;
 assert(!d.applyCountryCode("US",nullptr));
 assert(!d.copyChannels(channels,20,&count) && count==13 && !channels[8].passive);
 assert(low[3].flags & IEEE80211_CHAN_DISABLED);
 assert(!d.applyCountryCode("DE",nullptr) && !low[3].flags);
 assert(high[9].flags & IEEE80211_CHAN_NO_HT40MINUS);
 d.setConnectedChandef(&high[0]);
 assert(d._connChanWidth==80 && d._connCenterFreq1==5210);
 // A fresh association narrows a stale 80 MHz beacon to HT40. Simulate a scan.
 const uint8_t fresh[]={61,2,36,5,192,3,0,0,0};
 RTW88ChanWidth::parseOps(fresh,sizeof(fresh),d._assocOps);
 d.setConnectedChandef(&high[0]);
 assert(d._connChanWidth==40 && d._connCenterFreq1==5190);
 hw.conf.chandef.chan=&low[0];hw.conf.chandef.center_freq1=2412;
 d.setConnectedChandef(&high[0]);
 assert(hw.conf.chandef.center_freq1==5190 && hw.conf.chandef.width==NL80211_CHAN_WIDTH_40);
 d._assocOps={};high[3].flags=IEEE80211_CHAN_NO_80MHZ;
 d.setConnectedChandef(&high[0]);assert(d._connChanWidth==40);
 high[1].flags=IEEE80211_CHAN_DISABLED;
 d.setConnectedChandef(&high[0]);assert(d._connChanWidth==20);
 high[1].flags=high[3].flags=0;ac.ht_cap.cap=0;
 d.setConnectedChandef(&high[0]);assert(d._connChanWidth==20);
 puts("PASS: country changes, HT/VHT limits, DFS, channel 165 and negotiated width after scan");
}
"""
with tempfile.TemporaryDirectory() as td:
    path = Path(td)
    (path/'test.cpp').write_text(code)
    subprocess.run([os.environ.get('CXX','c++'), '-std=c++17','-Wall','-Wextra','-Werror',
                    '-fsanitize=address,undefined', '-I'+str(root/'src/kext'),
                    str(path/'test.cpp'), '-o',str(path/'test')], check=True)
    subprocess.run([str(path/'test')], check=True)
