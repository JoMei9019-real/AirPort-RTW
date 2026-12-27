#!/usr/bin/env python3
"""Host ASan/UBSan test for RTW88Regd dynamic regulatory channel policy."""
import os, subprocess, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
code = r'''
#include "RTW88Regd.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    using namespace RTW88Regd;
    const int ch2g[] = {2412,2417,2422,2427,2432,2437,2442,2447,2452,2457,2462,2467,2472,2484};
    const int ch5g[] = {5180,5200,5220,5240,5260,5280,5300,5320,
                        5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700,5720,
                        5745,5765,5785,5805,5825};

    // Indonesia (ID): ETSI-APAC — 2.4 GHz 1..13 active, 14 disabled; 5 GHz 36..48 & 149..165 active, 52..144 DFS+NO_IR.
    assert(domainForAlpha2("ID") == Domain::ETSI_APAC);
    assert(strcmp(domainName(domainForAlpha2("id")), "ETSI-APAC") == 0);
    assert(channelRegFlags(Domain::ETSI_APAC, 2467) == 0);            // ch 12 active
    assert(channelRegFlags(Domain::ETSI_APAC, 2472) == 0);            // ch 13 active
    assert(channelRegFlags(Domain::ETSI_APAC, 2484) == ChanDisabled); // ch 14 disabled
    assert(channelRegFlags(Domain::ETSI_APAC, 5180) == 0);            // ch 36 active
    assert(channelRegFlags(Domain::ETSI_APAC, 5260) == (ChanRadar | ChanNoIR)); // ch 52 DFS
    assert(channelRegFlags(Domain::ETSI_APAC, 5720) == (ChanRadar | ChanNoIR)); // ch 144 DFS
    assert(channelRegFlags(Domain::ETSI_APAC, 5745) == 0);            // ch 149 active
    assert(channelRegFlags(Domain::ETSI_APAC, 5825) == 0);            // ch 165 active

    // Preserve hardware NO_HT40MINUS (bit 10) on channel 165 across domain switches.
    constexpr uint32_t kNoHt40Minus = (1u << 10);
    uint32_t f165 = applyToFlags(Domain::ETSI_APAC, 5825, kNoHt40Minus | ChanDisabled);
    assert(f165 == (kNoHt40Minus | ChanDisabled));
    assert(applyToFlags(Domain::FCC, 5180, ChanNoIR) == ChanNoIR);
    assert(channelRegFlags(Domain::WW, 5745) == ChanNoIR);
    assert(channelRegFlags(Domain::FCC, 5185) == ChanDisabled);

    // US (FCC): 1..11 active, 12..14 disabled, 149..165 active, 52..144 DFS+NO_IR.
    assert(domainForAlpha2("US") == Domain::FCC);
    assert(channelRegFlags(Domain::FCC, 2467) == ChanDisabled);
    assert(channelRegFlags(Domain::FCC, 2472) == ChanDisabled);
    assert(channelRegFlags(Domain::FCC, 2484) == ChanDisabled);
    assert(channelRegFlags(Domain::FCC, 5745) == 0);

    // JP (MKK): 1..13 active, 14 NO_OFDM active, 149..165 disabled.
    assert(domainForAlpha2("JP") == Domain::MKK);
    assert(channelRegFlags(Domain::MKK, 2484) == ChanNoOFDM);
    assert(channelRegFlags(Domain::MKK, 5745) == ChanDisabled);

    // EU/GB (ETSI-EU): 1..13 active, 14 disabled, 149..165 passive SRD.
    assert(domainForAlpha2("GB") == Domain::ETSI_EU);
    assert(domainForAlpha2("DE") == Domain::ETSI_EU);
    assert(channelRegFlags(Domain::ETSI_EU, 2472) == 0);
    assert(channelRegFlags(Domain::ETSI_EU, 5745) == ChanNoIR);

    // WW (ZZ): 1..11 active, 12..13 passive NO_IR, 14 disabled, 149..165 passive.
    assert(domainForAlpha2("ZZ") == Domain::WW);
    assert(channelRegFlags(Domain::WW, 2467) == ChanNoIR);
    assert(channelRegFlags(Domain::WW, 2472) == ChanNoIR);
    assert(channelRegFlags(Domain::WW, 2484) == ChanDisabled);

    // Account totals for ID.
    Stats st;
    for (int f : ch2g) accountChannel(st, f, applyToFlags(Domain::ETSI_APAC, f, 0));
    for (int f : ch5g) accountChannel(st, f, applyToFlags(Domain::ETSI_APAC, f, 0));
    assert(st.total2g == 13 && st.total5g == 25 && st.dfsCount == 16 && st.disabledCount == 1);
    assert(st.activeCount == 22 && st.passiveCount == 16);

    // rtwcc boot-arg parser.
    char cc[2] = {};
    assert(parseBootArgAlpha2("id", cc) && cc[0] == 'I' && cc[1] == 'D');
    assert(parseBootArgAlpha2("US", cc) && cc[0] == 'U' && cc[1] == 'S');
    assert(parseBootArgAlpha2("mx", cc) && cc[1]=='X');
    assert(!parseBootArgAlpha2("ZZ", cc));
    assert(!parseBootArgAlpha2("X2", cc));
    assert(!parseBootArgAlpha2("ID1", cc));
    assert(!parseBootArgAlpha2("12", cc));
    assert(!parseBootArgAlpha2("", cc));

    puts("PASS: RTW88Regd dynamic domains (ID/US/JP/EU/WW), flag preservation, DFS accounting, rtwcc parser");
    return 0;
}
'''
with tempfile.TemporaryDirectory() as td:
    p = Path(td)
    (p / 'regd_test.cpp').write_text(code)
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-fsanitize=address,undefined',
                    '-Wall', '-Wextra', '-Werror', '-I' + str(root / 'src/kext'),
                    str(p / 'regd_test.cpp'), '-o', str(p / 'regd_test')], check=True)
    subprocess.run([str(p / 'regd_test')], check=True, env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=0'})
