#!/usr/bin/env python3
"""Host ASan/UBSan test for RTW88ChanWidth.hpp (IEEE 802.11 HT40/VHT80 validation)."""
import os, subprocess, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
hdr = root / "src/kext/RTW88ChanWidth.hpp"

cpp = f"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <vector>
#include "{hdr}"

static void addIe(std::vector<uint8_t> &v, uint8_t id, std::vector<uint8_t> body) {{
    v.push_back(id);
    v.push_back((uint8_t)body.size());
    v.insert(v.end(), body.begin(), body.end());
}}

int main() {{
    using namespace RTW88ChanWidth;
    // 1. 5 GHz ch 149 with valid VHT80 (ccfs0=155 -> 5775 MHz)
    std::vector<uint8_t> b80;
    addIe(b80, 61, {{149, 0x05}});     // HT40+ above
    addIe(b80, 192, {{1, 155, 0}});    // VHT80 center 155
    auto r = resolveFromIes(149, 5745, true, true, true, true, b80.data(), b80.size());
    assert(r.widthMHz == 80 && r.centerFreq1 == 5775);

    // 2. All valid 5 GHz 80 MHz blocks
    for (uint8_t c : {{42, 58, 106, 122, 138, 155}}) {{
        for (int off : {{-6, -2, 2, 6}}) {{
            uint16_t ch = (uint16_t)(c + off);
            std::vector<uint8_t> ie;
            addIe(ie, 192, {{1, c, 0}});
            auto x = resolveFromIes(ch, 5000 + 5 * ch, true, true, true, true, ie.data(), ie.size());
            assert(x.widthMHz == 80 && x.centerFreq1 == 5000u + 5u * c);
        }}
    }}

    // 3. ch 165 MUST reject VHT80 ccfs0=155 (off-band!) and HT40
    r = resolveFromIes(165, 5825, true, true, true, true, b80.data(), b80.size());
    assert(r.widthMHz == 20 && r.centerFreq1 == 5825);

    // 4. Malformed ccfs0 (ch 36 claiming center 155, or bogus center 50) -> fallback HT40 or 20
    std::vector<uint8_t> bad;
    addIe(bad, 61, {{36, 0x05}});
    addIe(bad, 192, {{1, 155, 0}});
    r = resolveFromIes(36, 5180, true, true, true, true, bad.data(), bad.size());
    assert(r.widthMHz == 40 && r.centerFreq1 == 5190);

    std::vector<uint8_t> bad2;
    addIe(bad2, 192, {{1, 50, 0}});
    r = resolveFromIes(36, 5180, true, true, true, true, bad2.data(), bad2.size());
    assert(r.widthMHz == 20 && r.centerFreq1 == 5180);

    // 5. Deprecated vhtWidth 2/3 ignored -> fallback to HT40
    std::vector<uint8_t> dep;
    addIe(dep, 61, {{149, 0x05}});
    addIe(dep, 192, {{2, 155, 0}});
    r = resolveFromIes(149, 5745, true, true, true, true, dep.data(), dep.size());
    assert(r.widthMHz == 40 && r.centerFreq1 == 5755);

    // 6. Stale 20 MHz beacon overridden by fresh AssocRsp VHT80
    std::vector<uint8_t> b20;
    addIe(b20, 61, {{149, 0x00}});
    r = resolveFromIes(149, 5745, true, true, true, true, b20.data(), b20.size(), b80.data(), b80.size());
    assert(r.widthMHz == 80 && r.centerFreq1 == 5775);

    // 7. 2.4 GHz HT40 bounds: ch 6 allows above/below; ch 1 rejects below; ch 14 rejects 40; ch 11 rejects above
    std::vector<uint8_t> htAbove, htBelow;
    addIe(htAbove, 61, {{6, 0x05}});
    addIe(htBelow, 61, {{6, 0x07}});
    assert(resolveFromIes(6, 2437, false, true, true, false, htAbove.data(), htAbove.size()).centerFreq1 == 2447);
    assert(resolveFromIes(6, 2437, false, true, true, false, htBelow.data(), htBelow.size()).centerFreq1 == 2427);
    assert(resolveFromIes(1, 2412, false, true, true, false, htBelow.data(), htBelow.size()).widthMHz == 20);
    assert(resolveFromIes(11, 2462, false, true, true, false, htAbove.data(), htAbove.size()).widthMHz == 20);
    assert(resolveFromIes(14, 2484, false, true, true, false, htBelow.data(), htBelow.size()).widthMHz == 20);

    // 8. Truncated IE & !htAllowed (TKIP) safety
    const uint8_t trunc[] = {{192, 5, 1, 155}};
    assert(resolveFromIes(149, 5745, true, true, true, true, trunc, sizeof(trunc)).widthMHz == 20);
    assert(resolveFromIes(149, 5745, true, false, true, true, b80.data(), b80.size()).widthMHz == 20);
    assert(resolveFromIes(149, 5745, true, true, false, false, b80.data(), b80.size()).widthMHz == 20);
    assert(resolveFromIes(149, 5745, true, true, true, true, nullptr, 0, nullptr, 0).widthMHz == 20);

    assert(validHt40(36, true, 1) && validHt40(40, true, 3));
    assert(!validHt40(36, true, 3) && !validHt40(40, true, 1));
    assert(validHt40(157, true, 1) && validHt40(161, true, 3));
    assert(!validHt40(165, true, 1) && !validHt40(165, true, 3));
    puts("PASS: HT40 directions, VHT80 blocks, AssocRsp override and fallback");
    return 0;
}}
"""

with tempfile.TemporaryDirectory() as td:
    src = Path(td) / "t.cpp"
    exe = Path(td) / "t"
    src.write_text(cpp)
    subprocess.check_call([
        os.environ.get("CXX", "c++"), "-std=c++14", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=address,undefined", str(src), "-o", str(exe)
    ])
    subprocess.check_call([str(exe)])
