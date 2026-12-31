/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
 * Association diagnostics adapted from aezrie/AirPort-RTW, 274086527cb8.
 * AirPort-RTW 1.3.2 Beta 2, 2026-12-30: observation only, no recovery path.
 */
#pragma once
#include <stdint.h>

namespace RTW88Watchdog {
constexpr uint64_t GraceMs = 30000;
constexpr uint64_t StallMs = 15000;
constexpr uint64_t SilenceMs = 60000;
constexpr uint64_t NoDeliveryMs = 60000;
constexpr uint64_t IdleMs = 20000;
constexpr uint64_t MaxSampleGapMs = 12000; // Two timer intervals plus scheduling jitter.
constexpr uint32_t MinTx = 8;
constexpr uint32_t RingLow = 96;

enum class Reason : uint8_t { Clear, TxStall, RxSilence, TxNoDelivery };
inline const char *name(Reason reason) {
    switch (reason) {
        case Reason::TxStall: return "tx-stall";
        case Reason::RxSilence: return "rx-silence";
        case Reason::TxNoDelivery: return "tx-no-delivery";
        default: return "none";
    }
}

struct Sample {
    uint64_t nowMs = 0, posted = 0, reclaimed = 0;
    uint32_t link = 0, scan = 0, tx = 0, rx = 0, delivered = 0, available = 0;
    bool eligible = false, stalled = false;
};

struct Evidence {
    Sample prev;
    uint64_t since = 0, lastRx = 0, stallSince = 0;
    uint64_t noDeliverySince = 0, lastTx = 0, sent = 0;
    bool low = false, sawRx = false;
    Reason active = Reason::Clear;

    uint64_t age() const { return prev.nowMs - since; }
    uint64_t stallAge() const { return low ? prev.nowMs - stallSince : 0; }
    uint64_t silenceAge() const { return prev.nowMs - lastRx; }
    uint64_t noDeliveryAge() const { return sent ? prev.nowMs - noDeliverySince : 0; }
};

// Called only by the controller workloop. A change of reason starts a new
// episode. A persistent condition never floods the log or increments every tick.
struct Monitor {
    bool enabled = false;
    Evidence e;
    uint64_t samples = 0, alerts = 0, lastMs = 0;
    Reason last = Reason::Clear;

    void pause() { e = Evidence{}; }
    void setEnabled(bool value) {
        if (value == enabled) return;
        enabled = value;
        pause();
    }
    void reset() {
        pause();
        samples = alerts = lastMs = 0;
        last = Reason::Clear;
    }
    const char *state() const {
        if (!enabled) return "off";
        if (!e.prev.eligible) return "waiting";
        if (e.age() < GraceMs) return "warming-up";
        return e.active == Reason::Clear ? "observing" : name(e.active);
    }
    bool sample(const Sample &s) {
        if (!enabled) return false;
        if (!s.eligible) { pause(); return false; }
        ++samples;
        const Sample &p = e.prev;
        // Unsigned deltas preserve normal 32-bit wrap. A large backwards
        // jump, short reconnect or scan between samples starts a new baseline.
        const uint32_t tx = s.tx - p.tx;
        const uint32_t rx = s.rx - p.rx;
        const uint32_t delivered = s.delivered - p.delivered;
        if (!p.eligible || p.link != s.link || p.scan != s.scan ||
            s.nowMs < p.nowMs || s.nowMs - p.nowMs > MaxSampleGapMs ||
            s.posted < p.posted || s.reclaimed < p.reclaimed ||
            (tx | rx | delivered) >= 0x80000000U) {
            pause();
            e.prev = s;
            e.since = e.lastRx = s.nowMs;
            return false;
        }

        if (rx) e.lastRx = s.nowMs;
        const bool low = s.available < RingLow && (s.stalled || s.posted > s.reclaimed);
        if (low && (!e.low || s.reclaimed != p.reclaimed)) e.stallSince = s.nowMs;
        e.low = low;

        if (delivered || (e.sent && s.nowMs - e.lastTx >= IdleMs)) {
            e.sent = 0;
            e.sawRx = false;
        }
        if (!delivered && tx) {
            if (!e.sent) e.noDeliverySince = s.nowMs;
            e.sent += tx;
            e.lastTx = s.nowMs;
        }
        if (e.sent && rx) e.sawRx = true;
        e.prev = s;

        Reason next = Reason::Clear;
        if (e.age() >= GraceMs) {
            if (e.stallAge() >= StallMs) next = Reason::TxStall;
            else if (e.silenceAge() >= SilenceMs) next = Reason::RxSilence;
            else if (e.noDeliveryAge() >= NoDeliveryMs && e.sent >= MinTx && e.sawRx)
                next = Reason::TxNoDelivery;
        }
        if (next == e.active) return false;
        e.active = next;
        if (next == Reason::Clear) return false;
        ++alerts;
        last = next;
        lastMs = s.nowMs;
        return true;
    }
};
}
