/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#include <IOKit/80211/IO80211Controller.h>
#include <IOKit/80211/IO80211VirtualInterface.h>
#include <IOKit/80211/apple80211_ioctl.h>

#include "RTW88AWDLManager.hpp"
#include "RTW88IEEE80211.hpp"
#include <kern/clock.h>
#include <libkern/OSByteOrder.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/task.h>
#include "RTW88AWDLLegacy.hpp"
#include <mach/mach_time.h>

namespace {
constexpr char kPendingAppleSync[] = "AirPortRTWPendingSyncRequest";
constexpr uint64_t kAWDLPeerLifetimeUS = 5000000ULL;
static_assert(sizeof(apple80211_awdl_sync_channel_sequence) == 400);
constexpr uint64_t kAirDropReceiverIntentLifetimeUS = 60000000ULL;
template <typename R> struct AWDLResult {
    R value{};
    template <typename F> void call(F &f) { value = f(); }
    R get() { return value; }
};
template <> struct AWDLResult<void> {
    template <typename F> void call(F &f) { f(); }
    void get() {}
};
// IOWorkLoop's gate is recursive. runAction also handles callers outside the
// workloop without reaching into protected APIs or introducing a second lock.
template <typename R, typename F>
R awdlGated(IOWorkLoop *loop, OSObject *owner, F fn)
{
    if (!loop) return fn();
    struct Task { F function; AWDLResult<R> result; } task{fn, {}};
    loop->runAction([](OSObject *, void *arg, void *, void *, void *) -> IOReturn {
        auto *task = static_cast<Task *>(arg);
        task->result.call(task->function);
        return kIOReturnSuccess;
    }, owner, &task);
    return task.result.get();
}
}

RTW88AWDLManager::~RTW88AWDLManager()
{
    reset();
}

bool RTW88AWDLManager::init(RTW88IEEE80211 *backend, IOWorkLoop *workLoop,
                              IOService *owner, IOTimerEventSource::Action action)
{
    if (!backend || !workLoop || !owner || !action)
        return false;
    _backend = backend;
    _workLoop = workLoop;
    _owner = owner;
    _timer = IOTimerEventSource::timerEventSource(owner, action);
    _txBuffer = (uint8_t *)IOMalloc(RTW88AWDL::MaxFrame);
    if (!_timer || !_txBuffer) return false;
    if (_workLoop->addEventSource(_timer) != kIOReturnSuccess) return false;
    _timerAttached = true;
    _syncEnabled = true;
    _appleSyncRequested = false;
    _p2pEnabled = false;
    _electionMetric = 0;
    _electionId = 0;
    _masterChannel = 0;
    _secondaryMasterChannel = 0;
    _presenceMode = 0;
    _syncState = 0;
    _actionFrameTxMode = 0;
    _minRate = 0;
    _deviceCapabilities = 0;
    memcpy(_bssid, RTW88AWDL::BSSID, sizeof(_bssid));
    _peerRegistrations = 0;
    _airDropRegistrations = 0;
    _peerTrafficRegistrationEvents = 0;
    _airDropRegistrationEvents = 0;
    _receiverStateEntries = 0;
    _peerTrafficLastNameLength = 0;
    _receiverMdnsActivations = 0;
    _receiverMdnsExpirations = 0;
    _receiverLastMdnsUS = 0;
    _receiverStateSource = 0;
    _receiverIntent = false;
    publishStats();
    return true;
}

void RTW88AWDLManager::scheduleDiscovery()
{
    // Discovery requests cannot reopen a suspended radio. Explicit power-on
    // or VIF enable resumes the manager after hardware initialization.
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
        if (!powerSuspended() && _backend && _backend->isPowered() &&
            _timer && _timerAttached) _timer->setTimeoutMS(25);
    });
}

void RTW88AWDLManager::suspendForPowerTransition()
{
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
        const bool alreadySuspended = __atomic_exchange_n(&_powerSuspended, true, __ATOMIC_ACQ_REL);
        if (_timer) _timer->cancelTimeout();
        if (alreadySuspended) return;
        endEventSession(true);
        ++_powerSuspends;
        if (_backend && _backend->isPowered())
            _backend->restoreSTAChannelAfterAWDL();
        flushData();
        flushActions();
        _nextActionUS = _nextPSFUS = 0;
        _lastMIFEAW = 0;
        _lastMIFEAWValid = false;
        _nextSocialSweepUS = 0;
        publishStats();
    });
}

void RTW88AWDLManager::resumeAfterPowerTransition()
{
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
        if (!_backend || !_backend->isPowered() || !powerSuspended()) return;
        __atomic_store_n(&_powerSuspended, false, __ATOMIC_RELEASE);
        ++_powerResumes;
        if (!_syncEnabled) { publishStats(); return; }
        const uint64_t now = nowUS();
        if (!_airTemplate) _fallbackDeadlineUS = now + 1500000ULL;
        _nextActionUS = _nextPSFUS = 0;
        _lastMIFEAW = 0;
        _lastMIFEAWValid = false;
        _nextSocialSweepUS = 0;
        publishStats();
        arm(_airTemplate ? 1 : 25);
    });
}

void RTW88AWDLManager::reset()
{
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
    __atomic_store_n(&_powerSuspended, true, __ATOMIC_RELEASE);
    /* Never release the backend while AWDL still owns the single PHY.  The
     * STA must be back on its AP channel before the AWDL manager disappears. */
    if (_backend) _backend->restoreSTAChannelAfterAWDL();
    if (_timer) {
        _timer->cancelTimeout();
        if (_timerAttached && _workLoop) _workLoop->removeEventSource(_timer);
        _timer->release(); _timer = nullptr; _timerAttached = false;
    }
    flushData();
    flushActions();
    if (_airTemplate) { IOFree(_airTemplate, _airTemplateLength); _airTemplate = nullptr; }
    _airTemplateLength = 0;
    _nativeSchedule = false; _masterSeenUS = 0;
    _appleControlMask = 0; _lastAppleControlUS = 0; _vifEnabledUS = 0; _fallbackDeadlineUS = 0;
    _nextActionUS = _nextPSFUS = 0; _lastMIFEAW = 0; _lastMIFEAWValid = false;
    _nextSocialSweepUS = 0; _socialSweeps = 0; _discoverySocialIndex = 0; _discoveryChannel = 6;
    _observedMasterChannel = 0; _nextAWChannel = 0; _masterChannelRaw = 0;
    _lastActionRxUS = 0; _mifRx = 0; _versionRx = 0;
    _electionMismatchTolerated = 0; _sameChannelWindows = 0; _offChannelWindows = 0;
    _trailingPaddingAccepted = 0; _peerRefreshes = 0; _peerExpires = 0; _peerServiceRefreshes = 0;
    _retuneAttempts = 0; _retuneSuccess = 0; _retuneNotReady = 0; _sameChannelFastPath = 0;
    _retuneUnsupported = 0; _retuneBusy = 0; _retuneOther = 0; _noChannelWindows = 0;
    _peerScheduleWindows = 0; _peerScheduleSameChannel = 0; _peerScheduleOffChannel = 0;
    _nativeBootstrapWindows = 0; _busyState = 0;
    _peerNextAWFallbackWindows = 0; _peerSequenceHomeMatches = 0;
    _peerSequenceZeroSlots = 0; _peerSequenceNonzeroSlots = 0;
    _peerSequenceEncoding = 0; _peerSequenceStride = 0; _peerScheduleNextAW = 0;
    _windowTargetChannel = 0; _radioChannelBefore = 0; _radioChannelAfter = 0;
    _mifPeersObserved = 0; _versionPeersObserved = 0;
    _serviceResponseRx = 0; _serviceParamsRx = 0; _dataPathStateRx = 0; _arpaRx = 0; _bloomRx = 0;
    _rxTlvMask = 0; _rxMifLength = 0; _rxServiceResponseLength = 0; _rxServiceParamsLength = 0;
    _rxDataPathStateLength = 0; _rxArpaLength = 0; _rxBloomLength = 0;
    _rxServiceValueLength = 0; _rxServiceFragmentOffset = 0;
    _rxDataPathFlags = 0; _rxDataPathSocialChannels = 0; _rxDataPathExtFlags = 0;
    _rxDataPathInfraChannel = 0; _rxDataPathUmi = 0; _rxDataPathUnicastOptionsLength = 0;
    bzero(_rxDataPathInfraBSSID, sizeof(_rxDataPathInfraBSSID));
    bzero(_rxDataPathInfraAddress, sizeof(_rxDataPathInfraAddress));
    bzero(_rxDataPathAWDLAddress, sizeof(_rxDataPathAWDLAddress));
    _rxDataPathLayoutValid = false;
    _rxServiceUpdateIndex = 0; _rxServiceBitmask = 0;
    _rxServiceKeyLength = 0; _rxServiceDnsType = 0; _rxServiceResponseCount = 0;
    _rxServicePtrCount = 0; _rxServiceTxtCount = 0; _rxServiceSrvCount = 0; _rxServiceOtherCount = 0;
    _rxArpaFlags = 0; _rxArpaNameLength = 0;
    bzero(_localAirDropServiceId, sizeof(_localAirDropServiceId));
    _localAirDropServiceIdLength = 0; _localAirDropServiceCaptures = 0; _nativeServiceResponseTx = 0;
    _dataEnqueueSuccess = 0; _dataEnqueueFailure = 0; _dataQueueHighWater = 0;
    _dataTxAttempts = 0; _dataTxFailures = 0; _dataWindowDeferred = 0;
    _dataPeerDeferred = 0; _dataRadioDeferred = 0; _dataExpired = 0;
    _dataMulticastQueued = 0; _dataUnicastQueued = 0;
    if (_txBuffer) { IOFree(_txBuffer, RTW88AWDL::MaxFrame); _txBuffer = nullptr; }
    _owner = nullptr;
    bzero(_peers, sizeof(_peers));
    _awdlInterface = nullptr;
    _p2pInterface = nullptr;
    _backend = nullptr;
    _workLoop = nullptr;
    _syncEnabled = true;
    _appleSyncRequested = false;
    _p2pEnabled = false;
    _electionMetric = 0;
    _electionId = 0;
    _masterChannel = 0;
    _secondaryMasterChannel = 0;
    _presenceMode = 0;
    _syncState = 0;
    _actionFrameTxMode = 0;
    _minRate = 0;
    _deviceCapabilities = 0;
    memcpy(_bssid, RTW88AWDL::BSSID, sizeof(_bssid));
    _peerRegistrations = 0;
    bzero(_syncChannelSequence, sizeof(_syncChannelSequence));
    _syncChannelSequenceLength = 0;
    _availabilityWindowLength = 0;
    _availabilityWindowPeriod = 0;
    _extensionLength = 0;
    _synchronizationFramePeriod = 0;
    _syncParamsValid = false;
    if (_syncTemplate) {
        IOFree(_syncTemplate, _syncTemplateLength);
        _syncTemplate = nullptr;
        _syncTemplateLength = 0;
    }
    });
}

void RTW88AWDLManager::setVirtualInterface(UInt role, IO80211VirtualInterface *interface)
{
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
    if (role == APPLE80211_VIF_AWDL) {
        if (_awdlInterface != interface && interface) {
            if (_awdlInterface) endEventSession(false);
            // SET 117 can arrive synchronously while IO80211 attaches this VIF.
            auto *pending = interface->getProperty(kPendingAppleSync);
            _appleSyncRequested = pending == kOSBooleanTrue;
            _syncEnabled = pending != kOSBooleanFalse;
            if (pending) interface->removeProperty(kPendingAppleSync);
        }
        _awdlInterface = interface;
        const uint64_t now = nowUS();
        _vifEnabledUS = now;
        _fallbackDeadlineUS = now + 1500000ULL;
        _appleControlMask |= kAppleCtlVIF;
        _lastAppleControlUS = now;
        /* The reference IO80211 driver's useful lesson is lifecycle/control ownership: give
         * IO80211 a grace period to provide its AWDL template/sequence before
         * falling back to our OpenAWDL-derived bootstrap. */
        publishStats();
        arm(_airTemplate ? 1 : 25);
    }
    else if (role >= APPLE80211_VIF_P2P_DEVICE && role <= APPLE80211_VIF_P2P_GO)
        _p2pInterface = interface;
    });
}

void RTW88AWDLManager::clearVirtualInterface(IO80211VirtualInterface *interface)
{
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
    if (interface && _awdlInterface == interface) {
        endEventSession(false);
        _syncChannelSequenceLength = 0;
        _appleSyncRequested = false;
        if (_backend) _backend->restoreSTAChannelAfterAWDL();
        _awdlInterface = nullptr;
        if (_timer) _timer->cancelTimeout();
        flushData();
        flushActions();
        _fallbackDeadlineUS = 0;
        publishStats();
    }
    if (_p2pInterface == interface)
        _p2pInterface = nullptr;
    });
}

void RTW88AWDLManager::noteAppleControl(uint32_t bit)
{
    awdlGated<void>(_workLoop, _owner, [&]() -> void {
        _appleControlMask |= bit;
        _lastAppleControlUS = nowUS();
        publishStats();
        arm(1);
    });
}

IOReturn RTW88AWDLManager::setSyncChannelSequence(const void *data, uint32_t length)
{
    return awdlGated<IOReturn>(_workLoop, _owner, [&]() -> IOReturn {
        if (!data || length == 0 || length > sizeof(_syncChannelSequence))
            return kIOReturnBadArgument;
        bzero(_syncChannelSequence, sizeof(_syncChannelSequence));
        memcpy(_syncChannelSequence, data, length);
        _syncChannelSequenceLength = length;
        _appleControlMask |= kAppleCtlChannelSequence;
        _lastAppleControlUS = nowUS();

        /* Ventura exposes fill_channel explicitly, while the packed seq flags
         * remain private/ambiguous in the pinned SDK. Preserve the entire ABI
         * blob for GET and use only the documented concrete hint; the radio is
         * never retuned from this IOCTL path. The AWDL scheduler owns retunes. */
        /* apple80211_awdl_sync_channel_sequence has fill_channel at byte 9
         * in the Ventura ABI (after version/pad/length/encoding/step/dup).
         * Read only that stable scalar and keep the sequence flags opaque. */
        if (length >= 10) {
            const uint8_t fillChannel = static_cast<const uint8_t *>(data)[9];
            /* In the AWDL channel-sequence format all-ones is a fill sentinel
             * (OpenAWDL uses 0xffff: repeat current channel). Ventura exposes
             * an 8-bit fill_channel in this private IOCTL ABI, so 0xff must
             * never escape as "AirDrop Channel 255". */
            if (isConcreteChannel(fillChannel)) {
                _masterChannel = fillChannel;
                if (_nativeSchedule) {
                    memset(_action.sequence.channel, fillChannel, sizeof(_action.sequence.channel));
                    _discoveryChannel = fillChannel;
                    _nextSocialSweepUS = 0;
                }
            }
        }
        publishStats();
        arm(1);
        return kIOReturnSuccess;
    });
}

void RTW88AWDLManager::setSyncParams(uint32_t awLen, uint32_t awPeriod,
                                      uint32_t extLen, uint32_t syncPeriod)
{
    awdlGated<void>(_workLoop, _owner, [&]() -> void {
        _availabilityWindowLength = awLen;
        _availabilityWindowPeriod = awPeriod;
        _extensionLength = extLen;
        _synchronizationFramePeriod = syncPeriod;
        _syncParamsValid = true;
        _appleControlMask |= kAppleCtlSyncParams;
        _lastAppleControlUS = nowUS();
        /* Do not reinterpret private units into OpenAWDL timing. The exact
         * values are retained for IO80211; the validated frame template is
         * authoritative for over-air timing. */
        publishStats();
        arm(1);
    });
}

void RTW88AWDLManager::setBSSID(const uint8_t *bssid)
{
    if (bssid) memcpy(_bssid, bssid, sizeof(_bssid));
}

void RTW88AWDLManager::getBSSID(uint8_t *bssid) const
{
    if (bssid) memcpy(bssid, _bssid, sizeof(_bssid));
}

void RTW88AWDLManager::setMasterChannel(uint32_t v)
{
    awdlGated<void>(_workLoop, _owner, [&]() -> void {
        _masterChannelRaw = v;
        /* 0xff is a private-ABI sentinel, not IEEE channel 255. Keep the last
         * concrete channel (or peer-observed fallback) rather than poisoning
         * System Information and the scheduler with the sentinel. */
        if (!isConcreteChannel(v)) {
            publishStats();
            return;
        }
        _masterChannel = v;
        /* OpenAWDL uses a static social-channel sequence when it owns the
         * schedule.  Our native fallback does the same, but prefer the
         * concrete social-channel hint supplied by IO80211 instead of
         * permanently assuming channel 6. */
        if (_nativeSchedule && (v == 6 || v == 44 || v == 149)) {
            memset(_action.sequence.channel, (uint8_t)v,
                   sizeof(_action.sequence.channel));
            _discoveryChannel = (uint8_t)v;
            _discoverySocialIndex = v == 6 ? 0 : v == 44 ? 1 : 2;
            _nextSocialSweepUS = 0;
            _lastMIFEAWValid = false;
            _nextPSFUS = 0;
            publishStats();
            arm(1);
        }
    });
}

IOReturn RTW88AWDLManager::setSyncFrameTemplate(const void *payload, uint32_t length, bool fromIO80211)
{
    return awdlGated<IOReturn>(_workLoop, _owner, [&]() -> IOReturn {
    if (_legacyEvents && fromIO80211 &&
        RTW88AWDL::validServiceTemplate(static_cast<const uint8_t *>(payload),length)) {
        memcpy(_syncTLVs,payload,length);
        _syncTLVLength = length;
        _fallbackDeadlineUS = nowUS();
        arm(1);
        return kIOReturnSuccess;
    }
    RTW88AWDL::Action parsed;
    if (!RTW88AWDL::parseAction((const uint8_t *)payload, length, parsed)) {
        if (_owner) _owner->setProperty("AWDL_TEMPLATE_REJECTED_LENGTH", (uint64_t)length, 32);
        return kIOReturnBadArgument;
    }
    const uint32_t prefix = parsed.actionOffset ? 0 : 24;
    if (length + prefix > RTW88AWDL::MaxFrame) return kIOReturnNoSpace;
    if (!RTW88AWDL::unicast(_localAddress)) return kIOReturnNotReady;
    uint8_t *raw = (uint8_t *)IOMalloc(length);
    uint8_t *air = (uint8_t *)IOMalloc(length + prefix);
    if (!raw || !air) {
        if (raw) IOFree(raw, length);
        if (air) IOFree(air, length + prefix);
        return kIOReturnNoMemory;
    }
    memcpy(raw, payload, length);
    if (prefix) {
        bzero(air, 24); air[0] = 0xd0;
        memset(air + 4, 0xff, 6);
        memcpy(air + 16, RTW88AWDL::BSSID, 6);
    }
    memcpy(air + prefix, payload, length);
    memcpy(air + 10, _localAddress, 6);
    RTW88AWDL::Action normalized;
    RTW88AWDL::Clock clock;
    if (!RTW88AWDL::parseAction(air, length + prefix, normalized) ||
        !clock.set(normalized, nowUS())) {
        IOFree(raw, length); IOFree(air, length + prefix);
        return kIOReturnBadArgument;
    }
    if (_syncTemplate) IOFree(_syncTemplate, _syncTemplateLength);
    if (_airTemplate) IOFree(_airTemplate, _airTemplateLength);
    _syncTemplate = raw; _syncTemplateLength = length;
    if (fromIO80211) _syncTLVLength = 0;
    _airTemplate = air; _airTemplateLength = length + prefix;
    _action = normalized; _clock = clock; _nextActionUS = 0; _nextPSFUS = 0;
    _lastMIFEAW = 0; _lastMIFEAWValid = false;
    _nativeSchedule = !fromIO80211; _masterSeenUS = 0;
    _fallbackDeadlineUS = 0;
    if (fromIO80211) {
        _appleControlMask |= kAppleCtlTemplate;
        _lastAppleControlUS = nowUS();
        _nextSocialSweepUS = 0;
    }
    if (_owner) _owner->setProperty("AWDL_TEMPLATE_READY", kOSBooleanTrue);
    publishStats();
    arm(1);
    return kIOReturnSuccess;
    });
}

IOReturn RTW88AWDLManager::copySyncFrameTemplate(void *payload, uint32_t *length) const
{
    return awdlGated<IOReturn>(_workLoop, _owner, [&]() -> IOReturn {
    if (!payload || !length)
        return kIOReturnBadArgument;
    if (_syncTLVLength) {
        uint32_t cap=*length;
        *length=_syncTLVLength;
        if (cap < *length) return kIOReturnNoSpace;
        memcpy(payload,_syncTLVs,*length);
        return kIOReturnSuccess;
    }
    if (!_syncTemplate || !_syncTemplateLength)
        return kIOReturnNotReady;

    /* Treat *length as the caller-provided capacity.  The old code copied the
     * whole saved template unconditionally, which could overflow an IO80211
     * buffer if a smaller payload was supplied on GET. */
    const uint32_t capacity = *length;
    *length = _syncTemplateLength;
    if (capacity < _syncTemplateLength)
        return kIOReturnNoSpace;

    memcpy(payload, _syncTemplate, _syncTemplateLength);
    return kIOReturnSuccess;
    });
}

static bool rtw88AsciiContains(const char *s, uint32_t n, const char *needle)
{
    if (!s || !needle) return false;
    const uint32_t m = (uint32_t)strlen(needle);
    if (!m || m > n) return false;
    for (uint32_t i = 0; i + m <= n; ++i) {
        bool match = true;
        for (uint32_t j = 0; j < m; ++j) {
            char a=s[i+j], b=needle[j];
            if (a>='A' && a<='Z') a=(char)(a-'A'+'a');
            if (b>='A' && b<='Z') b=(char)(b-'A'+'a');
            if (a!=b) { match=false; break; }
        }
        if (match) return true;
    }
    return false;
}

static bool rtw88IsHex12(const char *s, uint32_t n)
{
    if (!s || n < 12) return false;
    for (uint32_t i=0;i<12;++i) {
        const char c=s[i];
        if (!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))
            return false;
    }
    return true;
}

void RTW88AWDLManager::refreshReceiverIntent(uint64_t now)
{
    const bool mdnsFresh = _receiverLastMdnsUS && now >= _receiverLastMdnsUS &&
        now - _receiverLastMdnsUS <= kAirDropReceiverIntentLifetimeUS;
    const bool active = _airDropRegistrations != 0 || mdnsFresh;

    if (_receiverIntent && !active) {
        ++_receiverMdnsExpirations;
    }

    _receiverIntent = active;
    _receiverStateSource = _airDropRegistrations ? 1 : (mdnsFresh ? 2 : 0);
}

void RTW88AWDLManager::notePeerTrafficRegistration(bool active, const char *name, uint32_t nameLength)
{
    awdlGated<void>(_workLoop, _owner, [&]() -> void {
        const uint64_t now = nowUS();
        refreshReceiverIntent(now);
        ++_peerTrafficRegistrationEvents;
        _peerTrafficLastNameLength = nameLength;

        const bool airDrop = name && nameLength &&
            (rtw88AsciiContains(name,nameLength,"_airdrop") ||
             rtw88AsciiContains(name,nameLength,"airdrop"));

        if (active) {
            ++_peerRegistrations;
            if (airDrop) {
                if (!_receiverIntent) ++_receiverStateEntries;
                ++_airDropRegistrations;
                ++_airDropRegistrationEvents;
                _receiverIntent = true;
                _receiverStateSource = 1;

                /* Some IO80211 builds register the concrete AirDrop instance
                 * name here before mDNS has emitted it on awdl0. If the name
                 * starts with Apple's 12-hex service ID, reuse that exact host
                 * identity for native MIF Service Response generation. */
                if (nameLength >= 12 && rtw88IsHex12(name,nameLength)) {
                    memcpy(_localAirDropServiceId,name,12);
                    _localAirDropServiceIdLength=12;
                    ++_localAirDropServiceCaptures;
                }
            }
        } else {
            if (_peerRegistrations) --_peerRegistrations;
            if (airDrop && _airDropRegistrations) --_airDropRegistrations;
            refreshReceiverIntent(now);
        }

        publishStats();
        arm(1);
    });
}

uint64_t RTW88AWDLManager::nowUS()
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000;
}

void RTW88AWDLManager::arm(uint32_t milliseconds)
{
    if (!powerSuspended() && _backend && _backend->isPowered() &&
        _timer && _syncEnabled && _awdlInterface)
        _timer->setTimeoutMS(milliseconds);
}

bool RTW88AWDLManager::reportedSyncEnabled(IO80211VirtualInterface *interface)
{
    return awdlGated<bool>(_workLoop, _owner, [&]() -> bool {
        if (powerSuspended() || !_backend || !_backend->isPowered()) return false;
        if (_awdlInterface)
            return (!interface || interface == _awdlInterface) && _syncEnabled;
        return interface && interface->getProperty(kPendingAppleSync) != kOSBooleanFalse;
    });
}

IOReturn RTW88AWDLManager::setSyncEnabled(IO80211VirtualInterface *interface, bool enabled)
{
    return awdlGated<IOReturn>(_workLoop, _owner, [&]() -> IOReturn {
        if (!interface || (_awdlInterface && _awdlInterface != interface))
            return kIOReturnNotReady;
        if (!_awdlInterface) {
            // Keep early requests on their issuing VIF until a successful bind.
            return interface->setProperty(kPendingAppleSync, enabled ? kOSBooleanTrue : kOSBooleanFalse)
                ? kIOReturnSuccess : kIOReturnNoMemory;
        }
        _appleSyncRequested = enabled;
        _syncEnabled = enabled;
        if (!enabled) endEventSession(true);
        publishStats();
        if (!enabled) {
            if (_backend) _backend->restoreSTAChannelAfterAWDL();
            if (_timer) _timer->cancelTimeout();
            flushData();
            flushActions();
        } else {
            const uint64_t now = nowUS();
            if (!_airTemplate) _fallbackDeadlineUS = now + 1500000ULL;
            _nextActionUS = _nextPSFUS = 0;
            _lastMIFEAW = 0; _lastMIFEAWValid = false;
            arm(_airTemplate ? 1 : 25);
        }
        return kIOReturnSuccess;
    });
}

uint32_t RTW88AWDLManager::reportedChannel() const
{
    const uint64_t now = nowUS();
    const bool freshValidPeer = _lastValidPeerUS && now >= _lastValidPeerUS &&
                                now - _lastValidPeerUS <= kAWDLPeerLifetimeUS;
    /* APPLE80211_IOC_CHANNEL describes the VIF's current/next operating
     * channel, not the election master's social channel. Once a fully valid
     * peer is flowing, prefer its advertised next AW channel. */
    if (freshValidPeer && isConcreteChannel(_nextAWChannel))
        return _nextAWChannel;
    if (isConcreteChannel(_observedMasterChannel))
        return _observedMasterChannel;
    if (isConcreteChannel(_masterChannel))
        return _masterChannel;
    if (isConcreteChannel(_discoveryChannel))
        return _discoveryChannel;
    return 6;
}

uint32_t RTW88AWDLManager::reportedMasterChannel() const
{
    if (isConcreteChannel(_masterChannel)) return _masterChannel;
    if (isConcreteChannel(_observedMasterChannel)) return _observedMasterChannel;
    if (isConcreteChannel(_discoveryChannel)) return _discoveryChannel;
    return 6;
}

const char *RTW88AWDLManager::reportedChannelSource() const
{
    const uint64_t now = nowUS();
    const bool freshValidPeer = _lastValidPeerUS && now >= _lastValidPeerUS &&
                                now - _lastValidPeerUS <= kAWDLPeerLifetimeUS;
    if (freshValidPeer && isConcreteChannel(_nextAWChannel)) return "next-aw";
    if (isConcreteChannel(_observedMasterChannel)) return "observed-master";
    if (isConcreteChannel(_masterChannel)) return "master-hint";
    if (isConcreteChannel(_discoveryChannel)) return "discovery";
    return "fallback-6";
}

void RTW88AWDLManager::setLocalAddress(const uint8_t *mac)
{
    return awdlGated<void>(_workLoop, _owner, [&]() -> void {
    if (!mac || !RTW88AWDL::unicast(mac)) return;
    memcpy(_localAddress, mac, 6);
    if (_backend) _backend->setAWDLAddress(mac);
    if (_airTemplate) memcpy(_airTemplate + 10, mac, 6);
    if (_nativeSchedule) {
        memcpy(_action.master,mac,6);memcpy(_action.syncAddress,mac,6);
        _action.height=0;_action.masterCounter=0;_action.masterMetric=60;_masterSeenUS=0;
    }
    if (!_airTemplate && _awdlInterface) {
        const uint64_t now = nowUS();
        if (!_fallbackDeadlineUS) _fallbackDeadlineUS = now + 1500000ULL;
        arm(25);
    }
    });
}

void RTW88AWDLManager::bootstrapNative()
{
    if (_airTemplate || !_awdlInterface || !_syncEnabled || !RTW88AWDL::unicast(_localAddress)) return;
    RTW88AWDL::Action initial;
    initial.awPeriod=16;initial.afPeriod=110;initial.commonLength=16;initial.presence=4;
    initial.sequence.count=16;initial.sequence.stride=4;
    const uint8_t social = (_masterChannel == 6 || _masterChannel == 44 || _masterChannel == 149)
        ? (uint8_t)_masterChannel : 6;
    memset(initial.sequence.channel,social,sizeof(initial.sequence.channel));
    _discoveryChannel = social;
    _discoverySocialIndex = social == 6 ? 0 : social == 44 ? 1 : 2;
    _nextSocialSweepUS = 0;
    memcpy(initial.master,_localAddress,6);memcpy(initial.syncAddress,_localAddress,6);
    initial.masterMetric=60;
    uint8_t frame[RTW88AWDL::NativeFrameSize];
    const size_t length=RTW88AWDL::buildNativeAction(frame,sizeof(frame),_localAddress,initial,0,nullptr,0);
    if (length && setSyncFrameTemplate(frame,(uint32_t)length,false)==kIOReturnSuccess) {
        _nextPSFUS=0; _lastMIFEAW=0; _lastMIFEAWValid=false;
        publishStats();
    }
}

void RTW88AWDLManager::noteDataRX(uint32_t result)
{
    awdlGated<void>(_workLoop,_owner,[&]() -> void {
        ++_dataRx;_lastDataRxResult=result;
    });
}

void RTW88AWDLManager::noteLocalAirDropServiceId(const uint8_t *serviceId, uint8_t length)
{
    if (!serviceId || length != sizeof(_localAirDropServiceId))
        return;
    awdlGated<void>(_workLoop, _owner, [&]() -> void {
        const uint64_t now = nowUS();
        refreshReceiverIntent(now);
        bool same = _localAirDropServiceIdLength == length &&
                    !memcmp(_localAirDropServiceId, serviceId, length);
        if (!same) {
            memcpy(_localAirDropServiceId, serviceId, length);
            _localAirDropServiceIdLength = length;
        }

        /* On Ventura sharingd emits the local _airdrop._tcp instance on awdl0
         * without issuing APPLE80211_IOC_AWDL_PEER_TRAFFIC_REGISTRATION.
         * Treat that concrete local service advertisement as receiver intent.
         * The intent is leased so merely opening AirDrop once cannot leave the
         * station permanently advertised as a receiver. */
        if (!_receiverIntent) {
            ++_receiverStateEntries;
            ++_receiverMdnsActivations;
        }
        _receiverLastMdnsUS = now;
        _receiverIntent = true;
        if (!_airDropRegistrations)
            _receiverStateSource = 2;

        ++_localAirDropServiceCaptures;
        publishStats();
        arm(1);
    });
}

void RTW88AWDLManager::flushActions()
{
    for (auto &entry : _pendingActions) {
        if (entry.packet) { mbuf_freem(entry.packet); ++_appleActionDropped; }
        entry.packet = nullptr; entry.queuedUS = 0;
    }
    _actionQueueHead = _actionQueueCount = 0;
}

bool RTW88AWDLManager::enqueueActionFrame(mbuf_t m)
{
    return awdlGated<bool>(_workLoop, _owner, [&]() -> bool {
        if (!m) return false;
        const size_t len = mbuf_pkthdr_len(m);
        uint8_t fc[2] = {};
        const bool management = len >= 24 && len <= RTW88AWDL::MaxFrame &&
            mbuf_copydata(m, 0, sizeof(fc), fc) == 0 && ((fc[0] & 0x0c) == 0);
        if (powerSuspended() || !_backend || !_backend->isPowered() ||
            !_syncEnabled || !_awdlInterface || !management || _actionQueueCount == 32) {
            mbuf_freem(m); ++_appleActionDropped;
            publishStats();
            return false;
        }

        /* Some Ventura paths deliver the concrete Apple AWDL action through
         * BPF instead of (or before) AWDL_SYNC_FRAME_TEMPLATE. If it parses as
         * an AWDL action, adopt it as the authoritative Apple template so its
         * own channel sequence/timing drives the Realtek timeslicer. */
        if (!_airTemplate && _txBuffer &&
            mbuf_copydata(m, 0, len, _txBuffer) == 0) {
            RTW88AWDL::Action appleAction;
            if (RTW88AWDL::parseAction(_txBuffer, (uint32_t)len, appleAction) &&
                setSyncFrameTemplate(_txBuffer, (uint32_t)len, true) == kIOReturnSuccess)
                ++_bpfTemplateAdoptions;
        }

        const uint64_t queuedAt = nowUS();
        if (!_airTemplate && (!_fallbackDeadlineUS || _fallbackDeadlineUS > queuedAt + 100000ULL))
            _fallbackDeadlineUS = queuedAt + 100000ULL;
        PendingAction &entry = _pendingActions[(_actionQueueHead + _actionQueueCount) % 32];
        entry.packet = m; entry.queuedUS = queuedAt;
        ++_actionQueueCount; ++_appleActionQueued;
        arm(1);
        return true;
    });
}

void RTW88AWDLManager::drainActions(uint64_t now)
{
    unsigned budget = 8;
    while (_actionQueueCount && budget--) {
        PendingAction entry = _pendingActions[_actionQueueHead];
        _pendingActions[_actionQueueHead] = {};
        _actionQueueHead = uint8_t((_actionQueueHead + 1) % 32);
        --_actionQueueCount;
        const size_t len = entry.packet ? mbuf_pkthdr_len(entry.packet) : 0;
        const bool stale = !entry.packet || now < entry.queuedUS || now - entry.queuedUS > 750000ULL;
        if (stale || len < 24 || len > RTW88AWDL::MaxFrame ||
            mbuf_copydata(entry.packet, 0, len, _txBuffer) != 0) {
            if (entry.packet) mbuf_freem(entry.packet);
            ++_appleActionDropped;
            continue;
        }
        /* BPF can enqueue an Apple-generated AWDL action several hundred
         * milliseconds before the single PHY gets an AWDL window. Its timing
         * fields are then stale. When IO80211 owns the schedule, re-stamp only
         * those parsed actions that match the authoritative Apple schedule;
         * never reinterpret them using the native fallback schedule. */
        if (!_nativeSchedule) {
            RTW88AWDL::Action queuedAction;
            if (RTW88AWDL::parseAction(_txBuffer, len, queuedAction) &&
                queuedAction.actionOffset == 24 &&
                queuedAction.awPeriod == _action.awPeriod &&
                queuedAction.presence == _action.presence) {
                const auto sendWindow = RTW88AWDL::window(_clock, _action.sequence, now);
                if (sendWindow.channel) {
                    RTW88AWDL::stamp(_txBuffer, queuedAction, sendWindow, now, _actionSequence++);
                    ++_appleActionRestamped;
                }
            }
        }
        if (_backend->txRawManagementFrame(_txBuffer, (uint32_t)len)) {
            ++_appleActionTx; ++_actionTx;
        } else {
            ++_appleActionDropped;
        }
        mbuf_freem(entry.packet);
    }
}

void RTW88AWDLManager::flushData()
{
    for (auto &entry : _pending) {
        if (entry.packet) { mbuf_freem(entry.packet); ++_dataDropped; }
        entry.packet = nullptr; entry.queuedUS = 0;
    }
    _queueHead = _queueCount = 0;
}

unsigned RTW88AWDLManager::availableTxSlots()
{
    return awdlGated<unsigned>(_workLoop, _owner, [&]() -> unsigned {
        return _syncEnabled && _awdlInterface && !powerSuspended()
            ? sizeof(_pending) / sizeof(_pending[0]) - _queueCount : 0;
    });
}

bool RTW88AWDLManager::enqueueData(mbuf_t m)
{
    return awdlGated<bool>(_workLoop, _owner, [&]() -> bool {
    if (!m) return false;
    const size_t len = mbuf_pkthdr_len(m);
    if (powerSuspended() || !_backend || !_backend->isPowered() ||
        !_syncEnabled || !_awdlInterface || _queueCount == 128 ||
        len < 14 || len > 4096) {
        mbuf_freem(m);
        ++_dataDropped;
        ++_dataEnqueueFailure;
        publishStats();
        return false;
    }

    uint8_t dst = 0;
    if (mbuf_copydata(m, 0, 1, &dst) == 0) {
        if (dst & 1) ++_dataMulticastQueued;
        else ++_dataUnicastQueued;
    }

    Pending &entry = _pending[(_queueHead + _queueCount) % 128];
    entry.packet = m; entry.queuedUS = nowUS();
    ++_queueCount;
    ++_dataEnqueueSuccess;
    if (_queueCount > _dataQueueHighWater) _dataQueueHighWater = _queueCount;
    arm(1);
    publishStats();
    return true;
    });
}

bool RTW88AWDLManager::observeAction(const uint8_t *frame, uint32_t length, int8_t rssi, bool *presenceDue)
{
    return awdlGated<bool>(_workLoop, _owner, [&]() -> bool {
    if (presenceDue) *presenceDue = false;
    if (!frame || length < 40) return false;
    if (powerSuspended() || !_awdlInterface || !memcmp(frame + 10, _localAddress, 6)) return false;
    ++_actionCandidates;
    const uint64_t now = nowUS();
    RTW88AWDL::Action action;
    RTW88AWDL::ParseFailure failure;
    if (!RTW88AWDL::parseAction(frame, length, action, &failure) || action.actionOffset != 24) {
        ++_actionParseRejected;
        // One bounded management-frame sample per second, never data traffic.
        // Preserve the bytes rather than guessing which Apple TLV differed.
        if (_owner && length <= RTW88AWDL::MaxFrame &&
            (_actionParseRejected == 1 || now - _lastRejectReportUS >= 1000000)) {
            _owner->setProperty("AWDL_REJECT_REASON", failure.reason);
            _owner->setProperty("AWDL_REJECT_OFFSET", (uint64_t)failure.offset, 32);
            // IORegistry's legacy byte-copy overload lacks const qualification.
            _owner->setProperty("AWDL_REJECT_FRAME", const_cast<uint8_t *>(frame), length);
            _lastRejectReportUS = now;
        }
        return false;
    }
    RTW88AWDL::Clock clock;
    if (!clock.set(action, now)) { ++_actionClockRejected; return false; }
    if (action.electionMasterMismatch)
        ++_electionMismatchTolerated;
    if (action.trailingPaddingBytes)
        ++_trailingPaddingAccepted;
    Peer *peer = nullptr, *oldest = &_peers[0];
    for (auto &p : _peers) {
        if (!memcmp(p.mac, frame + 10, 6)) { peer = &p; break; }
        if (p.seenUS < oldest->seenUS) oldest = &p;
    }
    if (!peer) { peer = oldest; *peer = {}; }
    else if (peer->seenUS) ++_peerRefreshes;
    memcpy(peer->mac, frame + 10, 6);
    if (_legacyEvents) peer->rate.observe(rssi, now);
    peer->clock = clock; peer->sequence = action.sequence; peer->commonLength = action.commonLength;
    peer->nextAwChannel = action.nextAwChannel; peer->seenUS = now;
    /* OpenAWDL only flips the peer's fully-valid lifecycle state after MIF +
     * Version TLV + device class, but it creates/uses the peer earlier for
     * synchronization, election and channel tracking. Keep those concepts
     * separate here as well. */
    if (action.subtype == 3) {
        if (!peer->sawMIF) ++_mifPeersObserved;
        peer->sawMIF = true;
        ++_mifRx;
    }
    if (action.versionValid) {
        if (!peer->versionValid) ++_versionPeersObserved;
        peer->versionValid = true; peer->version = action.version;
        peer->deviceClass = action.deviceClass;
        ++_versionRx;
    }
    _rxTlvMask = action.tlvMask;
    if (action.subtype == 3) _rxMifLength = (uint16_t)(length > 0xffff ? 0xffff : length);
    if (action.serviceResponse) {
        ++_serviceResponseRx;
        peer->sawServiceResponse = true;
        _rxServiceResponseLength = action.serviceResponseLength;
        _rxServiceValueLength = action.serviceResponseValueLength;
        _rxServiceFragmentOffset = action.serviceResponseFragmentOffset;
        _rxServiceKeyLength = action.serviceResponseKeyLength;
        _rxServiceDnsType = action.serviceResponseDnsType;
        _rxServiceResponseCount = action.serviceResponseCount;
        _rxServicePtrCount = action.servicePtrCount;
        _rxServiceTxtCount = action.serviceTxtCount;
        _rxServiceSrvCount = action.serviceSrvCount;
        _rxServiceOtherCount = action.serviceOtherCount;
    }
    if (action.serviceParams) {
        ++_serviceParamsRx; peer->sawServiceParams = true;
        _rxServiceParamsLength = action.serviceParamsLength;
        _rxServiceUpdateIndex = action.serviceUpdateIndex;
        _rxServiceBitmask = action.serviceBitmask;
    }
    if (action.dataPathState) {
        ++_dataPathStateRx; peer->sawDataPathState = true;
        _rxDataPathStateLength = action.dataPathStateLength;
        _rxDataPathFlags = action.dataPathFlags;
        _rxDataPathSocialChannels = action.dataPathSocialChannels;
        _rxDataPathExtFlags = action.dataPathExtFlags;
        _rxDataPathInfraChannel = action.dataPathInfraChannel;
        _rxDataPathUmi = action.dataPathUmi;
        _rxDataPathUnicastOptionsLength = action.dataPathUnicastOptionsLength;
        memcpy(_rxDataPathInfraBSSID, action.dataPathInfraBSSID, 6);
        memcpy(_rxDataPathInfraAddress, action.dataPathInfraAddress, 6);
        memcpy(_rxDataPathAWDLAddress, action.dataPathAWDLAddress, 6);
        _rxDataPathLayoutValid = action.dataPathLayoutValid;
    }
    if (action.arpa) {
        ++_arpaRx; peer->sawArpa = true;
        _rxArpaLength = action.arpaLength;
        _rxArpaFlags = action.arpaFlags;
        _rxArpaNameLength = action.arpaNameLength;
    }
    if (action.bloom) { ++_bloomRx; _rxBloomLength = action.bloomLength; }
    /* Keep OpenAWDL's full peer-promotion rule for IO80211 publication, but
     * do not confuse that lifecycle bit with whether the peer may take part
     * in synchronization/election. OWL creates the peer on the first valid
     * action frame and only flips is_valid after MIF+Version+devclass. */
    peer->valid = peer->sawMIF && peer->versionValid &&
                  peer->version != 0 && peer->deviceClass != 0;
    if (peer->valid) _lastValidPeerUS = now;
    _lastActionRxUS = now;
    if (isConcreteChannel(action.masterChannel))
        _observedMasterChannel = action.masterChannel;
    if (isConcreteChannel(action.nextAwChannel))
        _nextAWChannel = action.nextAwChannel;
    ++_actionRx;
    // The fallback follows an advertised election-v2 master, never a node
    // that already synchronizes to us. Preserve an Apple-supplied schedule.
    if (_nativeSchedule && action.electionValid && action.height<10 &&
        peer->seenUS && memcmp(action.master,_localAddress,6) &&
        memcmp(action.syncAddress,_localAddress,6)) {
        const bool current=!memcmp(_action.syncAddress,frame+10,6);
        const bool expired=!_masterSeenUS || now-_masterSeenUS>3000000;
        /* Match OpenAWDL's election ordering: top-master counter, then metric;
         * if both are equal prefer the shallower sync tree, then the larger
         * synchronization-peer MAC as the deterministic tie breaker. */
        const uint32_t currentPeerHeight = _action.height ? _action.height - 1 : 0;
        bool better = action.masterCounter > _action.masterCounter;
        if (action.masterCounter == _action.masterCounter) {
            if (action.masterMetric > _action.masterMetric) better = true;
            else if (action.masterMetric == _action.masterMetric) {
                if (action.height < currentPeerHeight) better = true;
                else if (action.height == currentPeerHeight &&
                         memcmp(frame+10,_action.syncAddress,6)>0) better = true;
            }
        }
        if (current || expired || better) {
            _clock=clock;
            memcpy(_action.master,action.master,6);memcpy(_action.syncAddress,frame+10,6);
            _action.masterCounter=action.masterCounter;_action.masterMetric=action.masterMetric;
            _action.height=action.height+1;
            _action.awPeriod=action.awPeriod;_action.presence=action.presence;
            _action.commonLength=action.commonLength;_action.sequence=action.sequence;
            _masterSeenUS=now;++_syncUpdates;
        }
    }
    // IO80211 owns election. Only follow the master named in its template,
    // never let an unrelated nearby peer reset our clock.
    if (!_nativeSchedule && _airTemplate && !memcmp(_action.master, frame + 10, 6) &&
        action.awPeriod == _action.awPeriod && action.presence == _action.presence) {
        _clock = clock;
        ++_syncUpdates;
    }
    if (peer->valid && presenceDue) {
        /* A service-bearing MIF is a stronger transition than a plain timing
         * refresh. Re-publish immediately the first time Service Response +
         * Data Path State + ARPA are all present so IO80211/sharingd does not
         * have to wait for the one-second periodic presence refresh. */
        const bool serviceReady = peer->sawServiceResponse &&
                                  peer->sawDataPathState && peer->sawArpa;
        const bool serviceTransition = serviceReady && !peer->serviceReadyNotified;
        if (!peer->announced || serviceTransition || !peer->lastPresenceUS ||
            now < peer->lastPresenceUS || now - peer->lastPresenceUS >= 1000000ULL) {
            *presenceDue = true;
            peer->announced = true;
            peer->lastPresenceUS = now;
            if (serviceTransition) {
                peer->serviceReadyNotified = true;
                ++_peerServiceRefreshes;
            }
        }
    }
    return peer->valid;
    });
}

uint32_t RTW88AWDLManager::expirePublishedPeers(uint8_t *outMacs, uint32_t capacity)
{
    return awdlGated<uint32_t>(_workLoop, _owner, [&]() -> uint32_t {
        if (!outMacs || !capacity) return 0;
        const uint64_t now = nowUS();
        uint32_t count = 0;
        for (auto &peer : _peers) {
            if (!peer.announced || !peer.seenUS || now < peer.seenUS ||
                now - peer.seenUS <= kAWDLPeerLifetimeUS)
                continue;
            if (count < capacity) {
                memcpy(outMacs + count * 6, peer.mac, 6);
                ++count;
            }
            /* Do not leave stale peer state in IO80211. A future MIF/version
             * observation will promote this MAC again and generate a fresh
             * presence event. */
            peer.announced = false;
            peer.lastPresenceUS = 0;
            peer.valid = false;
            peer.sawMIF = false;
            peer.versionValid = false;
            peer.sawServiceParams = false;
            peer.sawDataPathState = false;
            peer.sawArpa = false;
            peer.sawServiceResponse = false;
            peer.serviceReadyNotified = false;
            peer.version = 0;
            peer.deviceClass = 0;
            ++_peerExpires;
        }
        return count;
    });
}

void RTW88AWDLManager::drainData(uint64_t now, const RTW88AWDL::Window &window, uint64_t budgetUS)
{
    const uint64_t startedUS = now;
    const unsigned count = _queueCount;
    unsigned submitted = 0;
    for (unsigned i = 0; i < count; ++i) {
        // Management TX and earlier packets may have consumed this window.
        // Expiration-only calls have no budget and must never submit data.
        now = nowUS();
        const bool inWindow = budgetUS && now >= startedUS && now - startedUS < budgetUS;
        Pending entry = _pending[_queueHead];
        _pending[_queueHead] = {};
        _queueHead = (_queueHead + 1) % 128;
        --_queueCount;
        uint8_t destination[6] = {};
        bool expired = now < entry.queuedUS || now - entry.queuedUS > 5000000;
        if (expired || mbuf_copydata(entry.packet, 0, 6, destination) != 0) {
            mbuf_freem(entry.packet); ++_dataDropped;
            if (expired) ++_dataExpired;
            continue;
        }
        bool ready = false;
        uint8_t rateMbps = 0;
        bool peerFound = (destination[0] & 1) != 0;
        if (destination[0] & 1) {
            ready = RTW88AWDL::multicastWindow(window);
        } else {
            for (const auto &peer : _peers) {
                /* OpenAWDL allows a parsed peer to participate in the data
                 * path before the peer-valid callback fires; validity is a
                 * publication/lifecycle state, not a prerequisite for using
                 * the peer's clock and channel sequence. */
                if (!peer.seenUS || now < peer.seenUS ||
                    now - peer.seenUS > kAWDLPeerLifetimeUS || memcmp(destination, peer.mac, 6)) continue;
                peerFound = true;
                if (_legacyEvents && _backend->awdlAckPortActive())
                    rateMbps = peer.rate.forUnicast(now);
                const auto pw = RTW88AWDL::window(peer.clock, peer.sequence, now);
                ready = pw.channel == window.channel && RTW88AWDL::insideGuard(pw);
                break;
            }
        }

        const bool radioReady = inWindow && _backend->canTransmitAWDL() &&
            _backend->currentRadioChannel() == window.channel;
        if (ready && submitted < 16 && radioReady) {
            ++_dataTxAttempts;
            if (_backend->txAWDLDataFrame(entry.packet, rateMbps)) {
                ++_dataTx;
                if (rateMbps) _lastDataRateMbps = rateMbps;
            } else { ++_dataDropped; ++_dataTxFailures; }
            ++submitted;
        } else {
            if (!peerFound && !(destination[0] & 1)) ++_dataPeerDeferred;
            else if (!ready || submitted >= 16) ++_dataWindowDeferred;
            else if (!radioReady) ++_dataRadioDeferred;
            _pending[(_queueHead + _queueCount) % 128] = entry;
            ++_queueCount;
        }
    }
}

void RTW88AWDLManager::publishStats()
{
    if (!_owner) return;
    const uint64_t receiverNow = nowUS();
    refreshReceiverIntent(receiverNow);
    const char *plane = !_awdlInterface ? "no-interface" :
        !_syncEnabled ? "sync-disabled" :
        !_airTemplate ? "waiting-io80211" :
        !_nativeSchedule ? "io80211-template" :
        (_appleControlMask & ~kAppleCtlVIF) ? "hybrid-bootstrap" : "driver-bootstrap";
    _owner->setProperty("AWDL_LEGACY_EVENTS_ENABLED", _legacyEvents ? kOSBooleanTrue : kOSBooleanFalse);
    _owner->setProperty("AWDL_LAST_UNICAST_RATE_REQUEST_MBPS", uint64_t(_lastDataRateMbps), 32);
    _owner->setProperty("AWDL_PORT1_ACTIVE", _backend && _backend->awdlAckPortActive() ? kOSBooleanTrue : kOSBooleanFalse);
    _owner->setProperty("AWDL_WINDOW_START_EVENTS", uint64_t(_starts), 32);
    _owner->setProperty("AWDL_WINDOW_END_EVENTS", uint64_t(_ends), 32);
    _owner->setProperty("AWDL_CACHE_EVENTS", uint64_t(_cacheEvents), 32);
    _owner->setProperty("AWDL_UMI_ACK_EVENTS", uint64_t(_umiAck), 32);
    _owner->setProperty("AWDL_UMI_FAIL_EVENTS", uint64_t(_umiFail), 32);
    _owner->setProperty("AWDL_SYNC_REQUESTED", _appleSyncRequested ? kOSBooleanTrue : kOSBooleanFalse);
    _owner->setProperty("AWDL_SCHEDULER_STATE", plane);
    _owner->setProperty("AWDL_CONTROL_PLANE", plane);
    _owner->setProperty("AWDL_SCHEDULER_VERSION", "2.0.0-beta.16-tx-handoff");
    _owner->setProperty("AWDL_OPENAWDL_ALIGNMENT", "opclass-mif-ht-election-restamp");
    _owner->setProperty("AWDL_APPLE_CONTROL_MASK", (uint64_t)_appleControlMask, 32);
    _owner->setProperty("AWDL_IO80211_CONTROL_SEEN", (uint64_t)((_appleControlMask & ~kAppleCtlVIF) != 0), 8);
    _owner->setProperty("AWDL_ACTION_CANDIDATES", (uint64_t)_actionCandidates, 32);
    _owner->setProperty("AWDL_ACTION_PARSE_REJECTED", (uint64_t)_actionParseRejected, 32);
    _owner->setProperty("AWDL_ACTION_CLOCK_REJECTED", (uint64_t)_actionClockRejected, 32);
    _owner->setProperty("AWDL_ELECTION_MISMATCH_TOLERATED", (uint64_t)_electionMismatchTolerated, 32);
    _owner->setProperty("AWDL_SAME_CHANNEL_WINDOWS", (uint64_t)_sameChannelWindows, 32);
    _owner->setProperty("AWDL_OFF_CHANNEL_WINDOWS", (uint64_t)_offChannelWindows, 32);
    _owner->setProperty("AWDL_TRAILING_PADDING_ACCEPTED", (uint64_t)_trailingPaddingAccepted, 32);
    _owner->setProperty("AWDL_PEER_REFRESHES", (uint64_t)_peerRefreshes, 32);
    _owner->setProperty("AWDL_PEER_EXPIRES", (uint64_t)_peerExpires, 32);
    _owner->setProperty("AWDL_PEER_SERVICE_REFRESHES", (uint64_t)_peerServiceRefreshes, 32);
    _owner->setProperty("AWDL_WINDOW_TARGET_CHANNEL", (uint64_t)_windowTargetChannel, 32);
    _owner->setProperty("AWDL_RADIO_CHANNEL_BEFORE", (uint64_t)_radioChannelBefore, 32);
    _owner->setProperty("AWDL_RADIO_CHANNEL_AFTER", (uint64_t)_radioChannelAfter, 32);
    _owner->setProperty("AWDL_RETUNE_ATTEMPTS", (uint64_t)_retuneAttempts, 32);
    _owner->setProperty("AWDL_RETUNE_SUCCESS", (uint64_t)_retuneSuccess, 32);
    _owner->setProperty("AWDL_RETUNE_NOT_READY", (uint64_t)_retuneNotReady, 32);
    _owner->setProperty("AWDL_RETUNE_UNSUPPORTED", (uint64_t)_retuneUnsupported, 32);
    _owner->setProperty("AWDL_RETUNE_BUSY", (uint64_t)_retuneBusy, 32);
    _owner->setProperty("AWDL_RETUNE_OTHER", (uint64_t)_retuneOther, 32);
    _owner->setProperty("AWDL_NO_CHANNEL_WINDOWS", (uint64_t)_noChannelWindows, 32);
    _owner->setProperty("AWDL_SAME_CHANNEL_FASTPATH", (uint64_t)_sameChannelFastPath, 32);
    _owner->setProperty("AWDL_PEER_SCHEDULE_WINDOWS", (uint64_t)_peerScheduleWindows, 32);
    _owner->setProperty("AWDL_PEER_SCHEDULE_SAME_CHANNEL", (uint64_t)_peerScheduleSameChannel, 32);
    _owner->setProperty("AWDL_PEER_SCHEDULE_OFFCHANNEL", (uint64_t)_peerScheduleOffChannel, 32);
    _owner->setProperty("AWDL_NATIVE_BOOTSTRAP_WINDOWS", (uint64_t)_nativeBootstrapWindows, 32);
    _owner->setProperty("AWDL_BUSY_STATE", (uint64_t)_busyState, 32);
    _owner->setProperty("AWDL_PEER_NEXT_AW_FALLBACK_WINDOWS", (uint64_t)_peerNextAWFallbackWindows, 32);
    _owner->setProperty("AWDL_PEER_SEQUENCE_HOME_MATCH", (uint64_t)_peerSequenceHomeMatches, 32);
    _owner->setProperty("AWDL_PEER_SEQUENCE_ZERO", (uint64_t)_peerSequenceZeroSlots, 8);
    _owner->setProperty("AWDL_PEER_SEQUENCE_NONZERO", (uint64_t)_peerSequenceNonzeroSlots, 8);
    _owner->setProperty("AWDL_PEER_SEQUENCE_ENCODING", (uint64_t)_peerSequenceEncoding, 8);
    _owner->setProperty("AWDL_PEER_SEQUENCE_STRIDE", (uint64_t)_peerSequenceStride, 8);
    _owner->setProperty("AWDL_PEER_SCHEDULE_NEXT_AW", (uint64_t)_peerScheduleNextAW, 8);
    _owner->setProperty("AWDL_TEMPLATE_SOURCE",_nativeSchedule ? "driver" : "IO80211");
    _owner->setProperty("AWDL_DATA_RX",(uint64_t)_dataRx,32);
    _owner->setProperty("AWDL_DATA_RX_RESULT",(uint64_t)_lastDataRxResult,32);
    _owner->setProperty("AWDL_ELECTION_HEIGHT",(uint64_t)_action.height,32);
    _owner->setProperty("AWDL_ACTION_TX", (uint64_t)_actionTx, 32);
    _owner->setProperty("AWDL_APPLE_AF_QUEUED", (uint64_t)_appleActionQueued, 32);
    _owner->setProperty("AWDL_APPLE_AF_TX", (uint64_t)_appleActionTx, 32);
    _owner->setProperty("AWDL_APPLE_AF_DROPPED", (uint64_t)_appleActionDropped, 32);
    _owner->setProperty("AWDL_APPLE_AF_RESTAMPED", (uint64_t)_appleActionRestamped, 32);
    _owner->setProperty("AWDL_APPLE_AF_QUEUE_DEPTH", (uint64_t)_actionQueueCount, 32);
    _owner->setProperty("AWDL_BPF_TEMPLATE_ADOPTED", (uint64_t)_bpfTemplateAdoptions, 32);
    _owner->setProperty("AWDL_PSF_TX", (uint64_t)_psfTx, 32);
    _owner->setProperty("AWDL_MIF_TX", (uint64_t)_mifTx, 32);
    uint32_t validPeers = 0, observedPeers = 0, mifPeers = 0, versionPeers = 0;
    const uint64_t peerNow = nowUS();
    for (const auto &peer : _peers) {
        if (!peer.seenUS || peerNow < peer.seenUS || peerNow - peer.seenUS > kAWDLPeerLifetimeUS)
            continue;
        ++observedPeers;
        if (peer.sawMIF) ++mifPeers;
        if (peer.versionValid) ++versionPeers;
        if (peer.valid) ++validPeers;
    }
    _owner->setProperty("AWDL_OBSERVED_PEERS", (uint64_t)observedPeers, 32);
    _owner->setProperty("AWDL_MIF_PEERS", (uint64_t)mifPeers, 32);
    _owner->setProperty("AWDL_VERSION_PEERS", (uint64_t)versionPeers, 32);
    _owner->setProperty("AWDL_VALID_PEERS", (uint64_t)validPeers, 32);
    _owner->setProperty("AWDL_POWER_SUSPENDED", powerSuspended() ? kOSBooleanTrue : kOSBooleanFalse);
    _owner->setProperty("AWDL_POWER_SUSPENDS", (uint64_t)_powerSuspends, 32);
    _owner->setProperty("AWDL_POWER_RESUMES", (uint64_t)_powerResumes, 32);
    _owner->setProperty("AWDL_MIF_RX", (uint64_t)_mifRx, 32);
    _owner->setProperty("AWDL_VERSION_RX", (uint64_t)_versionRx, 32);
    _owner->setProperty("AWDL_SERVICE_RESPONSE_RX", (uint64_t)_serviceResponseRx, 32);
    _owner->setProperty("AWDL_SERVICE_PARAMS_RX", (uint64_t)_serviceParamsRx, 32);
    _owner->setProperty("AWDL_DATA_PATH_STATE_RX", (uint64_t)_dataPathStateRx, 32);
    _owner->setProperty("AWDL_ARPA_RX", (uint64_t)_arpaRx, 32);
    _owner->setProperty("AWDL_BLOOM_RX", (uint64_t)_bloomRx, 32);
    _owner->setProperty("AWDL_RX_TLV_MASK", (uint64_t)_rxTlvMask, 32);
    _owner->setProperty("AWDL_RX_MIF_LENGTH", (uint64_t)_rxMifLength, 32);
    _owner->setProperty("AWDL_RX_SERVICE_RESPONSE_LENGTH", (uint64_t)_rxServiceResponseLength, 32);
    _owner->setProperty("AWDL_RX_SERVICE_RESPONSE_COUNT", (uint64_t)_rxServiceResponseCount, 8);
    _owner->setProperty("AWDL_RX_SERVICE_PTR_COUNT", (uint64_t)_rxServicePtrCount, 8);
    _owner->setProperty("AWDL_RX_SERVICE_TXT_COUNT", (uint64_t)_rxServiceTxtCount, 8);
    _owner->setProperty("AWDL_RX_SERVICE_SRV_COUNT", (uint64_t)_rxServiceSrvCount, 8);
    _owner->setProperty("AWDL_RX_SERVICE_OTHER_COUNT", (uint64_t)_rxServiceOtherCount, 8);
    _owner->setProperty("AWDL_RX_SERVICE_KEY_LENGTH", (uint64_t)_rxServiceKeyLength, 8);
    _owner->setProperty("AWDL_RX_SERVICE_DNS_TYPE", (uint64_t)_rxServiceDnsType, 8);
    _owner->setProperty("AWDL_RX_SERVICE_VALUE_LENGTH", (uint64_t)_rxServiceValueLength, 16);
    _owner->setProperty("AWDL_RX_SERVICE_FRAGMENT_OFFSET", (uint64_t)_rxServiceFragmentOffset, 16);
    _owner->setProperty("AWDL_RX_SERVICE_PARAMS_LENGTH", (uint64_t)_rxServiceParamsLength, 16);
    _owner->setProperty("AWDL_RX_SERVICE_UPDATE_INDEX", (uint64_t)_rxServiceUpdateIndex, 16);
    _owner->setProperty("AWDL_RX_SERVICE_BITMASK", (uint64_t)_rxServiceBitmask, 32);
    _owner->setProperty("AWDL_RX_DATA_PATH_LENGTH", (uint64_t)_rxDataPathStateLength, 16);
    _owner->setProperty("AWDL_RX_DATA_PATH_FLAGS", (uint64_t)_rxDataPathFlags, 16);
    _owner->setProperty("AWDL_RX_SOCIAL_CHANNEL_MAP", (uint64_t)_rxDataPathSocialChannels, 16);
    _owner->setProperty("AWDL_RX_DATA_PATH_EXT_FLAGS", (uint64_t)_rxDataPathExtFlags, 16);
    _owner->setProperty("AWDL_RX_DATA_PATH_LAYOUT_VALID",
                        _rxDataPathLayoutValid ? kOSBooleanTrue : kOSBooleanFalse);
    _owner->setProperty("AWDL_RX_INFRA_CHANNEL", (uint64_t)_rxDataPathInfraChannel, 16);
    _owner->setProperty("AWDL_RX_DATA_PATH_UMI", (uint64_t)_rxDataPathUmi, 16);
    _owner->setProperty("AWDL_RX_UNICAST_OPTIONS_LENGTH", (uint64_t)_rxDataPathUnicastOptionsLength, 16);
    _owner->setProperty("AWDL_RX_INFRA_BSSID", _rxDataPathInfraBSSID, 6);
    _owner->setProperty("AWDL_RX_INFRA_ADDRESS", _rxDataPathInfraAddress, 6);
    _owner->setProperty("AWDL_RX_AWDL_ADDRESS", _rxDataPathAWDLAddress, 6);
    _owner->setProperty("AWDL_RX_ARPA_LENGTH", (uint64_t)_rxArpaLength, 16);
    _owner->setProperty("AWDL_RX_ARPA_FLAGS", (uint64_t)_rxArpaFlags, 8);
    _owner->setProperty("AWDL_RX_ARPA_NAME_LENGTH", (uint64_t)_rxArpaNameLength, 8);
    _owner->setProperty("AWDL_RX_BLOOM_LENGTH", (uint64_t)_rxBloomLength, 16);
    _owner->setProperty("AWDL_LOCAL_AIRDROP_SERVICE_CAPTURES", (uint64_t)_localAirDropServiceCaptures, 32);
    _owner->setProperty("AWDL_LOCAL_AIRDROP_SERVICE_READY",
                        _localAirDropServiceIdLength == 12 ? kOSBooleanTrue : kOSBooleanFalse);
    if (_localAirDropServiceIdLength == 12)
        _owner->setProperty("AWDL_LOCAL_AIRDROP_SERVICE_ID",
                            _localAirDropServiceId, sizeof(_localAirDropServiceId));
    _owner->setProperty("AWDL_NATIVE_SERVICE_RESPONSE_TX", (uint64_t)_nativeServiceResponseTx, 32);
    uint32_t txMifMask =
        (1u<<4)|(1u<<5)|(1u<<6)|(1u<<7)|(1u<<12)|(1u<<16)|(1u<<18)|(1u<<21)|(1u<<24);
    if (_localAirDropServiceIdLength == 12) txMifMask |= (1u<<2);
    _owner->setProperty("AWDL_TX_MIF_TLV_MASK", (uint64_t)txMifMask, 32);
    uint16_t txDataPathFlags = 0x8324;
    uint16_t txDataPathLength = 15;
    if (_backend && _backend->staAssociatedForAWDL()) {
        txDataPathFlags |= 0x0003;
        txDataPathLength += 14;
    }
    _owner->setProperty("AWDL_TX_DATA_PATH_FLAGS", (uint64_t)txDataPathFlags, 16);
    _owner->setProperty("AWDL_TX_DATA_PATH_LENGTH", (uint64_t)txDataPathLength, 16);
    _owner->setProperty("AWDL_TX_DATA_PATH_EXT_FLAGS", (uint64_t)0x0008, 16);
    _owner->setProperty("AWDL_PEER_TRAFFIC_REGISTRATIONS", (uint64_t)_peerRegistrations, 32);
    _owner->setProperty("AWDL_PEER_TRAFFIC_EVENTS", (uint64_t)_peerTrafficRegistrationEvents, 32);
    _owner->setProperty("AWDL_PEER_TRAFFIC_LAST_NAME_LENGTH", (uint64_t)_peerTrafficLastNameLength, 32);
    _owner->setProperty("AWDL_AIRDROP_REGISTRATIONS", (uint64_t)_airDropRegistrations, 32);
    _owner->setProperty("AWDL_AIRDROP_REGISTRATION_EVENTS", (uint64_t)_airDropRegistrationEvents, 32);
    _owner->setProperty("AWDL_RECEIVER_STATE_ENTRIES", (uint64_t)_receiverStateEntries, 32);
    _owner->setProperty("AWDL_RECEIVER_STATE_ENTERED",
                        _receiverIntent ? kOSBooleanTrue : kOSBooleanFalse);
    _owner->setProperty("AWDL_RECEIVER_STATE_SOURCE",
                        _receiverStateSource == 1 ? "peer-traffic" :
                        (_receiverStateSource == 2 ? "local-mdns" : "inactive"));
    _owner->setProperty("AWDL_RECEIVER_MDNS_ACTIVATIONS", (uint64_t)_receiverMdnsActivations, 32);
    _owner->setProperty("AWDL_RECEIVER_MDNS_EXPIRATIONS", (uint64_t)_receiverMdnsExpirations, 32);
    uint64_t receiverAgeMS = 0;
    uint64_t receiverRemainingMS = 0;
    if (_receiverLastMdnsUS && receiverNow >= _receiverLastMdnsUS) {
        const uint64_t ageUS = receiverNow - _receiverLastMdnsUS;
        receiverAgeMS = ageUS / 1000ULL;
        if (ageUS < kAirDropReceiverIntentLifetimeUS)
            receiverRemainingMS = (kAirDropReceiverIntentLifetimeUS - ageUS) / 1000ULL;
    }
    _owner->setProperty("AWDL_RECEIVER_MDNS_LAST_ACTIVITY_MS", receiverAgeMS, 64);
    _owner->setProperty("AWDL_RECEIVER_MDNS_EXPIRES_MS", receiverRemainingMS, 64);
    _owner->setProperty("AWDL_MIF_PEERS_EVER", (uint64_t)_mifPeersObserved, 32);
    _owner->setProperty("AWDL_VERSION_PEERS_EVER", (uint64_t)_versionPeersObserved, 32);
    _owner->setProperty("AWDL_ACTION_RX", (uint64_t)_actionRx, 32);
    _owner->setProperty("AWDL_SYNC_UPDATES", (uint64_t)_syncUpdates, 32);
    _owner->setProperty("AWDL_DATA_TX", (uint64_t)_dataTx, 32);
    _owner->setProperty("AWDL_DATA_DROPPED", (uint64_t)_dataDropped, 32);
    _owner->setProperty("AWDL_TX_ENQUEUE_SUCCESS", (uint64_t)_dataEnqueueSuccess, 32);
    _owner->setProperty("AWDL_TX_ENQUEUE_FAILURE", (uint64_t)_dataEnqueueFailure, 32);
    _owner->setProperty("AWDL_TX_ATTEMPTS", (uint64_t)_dataTxAttempts, 32);
    _owner->setProperty("AWDL_TX_FAILURES", (uint64_t)_dataTxFailures, 32);
    _owner->setProperty("AWDL_TX_WINDOW_DEFERRED", (uint64_t)_dataWindowDeferred, 32);
    _owner->setProperty("AWDL_TX_PEER_DEFERRED", (uint64_t)_dataPeerDeferred, 32);
    _owner->setProperty("AWDL_TX_RADIO_DEFERRED", (uint64_t)_dataRadioDeferred, 32);
    _owner->setProperty("AWDL_TX_EXPIRED", (uint64_t)_dataExpired, 32);
    _owner->setProperty("AWDL_TX_MULTICAST_QUEUED", (uint64_t)_dataMulticastQueued, 32);
    _owner->setProperty("AWDL_TX_UNICAST_QUEUED", (uint64_t)_dataUnicastQueued, 32);
    _owner->setProperty("AWDL_QUEUE_DEPTH", (uint64_t)_queueCount, 32);
    _owner->setProperty("AWDL_TX_QUEUE_HIGH_WATER", (uint64_t)_dataQueueHighWater, 32);
    uint64_t oldestAgeMS = 0;
    if (_queueCount) {
        const Pending &oldest = _pending[_queueHead];
        const uint64_t qnow = nowUS();
        if (oldest.packet && oldest.queuedUS && qnow >= oldest.queuedUS)
            oldestAgeMS = (qnow - oldest.queuedUS) / 1000ULL;
    }
    _owner->setProperty("AWDL_TX_PENDING_OLDEST_MS", oldestAgeMS, 64);
    _owner->setProperty("AWDL_BLOCKED_WINDOWS", (uint64_t)_blockedWindows, 32);
    _owner->setProperty("AWDL_WINDOW_SKIPS", (uint64_t)_windowSkips, 32);
    _owner->setProperty("AWDL_DISCOVERY_CHANNEL", (uint64_t)_discoveryChannel, 32);
    _owner->setProperty("AWDL_SOCIAL_SWEEPS", (uint64_t)_socialSweeps, 32);
    _owner->setProperty("AWDL_MASTER_CHANNEL_RAW", (uint64_t)_masterChannelRaw, 32);
    _owner->setProperty("AWDL_MASTER_CHANNEL_HINT", (uint64_t)_masterChannel, 32);
    _owner->setProperty("AWDL_OBSERVED_MASTER_CHANNEL", (uint64_t)_observedMasterChannel, 32);
    _owner->setProperty("AWDL_NEXT_AW_CHANNEL", (uint64_t)_nextAWChannel, 32);
    _owner->setProperty("AWDL_REPORTED_CHANNEL", (uint64_t)reportedChannel(), 32);
    _owner->setProperty("AWDL_REPORTED_MASTER_CHANNEL", (uint64_t)reportedMasterChannel(), 32);
    _owner->setProperty("AWDL_REPORTED_CHANNEL_SOURCE", reportedChannelSource());
    _owner->setProperty("AWDL_CHANNEL_RESULT", (uint64_t)(uint32_t)_lastChannelResult, 32);
}

void RTW88AWDLManager::setLegacyEvents(bool enabled)
{
    awdlGated<void>(_workLoop, _owner, [&]() {
        if (_legacyEvents == enabled) return;
        _legacyEvents = enabled;
        if (_backend) _backend->setAWDLAckPort(enabled);
        endEventSession(true);
        publishStats();
    });
}

void RTW88AWDLManager::endEventSession(bool notify)
{
    bool close = _windowOpen && notify && _awdlInterface;
    _windowOpen = _postedValid = false;
    if (++_session == 0) ++_session;
    if (_backend) _backend->resetMIStatus(_session);
    _replyHead = _replyCount = _lastDataRateMbps = 0;
    for (auto &peer : _peers) peer.rate = {};
    bzero(_cached, sizeof(_cached));
    _autoMI.length = _syncTLVLength = 0;
    for (auto &entry : _queuedMI) entry.length = 0;
    if (close) {
        uint32_t ended[10] = {};
        ++_ends;
        _awdlInterface->postMessage(43, ended, sizeof(ended));
    }
}

void RTW88AWDLManager::publishWindow(bool ready, const RTW88AWDL::Window &w, uint64_t now)
{
    if (!_awdlInterface || !_legacyEvents || !_syncEnabled || powerSuspended()) return;
    const auto period = uint64_t(_clock.periodTU) * 1024;
    if (!period || !_clock.presence) return;
    const auto first = uint16_t(w.aw - w.aw % _clock.presence);
    RTW88AWDL::LegacyChannel channel{APPLE80211_VERSION,w.channel,
        uint32_t(APPLE80211_C_FLAG_20MHZ | (w.channel <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ))};
    if (_syncChannelSequenceLength == sizeof(apple80211_awdl_sync_channel_sequence) && _syncChannelSequence[5]) {
        if (w.slot >= _syncChannelSequence[5] || w.slot >= 16) {
            ready = false;
        } else {
            RTW88AWDL::LegacyChannel slot{};
            memcpy(&slot, _syncChannelSequence + 12 + w.slot * sizeof(slot), sizeof(slot));
            if (slot.number != w.channel) ready = false;
            if (slot.version == APPLE80211_VERSION && slot.flags) channel = slot;
        }
    }
    ready = ready && w.channel && RTW88AWDL::unicast(_action.syncAddress) &&
            RTW88AWDL::unicast(_action.master);
    if (_postedValid && _postedAW != first) _postedValid = false;
    auto *vif = _awdlInterface;
    uint32_t generation = _session;
    if (_windowOpen && (!ready || _postedAW != first || _postedChannel != w.channel)) {
        uint32_t ended[10] = {};
        _windowOpen = false;
        ++_ends;
        vif->postMessage(43, ended, sizeof(ended));
    }
    if (!ready || _postedValid || _session != generation || w.elapsedUS >= period || now < w.elapsedUS) return;
    RTW88AWDL::WindowStart event{};
    event.counter = first;
    event.syncState = memcmp(_action.syncAddress, _localAddress, 6) ? 2 : 1;
    memcpy(event.syncMaster, _action.syncAddress, 6);
    memcpy(event.topMaster, _action.master, 6);
    event.startUSBigEndian = OSSwapHostToBigInt32(uint32_t(now - w.elapsedUS));
    event.channel = channel;
    _postedAW = first;
    _postedChannel = w.channel;
    _windowOpen = _postedValid = true;
    ++_starts;
    vif->postMessage(41, &event, sizeof(event));
}

IOReturn RTW88AWDLManager::cacheRequest(IO80211VirtualInterface *vif, const void *data)
{
    if (!data) return kIOReturnBadArgument;
    return awdlGated<IOReturn>(_workLoop, _owner, [&]() -> IOReturn {
        if (!_legacyEvents || vif != _awdlInterface || !vif || !_syncEnabled || powerSuspended())
            return kIOReturnNotReady;
        const auto *p = static_cast<const uint8_t *>(data);
        const uint32_t op = RTW88AWDL::le32(p+4);
        if (op != 0 && op != 2 && op != 6) return kIOReturnUnsupported;
        if (!RTW88AWDL::unicast(p+8)) return kIOReturnBadArgument;
        if (_replyCount == 8) return kIOReturnNoSpace;
        uint8_t *found = nullptr, *empty = nullptr;
        for (auto &addr : _cached) {
            if (!memcmp(addr,p+8,6)) found = addr;
            if (!RTW88AWDL::unicast(addr)) empty = addr;
        }
        if (op == 2) {
            if (found) bzero(found,6);
        } else if (!found) {
            if (!empty) return kIOReturnNoSpace;
            memcpy(empty,p+8,6);
        }
        auto &reply = _replies[(_replyHead+_replyCount++)%8];
        reply.op = op == 2 ? 3 : 1;
        memcpy(reply.mac,p+8,6);
        arm(1);
        return kIOReturnSuccess;
    });
}

void RTW88AWDLManager::deliverCompletions()
{
    const auto generation = _session;
    auto count = _replyCount;
    while (count-- && generation == _session && _replyCount) {
        const auto reply = _replies[_replyHead];
        _replyHead = (_replyHead+1)%8;
        --_replyCount;
        alignas(8) uint8_t event[464] = {};
        event[4] = reply.op;
        memcpy(event+8,reply.mac,6);
        ++_cacheEvents;
        _awdlInterface->postMessage(51,event,sizeof(event));
    }
    uint8_t status[7];
    for (unsigned i = 0; i < 16 && generation == _session &&
         _backend->takeMIStatus(generation,status); ++i) {
        if (status[6]) ++_umiFail;
        else ++_umiAck;
        _awdlInterface->postMessage(69,status,sizeof(status));
    }
}

IOReturn RTW88AWDLManager::miRequest(IO80211VirtualInterface *vif, const void *data, bool automatic)
{
    if (!data) return kIOReturnBadArgument;
    return awdlGated<IOReturn>(_workLoop,_owner,[&]() -> IOReturn {
        if (!_legacyEvents || !_awdlInterface || _awdlInterface != vif || powerSuspended())
            return kIOReturnNotReady;
        RTW88AWDL::MIRequest req;
        memcpy(&req,data,sizeof(req));
        if (req.version > APPLE80211_VERSION || req.subtype != 6) return kIOReturnBadArgument;
        if (automatic && !req.bytes && !req.length) { _autoMI.length=0; return kIOReturnSuccess; }
        const uint8_t broadcast[6] = {255,255,255,255,255,255};
        const bool group = !memcmp(req.destination,broadcast,6);
        if (!group && (automatic || !RTW88AWDL::unicast(req.destination) ||
            !memcmp(req.destination,_localAddress,6))) return kIOReturnBadArgument;
        const uintptr_t address = reinterpret_cast<uintptr_t>(req.bytes);
        if (req.length < 43 || req.length > sizeof(_autoMI.bytes) ||
            address < 0xffffff8000000000ULL || address > UINTPTR_MAX - req.length)
            return kIOReturnBadArgument;
        MI *dst = automatic ? &_autoMI : nullptr;
        if (!automatic) for (auto &entry : _queuedMI) {
            if (entry.length && !memcmp(entry.mac,req.destination,6)) { dst=&entry; break; }
            if (!dst && !entry.length) dst=&entry;
        }
        if (!dst) return kIOReturnNoSpace;
        // Apple owns this indirect buffer. Validate a bounded snapshot, leaving
        // any previous template intact if the range cannot be read.
        auto *snapshot = static_cast<uint8_t *>(IOMalloc(req.length));
        if (!snapshot) return kIOReturnNoMemory;
        auto *source = IOMemoryDescriptor::withAddressRange(address, req.length, kIODirectionOut, kernel_task);
        bool valid = false;
        if (source) {
            if (source->prepare() == kIOReturnSuccess) {
                valid = source->readBytes(0, snapshot, req.length) == req.length &&
                        RTW88AWDL::validServiceTemplate(snapshot, req.length);
                source->complete();
            }
            source->release();
        }
        if (valid) {
            memcpy(dst->bytes, snapshot, req.length);
            memcpy(dst->mac, req.destination, sizeof(dst->mac));
            dst->length = req.length;
            dst->queuedUS = nowUS();
        }
        IOFree(snapshot, req.length);
        if (!valid) return kIOReturnBadArgument;
        arm(1);
        return kIOReturnSuccess;
    });
}

bool RTW88AWDLManager::sendMI(const RTW88AWDL::Action &action, const RTW88AWDL::Window &w, uint64_t now, bool periodic)
{
    MI *mi = periodic ? &_autoMI : nullptr;
    if (!periodic) for (auto &entry : _queuedMI) {
        if (!entry.length) continue;
        if (now < entry.queuedUS || now-entry.queuedUS > 750000) { entry.length=0; continue; }
        if (RTW88AWDL::unicast(entry.mac)) {
            bool overlap = false;
            for (const auto &p : _peers) {
                if (!p.valid || memcmp(p.mac,entry.mac,6) || now < p.seenUS ||
                    now-p.seenUS > kAWDLPeerLifetimeUS) continue;
                const auto pw=RTW88AWDL::window(p.clock,p.sequence,now);
                overlap=pw.channel==w.channel && RTW88AWDL::insideGuard(pw);
                break;
            }
            if (!overlap) continue;
        }
        mi=&entry; break;
    }
    if (!mi || !mi->length) return false;
    size_t n=RTW88AWDL::buildNativeAction(_txBuffer,RTW88AWDL::MaxFrame,_localAddress,action,3);
    n=RTW88AWDL::useServiceTemplate(_txBuffer,n,RTW88AWDL::MaxFrame,mi->bytes,mi->length);
    if (!n) return false;
    memcpy(_txBuffer+4,mi->mac,6);
    // Generated frames always start with the sync TLV immediately after the action header.
    RTW88AWDL::put16(_txBuffer+22,(_actionSequence++ & 4095)<<4);
    RTW88AWDL::put32(_txBuffer+32,uint32_t(now));
    RTW88AWDL::put32(_txBuffer+36,uint32_t(now));
    auto *sync = _txBuffer+43;
    sync[0]=w.channel;
    RTW88AWDL::put16(sync+1,w.remainingTU);
    RTW88AWDL::put16(sync+29,w.aw);
    RTW88AWDL::put16(sync+31,w.aw);
    auto commonUS=uint64_t(action.commonLength)*1024;
    RTW88AWDL::put16(sync+15,w.elapsedUS < commonUS ? (commonUS-w.elapsedUS)/1024 : 0);
    bool sent=_backend->txRawManagementFrame(_txBuffer,uint32_t(n),RTW88AWDL::unicast(mi->mac) ? _session : 0);
    if (sent && !periodic) mi->length=0;
    return sent;
}

bool RTW88AWDLManager::tick()
{
    return awdlGated<bool>(_workLoop, _owner, [&]() -> bool {
    if (powerSuspended() || !_backend || !_backend->isPowered() ||
        !_syncEnabled || !_awdlInterface || !_txBuffer) return false;
    uint64_t now = nowUS();
    if (_legacyEvents) {
        const auto session = _session;
        deliverCompletions();
        if (session != _session) return false;
    }
    refreshReceiverIntent(now);
    if (!_airTemplate) {
        if (!_fallbackDeadlineUS) _fallbackDeadlineUS = now + 1500000ULL;
        if (now >= _fallbackDeadlineUS) bootstrapNative();
        if (!_airTemplate) {
            if (now >= _lastStatsUS + 250000ULL) { publishStats(); _lastStatsUS = now; }
            arm(25);
            return false;
        }
        now = nowUS();
    }
    if (_nativeSchedule && _masterSeenUS && now-_masterSeenUS>3000000) {
        memcpy(_action.master,_localAddress,6);memcpy(_action.syncAddress,_localAddress,6);
        _action.height=0;_action.masterCounter=0;_action.masterMetric=60;
        _action.awPeriod=16;_action.presence=4;_action.commonLength=16;
        _action.sequence.count=16;_action.sequence.stride=4;
        const uint8_t fallbackSocial = (_discoveryChannel==6 || _discoveryChannel==44 || _discoveryChannel==149)
            ? _discoveryChannel : ((_masterChannel==6 || _masterChannel==44 || _masterChannel==149)
                                  ? (uint8_t)_masterChannel : 6);
        memset(_action.sequence.channel,fallbackSocial,sizeof(_action.sequence.channel));
        _discoveryChannel=fallbackSocial;
        _discoverySocialIndex=fallbackSocial==6 ? 0 : fallbackSocial==44 ? 1 : 2;
        _clock.epochUS=now;_clock.epochAW=0;_clock.periodTU=16;_clock.presence=4;
        _masterSeenUS=0;_nextSocialSweepUS=0;_lastMIFEAWValid=false;_nextPSFUS=0;
    }
    /* Sweep only while there is no recent over-the-air AWDL evidence.
     * Requiring a fully promoted peer here is a deadlock: MIF/Version may
     * need multiple frames on one social channel, but the old loop hopped
     * away every 220 ms until that promotion had already completed. Freeze
     * as soon as a parsed Apple action is flowing and resume discovery after
     * a quiet interval. This restores the v57 behavior without permanently
     * pinning the radio after a stale peer disappears. */
    const bool recentAction = _lastActionRxUS && now >= _lastActionRxUS &&
                              now - _lastActionRxUS <= 750000ULL;
    if (_nativeSchedule && !_masterSeenUS && !recentAction) {
        static const uint8_t socials[3] = { 6, 44, 149 };
        if (!_nextSocialSweepUS)
            _nextSocialSweepUS = now + 220000ULL;
        else if (now >= _nextSocialSweepUS) {
            _discoverySocialIndex = uint8_t((_discoverySocialIndex + 1) % 3);
            _discoveryChannel = socials[_discoverySocialIndex];
            memset(_action.sequence.channel, _discoveryChannel, sizeof(_action.sequence.channel));
            _lastMIFEAWValid = false;
            _nextPSFUS = 0;
            ++_socialSweeps;
            _nextSocialSweepUS = now + 220000ULL;
        }
    } else {
        _nextSocialSweepUS = 0;
        uint8_t peerChannel = 0;
        if (isConcreteChannel(_observedMasterChannel))
            peerChannel = _observedMasterChannel;
        else if (isConcreteChannel(_nextAWChannel))
            peerChannel = _nextAWChannel;
        else if (_masterSeenUS && _action.sequence.count)
            peerChannel = _action.sequence.channel[0];
        if (peerChannel == 6 || peerChannel == 44 || peerChannel == 149) {
            if (_discoveryChannel != peerChannel && !_masterSeenUS) {
                _discoveryChannel = peerChannel;
                _discoverySocialIndex = peerChannel == 6 ? 0 : peerChannel == 44 ? 1 : 2;
                memset(_action.sequence.channel, peerChannel, sizeof(_action.sequence.channel));
                _lastMIFEAWValid = false;
                _nextPSFUS = 0;
            } else {
                _discoveryChannel = peerChannel;
            }
        }
    }

    /* Once a fully valid Apple peer is flowing, use the freshest peer's
     * advertised clock + channel sequence for actual single-PHY ownership.
     * Keep the native/election schedule intact for our own management-frame
     * stamping; this only changes where the radio spends availability windows. */
    const Peer *schedulePeer = nullptr;
    for (const auto &peer : _peers) {
        if (!peer.valid || !peer.seenUS || now < peer.seenUS ||
            now - peer.seenUS > kAWDLPeerLifetimeUS ||
            !peer.clock.periodTU || !peer.sequence.count || !peer.sequence.stride)
            continue;
        if (!schedulePeer || peer.seenUS > schedulePeer->seenUS)
            schedulePeer = &peer;
    }

    // Overlay Apple's slots for this tick. Switching to passive immediately
    // restores the radio's own sequence, including while a peer is present.
    auto txAction = _action;
    if (_legacyEvents && _nativeSchedule &&
        _syncChannelSequenceLength == sizeof(apple80211_awdl_sync_channel_sequence) &&
        _syncChannelSequence[5]) {
        for (unsigned i = 0; i < sizeof(txAction.sequence.channel); ++i) {
            const uint32_t ch = i < _syncChannelSequence[5]
                ? RTW88AWDL::le32(_syncChannelSequence + 16 + i * 12) : 0;
            txAction.sequence.channel[i] = isConcreteChannel(ch) ? uint8_t(ch) : 0;
        }
    }
    const RTW88AWDL::Clock &operatingClock = schedulePeer ? schedulePeer->clock : _clock;
    const RTW88AWDL::Sequence &operatingSequence = schedulePeer ? schedulePeer->sequence : txAction.sequence;
    const uint16_t operatingCommonLength = schedulePeer && schedulePeer->commonLength
        ? schedulePeer->commonLength : txAction.commonLength;
    auto window = RTW88AWDL::window(operatingClock, operatingSequence, now);

    /* One RTL88 PHY must time-share infrastructure STA and AWDL. Apple AWDL
     * advertises a common availability window inside the larger EAW. When
     * that channel differs from the AP, spend only the common window away
     * from infrastructure and return home for the rest of the EAW. */
    const bool sta = _backend->staAssociatedForAWDL();
    const uint16_t homeChannel = sta ? _backend->infrastructureChannel() : 0;

    /* Apple sequences legitimately contain zero/unavailable entries. On a
     * single-PHY Mac those entries otherwise discard most opportunities even
     * when the peer simultaneously advertises its next AW on the exact STA
     * home channel. In that one safe case, remain on the already-associated
     * home channel and use nextAwChannel as the operational window. Never use
     * this fallback to initiate an off-channel transmission. */
    if (schedulePeer) {
        uint8_t zeroSlots = 0, nonzeroSlots = 0, homeMatches = 0;
        for (unsigned i = 0; i < schedulePeer->sequence.count && i < 16; ++i) {
            const uint8_t ch = schedulePeer->sequence.channel[i];
            if (ch) ++nonzeroSlots; else ++zeroSlots;
            if (homeChannel && ch == homeChannel) ++homeMatches;
        }
        _peerSequenceZeroSlots = zeroSlots;
        _peerSequenceNonzeroSlots = nonzeroSlots;
        _peerSequenceEncoding = schedulePeer->sequence.encoding;
        _peerSequenceStride = schedulePeer->sequence.stride;
        _peerScheduleNextAW = schedulePeer->nextAwChannel;
        _peerSequenceHomeMatches = homeMatches;

        if (RTW88AWDL::useHomeChannelForEmptySlot(window, homeChannel, schedulePeer->nextAwChannel)) {
            ++_peerNextAWFallbackWindows;
        }
    }
    const bool offChannelWanted = sta && window.channel && homeChannel &&
                                  window.channel != homeChannel;
    if (schedulePeer) {
        ++_peerScheduleWindows;
        if (sta && window.channel && homeChannel) {
            if (offChannelWanted) ++_peerScheduleOffChannel;
            else ++_peerScheduleSameChannel;
        }
    } else {
        ++_nativeBootstrapWindows;
    }
    if (sta && window.channel && homeChannel) {
        if (offChannelWanted) ++_offChannelWindows;
        else ++_sameChannelWindows;
    }
    const uint64_t commonUS = uint64_t(operatingCommonLength ?
                                       operatingCommonLength :
                                       (schedulePeer ? operatingClock.periodTU : txAction.awPeriod)) * 1024ULL;
    const uint64_t guardUS = 3ULL * 1024ULL;
    const bool inCommonWindow = !offChannelWanted ||
        (commonUS > guardUS * 2 && window.elapsedUS >= guardUS &&
         window.elapsedUS + guardUS < commonUS);

    _windowTargetChannel = window.channel;
    _radioChannelBefore = _backend->currentRadioChannel();

    if (offChannelWanted && !inCommonWindow) {
        _backend->restoreSTAChannelAfterAWDL();
        /* Not being inside an AWDL common window is normal scheduling, not
         * a channel-switch failure.  Keep the PHY on the infrastructure AP. */
        _lastChannelResult = kIOReturnSuccess;
    } else if (window.channel) {
        const bool sameChannel = sta && homeChannel && window.channel == homeChannel;
        if (sameChannel) {
            ++_sameChannelFastPath;
        } else {
            ++_retuneAttempts;
        }

        _lastChannelResult = _backend->setAWDLChannel(window.channel);

        if (!sameChannel) {
            if (_lastChannelResult == kIOReturnSuccess) ++_retuneSuccess;
            else if (_lastChannelResult == kIOReturnNotReady) ++_retuneNotReady;
            else if (_lastChannelResult == kIOReturnUnsupported) ++_retuneUnsupported;
            else if (_lastChannelResult == kIOReturnBusy) {
                ++_retuneBusy;
                _busyState = (uint32_t)_backend->rawState();
            }
            else ++_retuneOther;
        }
    } else {
        /* A zero channel is an intentional unavailable slot in an AWDL
         * sequence. Return the PHY to the AP if the previous slot was away. */
        if (sta) _backend->restoreSTAChannelAfterAWDL();
        ++_noChannelWindows;
        _lastChannelResult = kIOReturnSuccess;
    }
    _radioChannelAfter = _backend->currentRadioChannel();

    // A channel hop may cross the edge of the common window. Never send using
    // the timestamp/channel decision made before the retune completed.
    now = nowUS();
    auto after = RTW88AWDL::window(operatingClock, operatingSequence, now);
    if (schedulePeer)
        RTW88AWDL::useHomeChannelForEmptySlot(after, homeChannel, schedulePeer->nextAwChannel);
    const bool afterCommon = !offChannelWanted ||
        (commonUS > guardUS * 2 && after.elapsedUS >= guardUS &&
         after.elapsedUS + guardUS < commonUS);
    bool ready = _lastChannelResult == kIOReturnSuccess &&
        after.slot == window.slot && after.channel == window.channel &&
        RTW88AWDL::insideGuard(after) && afterCommon && _backend->canTransmitAWDL();
    if (!ready && offChannelWanted && _backend->staTxBlockedByAWDL())
        _backend->restoreSTAChannelAfterAWDL();
    if (ready) {
        /* IO80211/BPF-generated management frames are authoritative control
         * traffic. Queue them from bpfOutputPacket and emit them only while
         * the single RTL PHY actually owns an AWDL availability window. */
        drainActions(now);
        if (_legacyEvents) sendMI(txAction, after, now, false);
        if (_nativeSchedule) {
            /* Our own PSF/MIF must still be stamped against our advertised
             * control schedule. If peer-driven radio ownership currently
             * differs, wait for an overlapping channel instead of publishing
             * contradictory timing fields. */
            const auto controlWindow = RTW88AWDL::window(_clock, txAction.sequence, now);
            const bool controlReady = controlWindow.channel &&
                controlWindow.channel == after.channel && RTW88AWDL::insideGuard(controlWindow);
            if (controlReady) {
                const uint64_t commonCenterUS = (uint64_t(txAction.commonLength) * 1024) / 2;
                const uint32_t eaw = txAction.presence ? uint32_t(controlWindow.aw / txAction.presence) : 0;
                const bool mifDue = (!_lastMIFEAWValid || eaw != _lastMIFEAW) &&
                    controlWindow.elapsedUS >= commonCenterUS;
                if (mifDue) {
                    uint8_t infraAddress[6] = {}, infraBSSID[6] = {};
                    uint16_t infraChannel = 0;
                    if (_backend->staAssociatedForAWDL()) {
                        _backend->copyInfrastructureAddress(infraAddress);
                        _backend->copyInfrastructureBSSID(infraBSSID);
                        infraChannel = _backend->infrastructureChannel();
                    }
                    uint32_t frameLength=(uint32_t)RTW88AWDL::buildNativeAction(
                        _txBuffer,RTW88AWDL::MaxFrame,_localAddress,txAction,3,
                        _localAirDropServiceId,
                        _localAirDropServiceIdLength,
                        infraAddress,infraBSSID,infraChannel);
                    RTW88AWDL::stamp(_txBuffer,txAction,controlWindow,now,_actionSequence++);
                    const bool nativeMI = _legacyEvents && _autoMI.length;
                    if (nativeMI ? sendMI(txAction, controlWindow, now, true) :
                        frameLength && _backend->txRawManagementFrame(_txBuffer,frameLength)) {
                        ++_actionTx; ++_mifTx;
                        if (!nativeMI && _localAirDropServiceIdLength == 12)
                            ++_nativeServiceResponseTx;
                        _lastMIFEAW=eaw; _lastMIFEAWValid=true;
                    }
                }
                if (now >= _nextPSFUS) {
                    uint32_t frameLength=(uint32_t)RTW88AWDL::buildNativeAction(
                        _txBuffer,RTW88AWDL::MaxFrame,_localAddress,txAction,0,
                        nullptr,0);
                    if (_legacyEvents && _syncTLVLength)
                        frameLength=RTW88AWDL::useServiceTemplate(_txBuffer,frameLength,RTW88AWDL::MaxFrame,_syncTLVs,_syncTLVLength);
                    RTW88AWDL::stamp(_txBuffer,txAction,controlWindow,now,_actionSequence++);
                    if (frameLength && _backend->txRawManagementFrame(_txBuffer,frameLength)) {
                        ++_actionTx; ++_psfTx;
                        _nextPSFUS = now + uint64_t(txAction.afPeriod) * 1024;
                    }
                }
            }
        } else if (now >= _nextActionUS) {
            if (_legacyEvents && _autoMI.length) sendMI(txAction, after, now, true);
            memcpy(_txBuffer, _airTemplate, _airTemplateLength);
            RTW88AWDL::stamp(_txBuffer, txAction, after, now, _actionSequence++);
            if (_airTemplateLength &&
                _backend->txRawManagementFrame(_txBuffer, _airTemplateLength)) ++_actionTx;
            _nextActionUS = now + uint64_t(txAction.afPeriod) * 1024;
        }
        const uint64_t dataBudgetUS = offChannelWanted
            ? (commonUS - after.elapsedUS - guardUS)
            : (after.remainingUS - guardUS);
        drainData(now, after, dataBudgetUS);
    } else {
        if (_actionQueueCount) {
            PendingAction &head = _pendingActions[_actionQueueHead];
            if (head.packet && now > head.queuedUS + 750000ULL) {
                mbuf_freem(head.packet); head = {};
                _actionQueueHead = uint8_t((_actionQueueHead + 1) % 32);
                --_actionQueueCount; ++_appleActionDropped;
            }
        }
        if (inCommonWindow) ++_blockedWindows;
        else ++_windowSkips;
        // Expire old packets even while STA owns the radio.
        for (auto &entry : _pending) {
            if (entry.packet && now > entry.queuedUS + 5000000) {
                // Keep queue invariants: drainData expires without transmitting
                // with a zero channel and a non-multicast slot.
                RTW88AWDL::Window unavailable; unavailable.slot = 1;
                drainData(now, unavailable);
                break;
            }
        }
    }
    if (_legacyEvents) {
        // Publish only real radio ownership overlapping the advertised schedule.
        const auto advertised = RTW88AWDL::window(_clock, txAction.sequence, now);
        publishWindow(ready && _radioChannelAfter == after.channel &&
                      advertised.channel == after.channel, advertised, now);
    }
    if (now >= _lastStatsUS + 1000000) { publishStats(); _lastStatsUS = now; }
    /* Connected coexistence needs sub-window resolution: a 16 ms retry can
     * miss an entire 16-TU common window. */
    arm(sta ? 4 : (_lastChannelResult == kIOReturnSuccess ? 2 : 16));
    return ready;
    });
}
