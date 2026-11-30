# AirPortRTW 2.0.0 Beta 27

The RTL8821CE can reserve the Realtek second MAC port for the AWDL address
and BSSID while the infrastructure station uses port 0. This lets the radio
acknowledge unicast packets addressed to awdl0. The other chips retain their
existing receive paths. Eligible RTL8821CE unicast data uses the destination
peer's smoothed receive signal to select 6, 12 or 24 Mb/s with hardware retry
fallback. AWDL_LAST_UNICAST_RATE_REQUEST_MBPS is the last submitted starting
rate, not a throughput measurement.

GET 117 reports running software sync. AWDL_SYNC_REQUESTED separately records
Apple's request. On the supported IO80211FamilyLegacy UUID, observe mode enables
window start/end notifications (41/43), deferred software peer cache completions
(51), and unicast MI delivery status from rtw88's per-packet TX report (69).
149/225 carry one-shot and periodic MI templates. The scheduler merges Apple's
service TLVs with its radio timing fields. Cached peers, pending MIs and TX
feedback are scoped to the current interface session.

Install the paired kexts, reboot once, and run the tool in the extracted folder.

```sh
sudo ./rtw88-roam --airbridge observe
ioreg -r -c AirPortRTW -l | grep -E '"(DriverBuild|AWDL_(LEGACY_EVENTS_ENABLED|PORT1_ACTIVE|WINDOW_(START|END)_EVENTS|CACHE_EVENTS|UMI_(ACK|FAIL)_EVENTS|BRIDGE_ACTIONS_PROCESSED))"'
ioreg -r -c RTWAirBridge -l | grep -E '"AirBridge(Mode|FamilyVerified|ActionStage)"'
```

Repeat the queries during discovery. Try sending one photo in each direction,
starting with the phone nearby and AirDrop visibility set to Everyone. Runtime
rollback is `sudo ./rtw88-roam --airbridge passive`. A hardware run is needed
to establish reachability, range and transfer stability.

References: [RTL8821CU AirLayer and second MAC port](https://github.com/schorpy/RTL8821CU/tree/137e34bf6a60fd76214ae79b49aecaf413785c0a)
and [RTLAirLink Legacy AWDL ABI](https://github.com/xnpty/RTLAirLink/tree/b75abf4).
