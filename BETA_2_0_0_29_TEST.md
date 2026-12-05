# AirPortRTW 2.0.0 Beta 29 — RTL8821CE / Tahoe test candidate

This is an unverified hardware candidate, not an AirDrop compatibility claim.
It includes the existing Beta 28 AWDL hardware-channel query and adds:

- Length-prefixed AWDL MSDU decoding within A-MSDU subframes. Each complete
  aggregate is validated before any subframe is delivered. A length field
  cannot be mistaken for an RFC 1042 EtherType used by other interfaces.
- A data-drain time budget. Before each submission the scheduler checks fresh
  time and the actual radio channel. Management TX and earlier data packets
  consume that same budget; the drain cannot keep submitting after the EAW
  guard or the infrastructure common-window boundary. This bounds software
  submission, not completion of frames already queued in the radio.
- A read-only discovery report for the case where neither device appears.

## When neither device appears

Keep the working Legacy Wi-Fi dependencies and Bluetooth setup. Install the
paired AirPortRTW.kext and AirBridge.kext with AirBridge after AirPortRTW in
OpenCore. The private Apple ABI remains restricted to the verified Legacy
family UUID; a newer Tahoe build does not by itself establish compatibility.
Keep a bootable backup of the working EFI.

Open AirDrop on both devices, select Everyone on the receiving device, and
keep it unlocked. Working Bluetooth LE is required. Run on the Mac:

```sh
python3 scripts/awdl-diagnose.py --duration 30 > awdl-before.json
```

If AirBridge reports `passive`, the native Apple processing is disabled. To
run the existing Beta 27+ observer test with the matching diagnostic helper:

```sh
sudo ./rtw88-roam --airbridge observe
python3 scripts/awdl-diagnose.py --duration 30 > awdl-observe.json
```

The report does not change settings or transmit test traffic. It records the
exact macOS version/build, loaded Wi-Fi kexts, awdl0 status, bridge gates and
scalar AWDL counters. It omits binary frame samples, MAC-address properties
and service identifiers; review the files before sharing. The script requires
Python 3 on the test Mac. `unsupported-family` must be investigated without
bypassing the UUID gate. `observe` does not force native peer admission.

Compare the reports while discovery runs:

- No `AWDL_ACTION_RX` increase: investigate Bluetooth discovery, sync enable,
  RX/channel scheduling and proximity before the Apple peer table.
- Increasing `AWDL_ACTION_PARSE_REJECTED`: inspect `AWDL_REJECT_REASON`.
- Received MIFs/valid software peers but no bridge processed actions: inspect
  `AirBridgeActionStage`, mode and verified family.
- Processed bridge actions but no peer matches: the Apple peer lifecycle is
  still incomplete; counters do not establish discovery or file transfer.
- Device visible: test one photo and a larger file in each direction, first
  with Wi-Fi associated and then disconnected. Note failures and duration.

Return the two reports together with the installed beta number and the peer's
model/OS. Runtime rollback:

```sh
sudo ./rtw88-roam --airbridge passive
```

## Validation and references

Host regression checks exercise packet boundaries and the actual production
queue drain with delayed TX, changed radio channels and packet expiration.
They cannot validate Tahoe's private ABI, Bluetooth discovery, over-the-air
ACKs or an AirDrop transfer. Native macOS build and hardware results must be
recorded separately.

The MSDU envelope behavior was compared against DrogaBox/RTL8814Native
`Source/AirLayer/AWDLInterface.cpp` (`deliverData`), revision
`86b00f7e11981ccfcabdb85cb86704ea72aacfe4`. This change extends the
existing independently implemented AirPortRTW parser; no USB HAL or Skywalk
layout was copied. The two drivers use different macOS interface layers.
