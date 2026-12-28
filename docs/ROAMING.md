# Roaming in AirPort-RTW 1.4.0 Beta 2

Roaming means switching between access points on the same Wi-Fi network.
For example, your laptop can move from one repeater to another as you walk
through your home. No extra app is needed.

WPA3-Personal AP switches have been observed in device testing. Every target must offer SAE,
CCMP and PMF, including on transition networks. WPA2-only repeaters are
skipped. Each switch performs fresh SAE authentication and key negotiation;
it can interrupt traffic for several seconds. Compatibility with every router
is not guaranteed.
The password stays only in kernel memory while the profile is active so SAE
can authenticate another AP; disconnect, power-off and teardown erase it.

## How it works

Automatic roaming is enabled by default. The driver checks nearby access
points and can switch when it finds a better compatible connection.

- At −65 dBm or stronger on 5 GHz, the driver skips periodic roaming
  scans and declines 802.11v requests to move to 2.4 GHz. The access
  point can still end a connection. Requests to move to another 5 GHz
  access point remain eligible. Manual and directed scans still work.
- 2.4 GHz can be used when 5 GHz is too weak or unavailable.
- The target must use the same network name and compatible security.
- Allowed DFS channels can be used after the required discovery and channel checks.
- Signal thresholds and a 60-second cooldown help avoid repeated switches
  back and forth.

A switch can briefly interrupt traffic. **802.11r Fast Transition is not
implemented**, so the driver still needs to authenticate and set up encryption
with the new access point.

## Turn automatic roaming off or on

To turn it off, add **`-rtwnoautoroam`** to your existing OpenCore boot arguments:

1. Open your EFI's `OC/config.plist` in your usual configuration editor.
2. Go to **NVRAM → Add → 7C436110-AB2A-4BBB-A880-FE41995C9F82 → boot-args**.
3. Add `-rtwnoautoroam`, separated from other arguments by a space.
   Keep your existing arguments.
4. Save and restart macOS.

Remove this argument and restart to enable automatic roaming again.
Disabling automatic roaming does not disable Wi-Fi.

## Check the loaded driver

Open Terminal and run:

```sh
ioreg -r -c AirPortRTW -l | grep DriverBuild
```

For this beta, the result should show `1.4.0-beta.2`.

## Try roaming

1. Connect to a Wi-Fi network with at least two compatible access points.
2. Start near one access point and check that websites load.
3. Move closer to the other access point and stay there for a few minutes.
   Switching is not immediate or guaranteed whenever another AP is nearby.
4. Check your router's client list, if available, to see which access point
   the laptop is using. Then check Internet access again.

A stronger signal alone does not confirm a switch. The router's connection
information can help confirm the access point, while loading a website checks
that Internet access still works.

If reporting a problem, note the time, your location, whether a download was
running, and whether Internet access recovered. Include your card, macOS
version and loaded driver build. Remove private information from any logs
or screenshots before sharing them.

## Measure a switch in Beta 2

Keep incoming traffic active as you move between access points. Compare the
following values before and after the walk. Counters start when the driver loads.
A zero change in `ROAM_ATTEMPTS` means the driver did not initiate a switch.
This test does not measure a reconnect initiated by macOS.

```sh
ioreg -r -c AirPortRTW -l -w0 | grep -E '"ROAM_(K_HINT_SCANS|K_HINT_CHANNELS|K_FULL_FALLBACKS|V_DECISION_MS|V_ACK_MS|ATTEMPTS|TARGET_OK|FALLBACK_OK|PMK_REUSES|LAST_PHASE|LAST_KEY_US|LAST_RX_US|LAST_RX_GAP_US)"'
```

| IORegistry field | What it measures |
| --- | --- |
| `ROAM_K_HINT_SCANS`, `ROAM_K_HINT_CHANNELS` | Number of shortened scans and channel count of the last one |
| `ROAM_K_FULL_FALLBACKS` | Full scans started after a shortened search proved insufficient |
| `ROAM_V_DECISION_MS`, `ROAM_V_ACK_MS` | Time to decide on a BTM request, then time until the driver observes the response ACK. Zero can also mean no measurement |
| `ROAM_ATTEMPTS`, `ROAM_TARGET_OK`, `ROAM_FALLBACK_OK` | Switches started, local keys ready on the target, local keys ready back on the original AP |
| `ROAM_PMK_REUSES` | WPA2 switches or returns reaching local key readiness with the transaction's PMK |
| `ROAM_LAST_PHASE` | 0 idle, 1 joining, 2 keys ready, 3 first data received, 4 measurement interrupted |
| `ROAM_LAST_KEY_US` | Microseconds from teardown start until the local controlled port opens |
| `ROAM_LAST_RX_US` | Microseconds from teardown start until first inbound unicast data for the station |
| `ROAM_LAST_RX_GAP_US` | Microseconds between the last such frame before teardown and first after key setup. Zero if either sample is missing |

The receive measurements exclude EAPOL and group frames. A return to the
original AP includes the failed attempt. Both receive times include any idle
time without traffic. They reflect delivery at the driver, so also check packet
loss and reachability. Local WPA2 key readiness records M4 submission and
cannot confirm the AP accepted it.

The WPA2-Personal path already reused its PMK. Beta 2 rechecks the station
address, network name, target BSSID and security profile before reusing it.
The temporary copy is limited to one switch and one possible return, with a
30-second reuse limit. The four-way handshake remains required. No keys are
shared across profiles or persisted. WPA3 continues to use fresh SAE.

## What 802.11k and 802.11v add

**802.11k** lets the driver request a list of nearby access points. Supported
The first automatic search can use up to four distinct, enabled channels
from reports younger than 30 seconds. A switch still needs a compatible AP
observed during that scan. If the link is weak or no usable AP is available,
the driver can try one ordinary scan. Without usable hints it uses the usual
channel list. DFS and passive scanning requirements still apply.
Beacon Measurements can also describe nearby APs and remain experimental.

**802.11v** lets a router suggest a different access point. The driver checks
the suggestion, allows a single directed scan with at least 1.6 seconds
remaining, and polls for the acceptance ACK every 5 ms for up to 250 ms.
Before disconnecting it rechecks the target and the ACK deadline. A completed
scan normally wakes the controller within a few milliseconds. The periodic
timer remains available if that notification is missed.

These are the implemented roaming-related functions, not every optional
feature of either standard. A router showing “11k” or “11v” confirms advertised
capabilities, not complete compatibility. Router-initiated accepted switches
and Beacon Measurement replies still need testing with more hardware.

## Known limitations

- Some automatic connections after boot may select WPA2 on a transition
  network. Disconnecting and reconnecting has selected WPA3; the cause is open.
- Sporadic SAE rejections and a DHCP failure on one WPA3 guest network remain
  under investigation. Neither is claimed fixed by the scan/roaming changes.

- Heavy downloads and speed tests can cause packet drops, even without an
  AP switch. Not all traffic-related packet losses are resolved.
- Reconnecting after sleep can be slow. Deep sleep and hibernation are not
  fully validated on all systems.
- WPA2-Enterprise is experimental and has not been verified on hardware.
  Enterprise roaming and 802.11r are not implemented.

See the [1.2.0 release notes](https://github.com/JoMei9019-real/AirPort-RTW/releases/tag/v1.2.0) for the full release scope and
the [installation guide](INSTALLATION.md) for setup.

All supported driver boot arguments are listed in [BOOT-ARGS.txt](BOOT-ARGS.txt).
