# Roaming in AirPort-RTW 1.4.0 Beta 1

Roaming means switching between access points on the same Wi-Fi network.
For example, your laptop can move from one repeater to another as you walk
through your home. No extra app is needed.

## WPA2-Personal test policy

This beta deliberately uses WPA2-Personal on a single access point advertising both
WPA2 and WPA3. Reconnecting keeps this policy. This temporarily gives up SAE on
mixed networks. Pure WPA3 networks retain SAE and PMF. A WPA3 session only
roams to a compatible SAE target and still performs a fresh handshake.

The WPA2 path supports CCMP pairwise encryption, PSK, PSK-SHA256 and experimental
over-the-air FT-PSK. Ordinary PSK also accepts TKIP as the group cipher.
FT requires CCMP for both pairwise and group traffic. Required PMF uses
BIP-CMAC-128. The driver needs an advertised mobility domain and FT-PSK
on both APs for a fast switch. The first connection sets up keys via EAPOL.
The next compatible AP can use FT authentication and reassociation directly.
A rejection or timeout before key installation can trigger a single ordinary
PSK retry if the target explicitly supports PSK. Keep another working EFI for testing.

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

A switch can interrupt traffic. For a comparison, add only **`-rtwnoft`**
and reboot to keep ordinary roaming enabled while disabling FT. A network
offering only FT-PSK cannot be joined with FT disabled.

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

Check for `1.4.0-beta.1`. Allow a few seconds for the counters to refresh.

```sh
ioreg -r -c AirPortRTW -l -w0 | grep -E '"(STA_WPA2_[A-Z_]+|STA_TRANSITION_POLICY|ROAM_FT_[A-Z_]+|ROAM_R_FT_ENABLED|WPA3Active)"'
```

| Property | Meaning |
| --- | --- |
| `STA_TRANSITION_POLICY` | `wpa2-only` for mixed networks in this beta |
| `STA_WPA2_MIXED` | The selected personal network advertised WPA2 and WPA3 |
| `STA_WPA2_AKM` | Selected method (2 PSK, 4 FT-PSK, 6 PSK-SHA256, 0 none of these) |
| `STA_WPA2_PMF` | Management frame protection selected for WPA2 |
| `ROAM_R_FT_ENABLED` | FT allowed by the driver settings |
| `ROAM_FT_ATTEMPTS` | Over-the-air FT switches started |
| `ROAM_FT_SUCCESS` | Verified FT reassociations with keys installed |
| `ROAM_FT_FALLBACKS` | Full PSK retries after an FT attempt or initial FT join |

Record the counters before and after the walk. AKM 4 alone does not establish
that the AP changed. Look for an increase in `ROAM_FT_SUCCESS` and check
traffic separately. An unchanged counter can mean no switch was attempted.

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

## What 802.11k and 802.11v add

**802.11k** lets the driver request a list of nearby access points. Supported
Beacon Measurements can also describe nearby APs; this part is experimental.

**802.11v** lets a router suggest a different access point. The driver checks
the suggestion and can accept or decline it. It does not blindly follow
the router's recommendation.

These are the implemented roaming-related functions, not every optional
feature of either standard. A router showing “11k” or “11v” confirms advertised
capabilities, not complete compatibility. Router-initiated accepted switches
and Beacon Measurement replies still need testing with more hardware.

## Known limitations

- Over-the-air FT-PSK is experimental. FT over the distribution system and
  FT-SAE are unsupported. Hardware interoperability is still unverified.
- Sporadic SAE rejections and a DHCP failure on one WPA3 guest network remain
  under investigation. Neither is claimed fixed by the scan/roaming changes.

- Heavy downloads and speed tests can cause packet drops, even without an
  AP switch. Not all traffic-related packet losses are resolved.
- Reconnecting after sleep can be slow. Deep sleep and hibernation are not
  fully validated on all systems.
- WPA2-Enterprise is experimental and has not been verified on hardware.
  Enterprise roaming, including FT-EAP, remains unsupported.

See the [1.2.0 release notes](https://github.com/JoMei9019-real/AirPort-RTW/releases/tag/v1.2.0) for the full release scope and
the [installation guide](INSTALLATION.md) for setup.

All supported driver boot arguments are listed in [BOOT-ARGS.txt](BOOT-ARGS.txt).
