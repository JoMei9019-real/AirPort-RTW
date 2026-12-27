# AirPort-RTW 1.4.0 Beta 1

A Wi-Fi driver for supported Realtek PCIe cards on x86_64 Hackintosh systems.
It works with the normal macOS Wi-Fi menu.

**Test build for WPA2-Personal and experimental 802.11r Fast Transition.**
On a mixed WPA2/WPA3 access point this beta deliberately uses **WPA2 only**,
including after reconnecting. This gives up SAE protection on those connections.
Use a WPA3-only access point if you need SAE. Pure WPA3 continues to use SAE and PMF.
See the [roaming test guide](docs/ROAMING.md) for counters and limitations.

The 1.3.2 Beta 1 changes to queueing, roaming and channel selection remain in place.
The changes adapt [AbyanDimas’s HP 14s work](https://github.com/AbyanDimas/AirPort-RTW/commit/fb72eaf6f39566c9af55cd6915d1bc8bcfd9291a)
for this branch. Performance on the RTL8821CE still needs hardware testing.
A larger queue can raise latency during uploads. Compare both ping and
`TX_QUEUE_DROPS` under the same load before drawing conclusions.

The beta also adds directed hidden-network scans, country-dependent scan
flags and IORegistry measurements for channel width and Bluetooth coexistence.
Enhanced Open (OWE) is recognized but remains unsupported.

[Stable download 1.3.1](https://github.com/JoMei9019-real/AirPort-RTW/releases/tag/v1.3.1)
· [Installation guide](docs/INSTALLATION.md)
· [Stable release notes](RELEASE_1_3_1.md)

## What it does

- Connect to Wi-Fi through macOS, without a separate connection app.
- Use Private Wi-Fi Address in macOS Wi-Fi settings on supported setups.
- Use WPA2-Personal with CCMP, including PSK, PSK-SHA256 and FT-PSK.
  Required protected management frames (PMF) use BIP-CMAC-128.
- Use WPA3-Personal on WPA3-only access points. Roaming between compatible
  WPA3-only access points uses a fresh SAE exchange.
- Automatically switch between compatible access points on the same network.
  This is useful when moving around a home with several access points or repeaters.
- Prefer 5 GHz when its signal is strong enough, and use 2.4 GHz when needed.
- Use supported **802.11k and 802.11v** features to find nearby access points
  and consider switch suggestions from the router.

Roaming can interrupt traffic. Fast Transition requires compatible FT-PSK
access points in one mobility domain. Over-the-air FT needs hardware testing.
The driver also retains ordinary roaming and experimental 802.11k/v support.

## Supported hardware

| Card | PCI vendor:device IDs | Status |
| --- | --- | --- |
| RTL8821CE | `10ec:c821`, `10ec:b821` | Supported |
| RTL8822BE | `10ec:b822` | Supported |
| RTL8822CE | `10ec:c822`, `10ec:c82f` | Supported |
| RTL8814AE | `10ec:8813` | Experimental; needs hardware testing |

RTL8812AE, USB and SDIO adapters are not supported. A listed card does not
guarantee compatibility with every laptop or EFI configuration.

## Install or update

1. Back up your working EFI folder and keep a way to restore it.
2. For this beta, extract **AirPortRTW-1.4.0-beta.1.zip** from the build artifacts.
   Keep a bootable backup of the working EFI before changing the kext.
   The ZIP contains the kext and `BOOT-ARGS.txt`. Guides are available online.
   The “Source code” downloads do not contain a ready-to-use driver.
3. Follow the [installation guide](docs/INSTALLATION.md) for your macOS version.
   Ventura uses the system Wi-Fi components. Sonoma, Sequoia and Tahoe need
   additional compatible legacy Wi-Fi components.
4. Put `AirPortRTW.kext` in `EFI/OC/Kexts/` and enable it in OpenCore under
   **Kernel → Add**. Disable older `rtw88.kext` or duplicate AirPortRTW copies.
5. Restart and connect from the macOS Wi-Fi menu.

If AirPortRTW already works on your current macOS version, replace its kext
and keep your working dependencies.

To check which build is loaded, run this in Terminal:

```sh
ioreg -r -c AirPortRTW -l | grep DriverBuild
```

For this beta, the result should show `1.4.0-beta.1`.

## Bluetooth on macOS Tahoe 26.7.5

If Bluetooth switches itself off after an update, see
[Emilelu’s BlueToolFixup-Fix26 2.7.3 release](https://github.com/Emilelu/BlueToolFixup-Fix26/releases/tag/v2.7.3-fix26)
and the [setup instructions](https://github.com/Emilelu/BlueToolFixup-Fix26#install).
This optional Bluetooth kext is separate from AirPortRTW. If Bluetooth already
works, keep your current setup.

On one RTL8821CE system (Bluetooth USB ID `0bda:b00a`, macOS build `25G450`),
Bluetooth worked again after `bluetoothExternalDongleFailed` changed from
`01` to `00` with BlueToolFixup-Fix26 loaded. The effect of the kext
change alone is unknown.

Before changing anything, back up your EFI and check your current NVRAM values
with these read-only commands.

```sh
nvram bluetoothExternalDongleFailed
nvram bluetoothInternalControllerInfo
```

The [fork’s NVRAM guide](https://github.com/Emilelu/BlueToolFixup-Fix26#required-nvram-not-boot-arguments)
specifies one zero byte for the first value and 14 zero bytes for the second.
If you try the fork, extract `BlueToolFixup-kext.zip`, replace your existing
`BlueToolFixup.kext` and keep a single entry after Lilu in OpenCore.

## Turn off automatic roaming

Automatic roaming is enabled by default. To turn it off, add
**`-rtwnoautoroam`** to **NVRAM → Add → 7C436110-AB2A-4BBB-A880-FE41995C9F82 → boot-args**
in your OpenCore `config.plist`, keeping your existing arguments, then restart.
Remove this argument and restart to enable automatic roaming again.
All six supported driver arguments are listed in [BOOT-ARGS.txt](docs/BOOT-ARGS.txt).

## Known limitations

- This beta never selects SAE on a mixed access point. FT over the distribution
  system, FT-SAE and FT-Enterprise are outside this build.
- Some WPA3 attempts may receive an SAE rejection before a later attempt
  succeeds. A WPA3 guest network also failed to obtain an IP address in one
  setup. These separate issues remain open.
- **Heavy uploads and downloads at the same time** can still cause packet
  drops and high latency. Background Wi-Fi scans can briefly reduce throughput.
- Some 5 GHz networks have shown connection stalls despite a Wi-Fi connection.
  A fix for these reports has yet to be confirmed.
- Reconnecting after sleep can be slow. Deep sleep and hibernation are not
  fully reliable on all systems.
- WPA2-Enterprise is experimental and has not been verified on hardware.
  WPA3-Enterprise and pure pairwise TKIP are not supported.
- AirDrop and full Continuity support are not provided by this release.
- RTL8814AE support still needs testing on a physical card.

See [roaming and diagnostics](docs/ROAMING.md) for advanced settings, logs,
and details about what has been tested.

## Help and development

When [reporting a problem](https://github.com/JoMei9019-real/AirPort-RTW/issues),
include your Wi-Fi card, macOS version, loaded build, and steps to reproduce it.
Logs help; remove private information before sharing them.

Developers can use the [build guide](docs/BUILDING.md). Development continues
on `1.0.0-beta`; use a published release for normal installation.

AirPort-RTW builds on Feixiao's rtw88 macOS port and native IO80211 work from
the RTL88WiFi / AirPort_RTW88 projects. See [NOTICE.md](NOTICE.md) and the
license notices in the source files.
