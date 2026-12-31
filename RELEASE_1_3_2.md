# AirPort-RTW 1.3.2

This release corrects PCIe register access, improves Wi-Fi scanning and roaming, and adds an optional tool for diagnosing stalled connections. No new boot arguments are required.

## What changed

- **PCIe and timers.** The driver now locates the PCI Express registers on each card. On the RTL8821CE it checks support before changing the completion timeout setting and reads back the result. A timer can no longer restart itself while the driver is stopping it synchronously.
- **Wi-Fi under load.** The driver can queue more outgoing packets and resume transmission sooner. Heavy simultaneous uploads and downloads can still increase latency.
- **Roaming and scans.** A strong 5 GHz connection can skip unnecessary background scans and decline certain requests to switch to 2.4 GHz. The driver also handles hidden networks, country-specific channel rules and 40/80 MHz channel widths more carefully.
- **Diagnostics.** The optional watchdog records signs of a stalled connection. It starts off and never restarts Wi-Fi. IORegistry also reports the PCIe setup result, channel width and Bluetooth coexistence information.

## Update

Back up your working EFI. Extract `AirPortRTW-1.3.2.zip`, replace `AirPortRTW.kext` in `EFI/OC/Kexts/` and restart. Keep your working Wi-Fi dependencies. Leave `BOOT-ARGS.txt` and `rtw-watchdog` outside the EFI.

[Installation guide](https://github.com/JoMei9019-real/AirPort-RTW/blob/v1.3.2/docs/INSTALLATION.md) · [Watchdog commands](https://github.com/JoMei9019-real/AirPort-RTW/blob/v1.3.2/docs/WATCHDOG.md) · [Boot arguments](https://github.com/JoMei9019-real/AirPort-RTW/blob/v1.3.2/docs/BOOT-ARGS.txt)

## Testing and limitations

On one RTL8821CE system, the pre-release driver verified the PCIe setting, resumed from sleep, handled Wi-Fi toggling and completed two simultaneous speed tests. Bluetooth worked again after a separate `RealtekBluetoothFirmware` update. Bluetooth audio under heavy Wi-Fi load was not tested. We have yet to confirm whether this release resolves the reported stalls on some 5 GHz networks. WPA2-Enterprise remains experimental.

## Credits

Thanks to [AbyanDimas](https://github.com/AbyanDimas/AirPort-RTW/commit/fb72eaf6f39566c9af55cd6915d1bc8bcfd9291a) for the HP 14s improvements, [aezrie](https://github.com/aezrie/AirPort-RTW/commit/274086527cb82926f75c5a00df65e6277f1f1249) for the original watchdog, and [kodeaqua](https://github.com/kodeaqua/AirPort-RTW) for the [PCIe helpers](https://github.com/kodeaqua/AirPort-RTW/commit/6a3297069974b1ecdaf8264bfc6ae53210a67199) and [timer fix](https://github.com/kodeaqua/AirPort-RTW/commit/0ba36312c6191e3b1fdd6091df2d19e5a2f08a0f). Thanks to everyone who tested builds and shared logs.
