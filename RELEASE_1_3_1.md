# AirPort-RTW 1.3.1

This update focuses on Wi-Fi stability during large downloads. No new boot arguments are required.

## What changed

- **Sending data.** The driver rechecks available space before pausing and resumes queued packets sooner when the card can accept more data.
- **Receiving data.** The driver limits how long out-of-order frames wait for missing packets and handles the optional HT Control field in Wi-Fi data frames.
- **Memory use.** The driver reuses DMA buffers and avoids copying unused portions of receive buffers.
- **Channel changes.** AWDL discovery now stays on the current Wi-Fi channel by default. You can keep `-rtwnoawdlhop` if it is already in your configuration.
- **Bluetooth coexistence.** Removed a redundant startup call. The driver keeps the card's hardware coexistence setting.

## Known limitations

Heavy uploads and downloads running together can still cause high latency and packet drops. Background Wi-Fi scans may briefly reduce throughput. A fix for reported stalls on some 5 GHz networks has yet to be confirmed. WPA2-Enterprise remains experimental.

## Update

Back up your EFI, extract `AirPortRTW-1.3.1.zip`, replace `AirPortRTW.kext` in `EFI/OC/Kexts/` and restart. Keep your working Wi-Fi dependencies. The ZIP includes the kext and `BOOT-ARGS.txt`. [Installation guide](https://github.com/JoMei9019-real/AirPort-RTW/blob/v1.3.1/docs/INSTALLATION.md)

If Bluetooth switches off on macOS Tahoe 26.7.5, see the [RTL8821CE Bluetooth notes](https://github.com/JoMei9019-real/AirPort-RTW/blob/v1.3.1/README.md#bluetooth-on-macos-tahoe-2675).

## Credits

Thanks to [khhv4allmylife](https://github.com/khhv4allmylife) for the [DMA buffer and address lookup work](https://github.com/JoMei9019-real/AirPort-RTW/commit/5902ba3735a2b824d1b2ef162bea768ac59006cf), [Emilelu](https://github.com/JoMei9019-real/AirPort-RTW/pull/9) for flagging the Bluetooth coexistence override, and [arifianilhamnrr](https://github.com/arifianilhamnrr) for testing and sharing detailed Wi-Fi diagnostics.
