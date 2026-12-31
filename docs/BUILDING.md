# Building AirPort-RTW

Building is intended for developers on macOS with Xcode Command Line Tools.
Users installing the driver can use prebuilt release downloads instead.

From the repository root:

```sh
./scripts/bootstrap-deps.sh
make airport
```

The kext is written to `build/out/AirPortRTW.kext`. The bootstrap script obtains
MacKernelSDK, the pinned Linux rtw88 hardware core and required firmware.
The firmware is embedded in the resulting bundle.

The build currently targets x86_64 and the Ventura-era IO80211FamilyLegacy ABI.
The scripts and Makefile are authoritative for dependency revisions and compiler
flags; do not substitute a different hardware-core revision without validation.

## Package the beta locally

The beta ZIP contains `AirPortRTW.kext`, `BOOT-ARGS.txt` and the optional
`rtw-watchdog` command. Run the following after `make airport` on macOS.

```sh
xcrun clang -Wall -Wextra -Werror -arch x86_64 -mmacosx-version-min=13.0 ctl/rtw-watchdog.c -framework IOKit -framework CoreFoundation -o build/out/rtw-watchdog
codesign --force --sign - --timestamp=none build/out/rtw-watchdog
codesign --verify --strict build/out/rtw-watchdog
python3 scripts/package-release.py
```

The packaging script writes `build/AirPortRTW-1.4.0-beta.3.zip` and a separate
SHA-256 file. It checks the kext and watchdog versions, roaming counters, PCIe
diagnostics and license notices. The native workflow also builds
`ctl/roam-test.c` for developer checks. That helper stays outside the ZIP.

Host regression checks live in `tests/`. Native CI inspects the bundle and
checks the compiled IOCTL stack budgets. Testing on a physical card is
still necessary to evaluate wireless behavior.

Preserve the SPDX and copyright notices and the acknowledgements in
[NOTICE.md](../NOTICE.md) when redistributing source or builds.
