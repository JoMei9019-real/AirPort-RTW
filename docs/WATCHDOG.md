# Wi-Fi watchdog diagnostics in 1.4.0 Beta 3

The watchdog starts **off**. It records possible Wi-Fi stalls while the Mac
is connected. It never resets the radio, forces a reconnect, sends test
traffic or changes Bluetooth settings. Existing queue handling stays active.

## Run a test in Terminal

Install only `AirPortRTW.kext` in your EFI and boot the new driver. Keep the
included `rtw-watchdog` executable in the extracted folder on macOS. In
Terminal, change to that folder. Confirm the loaded build is `1.4.0-beta.3`.

```sh
ioreg -r -c AirPortRTW -l -w0 | grep '"DriverBuild"'
sudo ./rtw-watchdog on
./rtw-watchdog status
```

Wait for `state=observing`, then reproduce the problem. Keep the workload
running for at least 90 seconds if possible. Save the status while the issue
is happening. The output contains counters and timing, without network names,
hardware addresses or credentials.

```sh
./rtw-watchdog status > "$HOME/Downloads/RTW-watchdog.txt"
sudo ./rtw-watchdog off
```

| Command | Effect |
| --- | --- |
| `./rtw-watchdog status` | Read the last published snapshot without administrator privileges. This is also the default command. |
| `sudo ./rtw-watchdog on` | Enable monitoring now. Repeating it keeps the current measurement. |
| `sudo ./rtw-watchdog off` | Stop monitoring and clear the active measurement. Keep cumulative counts and the last warning. |
| `sudo ./rtw-watchdog reset` | Clear only the watchdog's counters, warning and active measurement. Keep its enabled state. |

## Enable on boot

Append `-rtwwatchdog` to the existing OpenCore `boot-args` and restart. See
[BOOT-ARGS.txt](BOOT-ARGS.txt) for the location. The flag takes no value.
Terminal changes last until the next driver load and never write NVRAM.
For example, with the flag present, `off` stops monitoring until you run
`on` or restart the Mac. Remove the flag to restore the default at boot.

## Read the results

The driver uses its existing five-second timer. The first 30 seconds of each
eligible measurement are a warm-up. `waiting` indicates that the link or
radio is unavailable for measurement. A link change, scan, sampled AWDL
off-channel interval, power transition, counter reset or long sampling gap
starts a fresh measurement. The first sample after a break sets a baseline.

| Warning | Evidence |
| --- | --- |
| `tx-stall` | Fewer than 96 free transmit slots, pending work or a stalled queue, and no progress reclaiming slots for 15 seconds. |
| `rx-silence` | No increase in the received frame counter, including beacons, for 60 seconds. |
| `tx-no-delivery` | At least eight submitted frames over an interval of at least 60 seconds, other RX activity, and no delivered data. A 20-second gap in sending ends the observation. |

A sustained condition counts once. A changed reason or a new episode produces
another warning. The current state and the last warning are separate.
`last_alert_uptime_ms` is measured in milliseconds on the driver's monotonic
clock. Use `alerts` to tell whether a warning has ever been recorded since
the last reset or driver load. To read the same values without the tool:

```sh
ioreg -r -c AirPortRTW -l -w0 | grep '"WATCHDOG_'
```

A warning is a clue. One-way traffic can produce `tx-no-delivery` on a
healthy network. Frequent scans can interrupt a measurement. A TCP timeout
can also occur while other data keeps arriving and no warning is raised.
Include the workload and approximate time when sharing the status.

Based on the [association monitor by aezrie](https://github.com/aezrie/AirPort-RTW/commit/274086527cb82926f75c5a00df65e6277f1f1249).
