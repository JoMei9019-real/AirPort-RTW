#!/usr/bin/env python3
"""Read-only AWDL discovery snapshot. Does not enable experimental modes."""
import argparse
import datetime
import json
import platform
import plistlib
import re
import subprocess
import time


def run(command):
    try:
        result = subprocess.run(command, capture_output=True, timeout=20, check=False)
        return result.stdout, result.returncode
    except (OSError, subprocess.TimeoutExpired):
        return b'', -1


def registry(class_name):
    data, status = run(['/usr/sbin/ioreg', '-a', '-r', '-c', class_name])
    if status:
        return {'error': 'ioreg failed', 'status': status}
    try:
        entries = plistlib.loads(data)
    except (ValueError, plistlib.InvalidFileException):
        return {'error': 'invalid ioreg property list'}
    # Deliberately omit binary frame samples, MACs, service IDs and names.
    # Selected scalar properties preserve state and packet counters only.
    def selected(entry):
        output = {}
        for key, value in entry.items():
            if key not in ('DriverBuild', 'AirBridgeMode', 'AirBridgeFamilyVerified',
                           'AirBridgeActionStage', 'AirBridgeActionSample') and not key.startswith('AWDL_'):
                continue
            if re.search(r'ADDRESS|BSSID$|MAC(?:_|$)|SERVICE_ID|FRAME$', key):
                continue
            if isinstance(value, (bool, int, str)):
                output[key] = value
        return output
    return [selected(entry) for entry in entries if isinstance(entry, dict)]


def snapshot():
    version, _ = run(['/usr/bin/sw_vers'])
    loaded, status = run(['/usr/bin/kmutil', 'showloaded'])
    interface, if_status = run(['/sbin/ifconfig', 'awdl0'])
    interface_text = interface.decode(errors='replace')
    mtu = re.search(r'\bmtu (\d+)', interface_text)
    link = re.search(r'\bstatus: (\w+)', interface_text)
    driver = registry('AirPortRTW')
    bridge = registry('RTWAirBridge')
    hints = []
    if driver == []:
        hints.append('AirPortRTW service missing: verify the loaded kext and PCI attachment.')
    if bridge == []:
        hints.append('AirBridge service missing: verify the paired kext and OpenCore load order.')
    for item in bridge if isinstance(bridge, list) else []:
        if item.get('AirBridgeMode') == 'passive':
            hints.append('AirBridge is passive. Native Apple peer processing is not enabled. '
                         'For the documented Beta 27+ test use sudo ./rtw88-roam --airbridge observe; '
                         'rollback: sudo ./rtw88-roam --airbridge passive.')
        if item.get('AirBridgeMode') == 'unsupported-family':
            hints.append('Loaded Legacy family is unsupported; keep the UUID gate intact.')
    if if_status:
        hints.append('awdl0 missing: AWDL virtual interface creation has not completed.')
    elif mtu and int(mtu[1]) == 0:
        hints.append('awdl0 has MTU 0: the native interface is not ready for data.')
    return {
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'macOS': version.decode(errors='replace').strip(),
        'loaded_status': status,
        'loaded_wifi_kexts': [line.strip() for line in loaded.decode(errors='replace').splitlines()
                              if re.search(r'IO80211Family|AirPortRTW|AirBridge|IOSkywalk', line)],
        'awdl0': {'present': if_status == 0, 'mtu': int(mtu[1]) if mtu else None,
                  'status': link[1] if link else None},
        'driver': driver, 'bridge': bridge, 'hints': hints,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--duration', type=int, default=0, choices=range(0, 121), metavar='0..120',
                        help='sample every five seconds while AirDrop is open')
    args = parser.parse_args()
    if platform.system() != 'Darwin':
        parser.error('run this on the macOS machine with the RTL8821CE')
    started = time.monotonic()
    samples = []
    while True:
        samples.append(snapshot())
        remaining = args.duration - (time.monotonic() - started)
        if remaining <= 0:
            break
        time.sleep(min(5, remaining))
    print(json.dumps({'format': 'airport-rtw-awdl-discovery-v1', 'samples': samples}, indent=2))


if __name__ == '__main__':
    main()
