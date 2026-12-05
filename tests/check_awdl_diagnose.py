#!/usr/bin/env python3
"""Check discovery hints and ensure identifying binary properties stay local."""
import importlib.util
import plistlib
from pathlib import Path

path = Path(__file__).resolve().parents[1] / 'scripts/awdl-diagnose.py'
spec = importlib.util.spec_from_file_location('diagnose', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
def run(command):
    if command[0].endswith('sw_vers'):
        return b'ProductVersion: 26.1\nBuildVersion: TESTBUILD', 0
    if command[0].endswith('kmutil'):
        return b'IO80211FamilyLegacy (1200) UUID\nunrelated-kext', 0
    if command[0].endswith('ifconfig'):
        return b'awdl0: flags=1 mtu 0\n ether aa:bb:cc:dd:ee:ff\n status: inactive', 0
    entry = ({'DriverBuild':'test', 'AWDL_ACTION_RX':42,
              'AWDL_TX_LOCAL_MAC_PACKED':0xaabbccddeeff, 'AWDL_REJECT_FRAME':b'private', 'AWDL_RX_INFRA_BSSID':'private',
              'AWDL_LOCAL_AIRDROP_SERVICE_ID':'private', 'SSID':'private'}
             if command[-1] == 'AirPortRTW' else
             {'AirBridgeMode':'passive', 'AirBridgeFamilyVerified':False})
    return plistlib.dumps([entry]), 0
m.run = run
snapshot = m.snapshot()
assert snapshot['driver'] == [{'DriverBuild':'test', 'AWDL_ACTION_RX':42}]
assert snapshot['awdl0'] == {'present':True, 'mtu':0, 'status':'inactive'}
assert any('passive' in hint for hint in snapshot['hints'])
assert any('MTU 0' in hint for hint in snapshot['hints'])
assert 'TESTBUILD' in snapshot['macOS']
assert len(snapshot['loaded_wifi_kexts']) == 1
assert 'private' not in str(snapshot) and 'aa:bb:cc' not in str(snapshot)
m.run = lambda command: (b'', 1)
assert m.registry('AirPortRTW')['error'] == 'ioreg failed'
m.run = lambda command: (b'not a plist', 0)
assert m.registry('AirPortRTW')['error'] == 'invalid ioreg property list'
print('PASS: AWDL discovery report hints, version/build, identifier filtering and tool failures')
