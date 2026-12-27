#!/usr/bin/env python3
"""Keep the Bluetooth maintenance and beta packaging checks."""

from pathlib import Path

root = Path(__file__).resolve().parents[1]
iface = (root / "src/kext/RTW88IEEE80211.cpp").read_text()
compat = (root / "src/compat/rtw88_compat.c").read_text()
workflow = (root / ".github/workflows/native-build.yml").read_text()

assert "rtwdev->coex.stat.wl_under_ips" in compat
assert "rtwdev->coex.stat.wl_under_lps" in compat
assert "rtw88_disable_watchdog_work = true" in compat
assert "rtw_coex_wl_status_check(rtwdev)" in compat
assert "rtw_coex_query_bt_hid_list(rtwdev)" in compat
assert "rtw_coex_active_query_bt_info(rtwdev)" in compat
assert "cancel_delayed_work_sync(&g_coex_maintenance_work)" in compat
assert "rtw88_coex_maintenance_worker" in compat
assert "rtw88_coex_maintenance_start();" in iface
stop = iface[iface.index("void RTW88IEEE80211::stop()"):]
assert stop.index("rtw88_coex_maintenance_stop();") < stop.index("rtw_pci_remove(_pcidev)")
assert "AirPortRTW-1.4.0-beta.1.zip" in workflow
assert "actions/upload-artifact@v4" in workflow
assert "gh release" not in workflow and "contents: write" not in workflow
assert "scripts/package-release.py" in workflow
print("PASS: BT coexistence maintenance, drain before PCI teardown, artifact-only beta build")

# Exercise the exact package check before a native build is available.
import runpy
verify_args = runpy.run_path(str(root / 'scripts/package-release.py'))['verify_boot_args']
boot_args = (root / 'docs/BOOT-ARGS.txt').read_text()
verify_args(boot_args)
for changed in (boot_args.replace('-rtwnoft', ''), boot_args + '\n-rtwunknown\n'):
    try:
        verify_args(changed)
    except AssertionError:
        continue
    raise AssertionError('package check missed an inconsistent boot argument')
print('PASS: documented and parsed driver options match the beta package')
