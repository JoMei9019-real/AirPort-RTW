#!/usr/bin/env python3
"""Exercise the actual PCI config shims against a simulated conventional space."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
header = (root/'src/compat/linux/pci.h').read_text()
pci = header[header.index('struct pci_dev {'):header.index('static inline void *pci_ioremap_bar')]
controller = (root/'src/kext/AirPortRTW.cpp').read_text()
for name in ('PCIE_CAP_OFFSET', 'PCIE_LINK_CONTROL_VALID', 'PCIE_TIMEOUT_STATUS'):
    assert f'setProperty("{name}"' in controller
assert controller.index('_ieee80211->start()') < controller.index('setProperty("PCIE_CAP_OFFSET"')
pre = r'''
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64, resource_size_t;
struct device { int dummy; };
#define PCI_DEVICE_ID_RTL8821C 0xc821
'''
cases = r'''
static u8 space[256];
static struct pci_dev dev;
static struct pci_ops_rtw88 ops;
struct pci_ops_rtw88 *rtw88_pci_io_ops = &ops;
static int base, last_rd, last_wr, writes, reads;
static int fail_at, reject_write, ignore_write;

static int find_cap(struct pci_dev *d, int id) {
    assert(d == &dev && id == PCI_CAP_ID_EXP);
    return base;
}
static void store16(int off, u16 v) { memcpy(space+off, &v, 2); }
static u16 value16(int off) { u16 v; memcpy(&v, space+off, 2); return v; }
static int load(struct pci_dev *d, int off, void *val, int len) {
    assert(d == &dev && off >= 0 && off <= 256-len && off % len == 0);
    ++reads; last_rd = off;
    if (off == fail_at) return -1;
    memcpy(val, space+off, len);
    return 0;
}
static int read8(struct pci_dev *d,int off,u8 *v) {return load(d,off,v,1);}
static int read16(struct pci_dev *d,int off,u16 *v) {return load(d,off,v,2);}
static int read32(struct pci_dev *d,int off,u32 *v) {return load(d,off,v,4);}
static int write16(struct pci_dev *d,int off,u16 v) {
    assert(d == &dev && off >= 0 && off <= 254 && !(off & 1));
    ++writes; last_wr = off;
    if (reject_write) return -1;
    if (!ignore_write) store16(off, v);
    return 0;
}
static void reset(int cap) {
    memset(&dev,0,sizeof(dev)); dev.device = PCI_DEVICE_ID_RTL8821C;
    memset(space,0,sizeof(space)); base=cap;
    last_rd = last_wr = fail_at = -1;
    reads = writes = reject_write = ignore_write = 0;
    store16(0x10,0x1234); store16(0x28,0x4000);
    if (cap>=0x40 && cap<=0xd4) {
        space[cap]=PCI_CAP_ID_EXP; space[cap+2]=2;
        store16(cap+0x10,0x101); store16(cap+0x24,0x10); store16(cap+0x28,0x4240);
    }
}
static int disable_timeout(void) {
    return pcie_capability_set_word(&dev,PCI_EXP_DEVCTL2,PCI_EXP_DEVCTL2_COMP_TMOUT_DIS);
}
int main(void) {
    ops.pci_find_capability=find_cap;
    ops.read_config_byte=read8; ops.read_config_word=read16;
    ops.read_config_dword=read32; ops.write_config_word=write16;
    u16 v=0;
    for (int cap=0x40;cap<=0xd4;cap+=4) {
        reset(cap);
        assert(!pcie_capability_read_word(&dev,PCI_EXP_LNKCTL,&v));
        assert(last_rd==cap+0x10 && v==0x101 && dev.pcie_link_control_valid);
        assert(!disable_timeout() && writes==1 && last_wr==cap+0x28 && last_rd==last_wr);
        assert(dev.pcie_cap_offset==cap && !strcmp(dev.pcie_timeout_status,"verified"));
        assert(value16(cap+0x28)==0x4250 && value16(0x28)==0x4000 && value16(0x10)==0x1234);
        assert(!disable_timeout() && writes==1 && !strcmp(dev.pcie_timeout_status,"already-set"));
        assert(!pcie_capability_clear_word(&dev,PCI_EXP_DEVCTL2,0x10));
        assert(value16(cap+0x28)==0x4240 && writes==2);
    }
    const int invalid[]={-1,0,0x10,0x41,0xd8,0xfc,0x100,INT_MAX};
    for (unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);i++) {
        reset(invalid[i]); assert(disable_timeout()!=0 && !writes);
    }
    reset(0x70); space[0x72]=1;
    assert(!pcie_capability_read_word(&dev,PCI_EXP_LNKCTL,&v));
    assert(disable_timeout()!=0 && !writes);
    reset(0x70); space[0x71]=0x90; assert(disable_timeout()!=0 && !writes);
    reset(0x70); space[0x70]=0x05; assert(disable_timeout()!=0 && !writes);
    reset(0x70); store16(0x94,0);
    assert(disable_timeout()!=0 && !writes && !strcmp(dev.pcie_timeout_status,"unsupported"));
    reset(0x70); memset(space+0x94,0xff,4); assert(disable_timeout()!=0 && !writes);
    reset(0x70); store16(0x98,0xffff); assert(disable_timeout()!=0 && !writes);
    reset(0x70); fail_at=0x98; assert(disable_timeout()!=0 && !writes);
    reset(0x70); reject_write=1;
    assert(disable_timeout()!=0 && writes==1 && !strcmp(dev.pcie_timeout_status,"write-failed"));
    reset(0x70); ignore_write=1;
    assert(disable_timeout()!=0 && writes==1 && !strcmp(dev.pcie_timeout_status,"readback-failed"));
    reset(0x70); fail_at=0x80; v=42;
    assert(pcie_capability_read_word(&dev,PCI_EXP_LNKCTL,&v)!=0 && !v && !dev.pcie_link_control_valid);
    reset(0x70); u8 b; u32 w;
    assert(pci_read_config_byte(&dev,0x719,&b)!=0 && b==0xff);
    assert(pci_read_config_word(&dev,0x128,&v)!=0 && pci_write_config_word(&dev,0x128,0x10)!=0);
    assert(pci_read_config_dword(&dev,-4,&w)!=0 && pci_read_config_word(&dev,1,&v)!=0);
    assert(pci_read_config_dword(&dev,254,&w)!=0 && !reads && !writes);
    assert(!pci_read_config_byte(&dev,255,&b) && !pci_read_config_word(&dev,254,&v));
    assert(!pci_read_config_dword(&dev,252,&w));
    assert(pcie_capability_read_word(&dev,INT_MAX,&v)!=0 && !v);
    assert(pcie_capability_set_word(&dev,0,1)!=0 && !writes);
    rtw88_pci_io_ops=NULL; assert(disable_timeout()!=0 && !writes);
    puts("PASS: PCIe relative offsets, alignment, version, support, readback and failed I/O");
}
'''
with tempfile.TemporaryDirectory() as d:
    for language,compiler,std in [('c',os.getenv('CC','cc'),'c11'), ('c++',os.getenv('CXX','c++'),'c++17')]:
        exe = str(Path(d)/'pci')
        subprocess.run([compiler, '-x', language, '-std='+std, '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-function','-o',exe,'-'],input=pre+pci+cases,text=True,check=True)
        subprocess.run([exe],check=True,timeout=10)
