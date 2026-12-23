#!/usr/bin/env python3
"""Run the production bounce-copy and generated PCI RX loop with a fake DMA slot."""
from pathlib import Path
import importlib.util
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('prepare_pci',root/'scripts/prepare-pci.py')
patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(patch)
driver = root/'rtw88-stable/drivers/net/wireless/realtek/rtw88'
pci = patch.prepare((driver/'pci.c').read_text())
rx = pci[pci.index('static u32 rtw_pci_rx_napi('):pci.index('static void rtw_pci_irq_recognized(')]
source = (root/'src/kext/AirPortRTW.cpp').read_text()
sync = source[source.index('size_t AirPortRTW::syncRxBounceForCpu('):source.index('void AirPortRTW::resumeTxIfStalled(')]
pre = r'''
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
using IOPhysicalAddress=uint64_t;
constexpr size_t capacity=11478;
uint8_t src[capacity],dst[capacity];
struct RTW88DMAEntry{void *orig_va=dst,*virt=src;size_t size=capacity;} entry;
bool locked=false;
void IOSimpleLockLock(int){assert(!locked);locked=true;}
void IOSimpleLockUnlock(int){assert(locked);locked=false;}
struct AirPortRTW{
 int _dmaLock=0;
 struct Index{RTW88DMAEntry *findPhys(uint64_t a){assert(locked);return a==1?&entry:nullptr;}} _dma;
 size_t syncRxBounceForCpu(IOPhysicalAddress,size_t,size_t);
} controller;
'''
mock = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t dma_addr_t;
#define min(a,b) ((a)<(b)?(a):(b))
#define WARN_ONCE(b,msg) (b)
enum {RTK_PCI_RX_BUF_SIZE=11478,RTW_RX_QUEUE_MPDU=0,RTK_PCI_RXBD_IDX_MPDUQ=0};
struct sk_buff{dma_addr_t cb[8];u8 *data;};
struct rtw_rx_pkt_stat{u32 pkt_len,drv_info_sz,shift,is_c2h,vif;};
struct ieee80211_rx_status{int x;};
struct napi_struct{int x;};
struct rtw_chip_info{u32 rx_pkt_desc_sz,rx_buf_desc_sz;};
struct rtw_dev{struct rtw_chip_info *chip;int dev,hw;};
struct rtw_pci_rx_ring{struct {u32 rp,wp,len;} r;struct sk_buff *buf[1];};
struct counters{uint64_t rx_sync_drops,rx_bytes_copied,rx_bytes_saved,rx_alloc_drops;};
struct rtw_pci{struct napi_struct napi;struct rtw_pci_rx_ring rx_rings[1];struct counters *pdev;};
extern size_t sync_slot(dma_addr_t,size_t,size_t);
extern u8 src[],dst[];
static int oom,parse_error,delivered,c2h,rearmed;
static struct sk_buff fresh;
#define rtw_pci_get_hw_rx_ring_nr(...) 1
#define rtw_pci_dma_check(...) ((void)0)
#define rtw88_dma_sync_rx_for_cpu(dev,dma,cap,desc) sync_slot(dma,cap,desc)
static void rtw_rx_query_rx_desc(struct rtw_dev *d,u8 *bytes,struct rtw_rx_pkt_stat *p,struct ieee80211_rx_status *s){
 u32 w=bytes[0]|(bytes[1]<<8)|(bytes[2]<<16)|((u32)bytes[3]<<24);
 *p=(struct rtw_rx_pkt_stat){(w&0x3fff)+parse_error,((w>>16)&15)*8,(w>>24)&3,bytes[8],0};
 s->x=1;
}
#define dev_alloc_skb(n) (oom?NULL:&fresh)
#define skb_put_data(s,b,n) assert((n)<=RTK_PCI_RX_BUF_SIZE&&!memcmp(src,b,n))
#define rtw_fw_c2h_cmd_rx_irqsafe(...) (++c2h)
#define skb_pull(...) ((void)0)
#define rtw_update_rx_freq_for_invalid(...) ((void)0)
#define rtw_rx_stats(...) ((void)0)
#define ieee80211_rx_napi(...) (++delivered)
#define rtw_pci_sync_rx_desc_device(...) (++rearmed)
#define rtw_write16(...) ((void)0)
'''
loop = r'''
void run_ring(void){
 struct rtw_chip_info chip={24,8};struct rtw_dev dev={&chip};
 struct counters c={0};struct rtw_pci pci={0};pci.pdev=&c;
 struct sk_buff slot={{1},dst};pci.rx_rings[0].r.len=1;pci.rx_rings[0].buf[0]=&slot;
 memset(src,0,RTK_PCI_RX_BUF_SIZE);src[0]=0xdc;src[1]=5;src[2]=4;src[3]=2;
 assert(rtw_pci_rx_napi(&dev,&pci,0,1)==1&&delivered==1);
 assert(c.rx_bytes_copied==1558&&c.rx_bytes_saved==9920);
 src[8]=1;src[1]=0;src[0]=12;rtw_pci_rx_napi(&dev,&pci,0,1);
 assert(c2h==1&&c.rx_bytes_copied==1558+256);
 oom=1;rtw_pci_rx_napi(&dev,&pci,0,1);assert(c.rx_alloc_drops==1);
 oom=0;parse_error=400;rtw_pci_rx_napi(&dev,&pci,0,1);
 parse_error=0;src[1]=63;rtw_pci_rx_napi(&dev,&pci,0,1);
 slot.cb[0]=2;rtw_pci_rx_napi(&dev,&pci,0,1);
 assert(c.rx_sync_drops==3&&rearmed==6&&delivered==1&&c2h==1);
}
'''
cases = r'''
extern "C" void run_ring();
extern "C" size_t sync_slot(uint64_t dma,size_t cap,size_t desc){
 return controller.syncRxBounceForCpu(dma,cap,desc);
}
int main(){
 memset(src,0x5a,capacity);
 for(size_t info=0;info<16;info++)for(size_t shift=0;shift<4;shift++){
  const size_t extra=24+info*8+shift;
  size_t lengths[]={0,1,16,128,255,1500,4096,capacity-extra,capacity-extra+1,16383};
  for(size_t len:lengths){
   memset(dst,0xaa,capacity);
   src[0]=len;src[1]=(len>>8)|0xc0;src[2]=info|0xf0;src[3]=shift|0xfc;
   size_t n=sync_slot(1,capacity,24);
   assert(!locked);
   if(len+extra>capacity){assert(!n);continue;}
   assert(n==std::max<size_t>(256,extra+len)&&!memcmp(dst,src,n));
   if(n<capacity)assert(dst[n]==0xaa);
  }
 }
 assert(!sync_slot(1,capacity+1,24)&&!sync_slot(1,capacity,12));
 assert(sync_slot(1,capacity,32)==capacity);
 run_ring();
 puts("PASS: bounded RX copy, all info/shift fields, PCI frame and C2H delivery, OOM, length guards and recycle");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path/'test.cpp').write_text(pre+sync+cases)
    (path/'rx.c').write_text(mock+rx+loop)
    opts = ['-fsanitize=address,undefined', '-g']
    subprocess.run([os.environ.get('CC','cc'), '-std=c11', *opts, '-c', 'rx.c', '-o', 'rx.o'], cwd=tmp, check=True)
    subprocess.run([os.environ.get('CXX','c++'), '-std=c++17', *opts, 'test.cpp', 'rx.o', '-o', 'test'], cwd=tmp, check=True)
    subprocess.run([str(path/'test')], check=True, timeout=30,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'})
