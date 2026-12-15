#!/usr/bin/env python3
"""Apply macOS TX serialization and bounded RX synchronization to the pinned PCI translation unit.

The dependency checkout stays unchanged. Fail closed if the reviewed function
changes; do not silently compile an unprotected upstream version.
"""
from pathlib import Path
import argparse
import hashlib

# d029a677c49266fad86750714eb5612becd134d3, pci.c
SOURCE_SHA256 = '15b3a8225f4b0648c4587b4c8f3f1146a0110a5f47295759306bfde9e1335e20'


def prepare(source):
    if hashlib.sha256(source.encode()).hexdigest() != SOURCE_SHA256:
        raise ValueError('PCI source differs from the reviewed pinned revision')
    start = source.index('static int rtw_pci_tx_write_data(')
    end = source.index('\nstatic int rtw_pci_write_data_rsvd_page', start)
    function = source[start:end]
    lock = '\tspin_lock_bh(&rtwpci->irq_lock);\n'
    assert function.count(lock) == 1
    function = function.replace(lock + '\n', '', 1)
    function = function.replace('\tring = &rtwpci->tx_rings[queue];', '''\t/* macOS has independent data, scan-null and management producers.
\t * Protect slot selection, descriptor fill and queue publication together.
\t * This port's irq_lock is a sleepable IORecursiveLock, including while
\t * mapping DMA; it is not a native Linux spinlock. Reclamation/doorbells
\t * use the same lock and cannot observe a partially published slot. */
\tspin_lock_bh(&rtwpci->irq_lock);
\tring = &rtwpci->tx_rings[queue];''', 1)
    function = function.replace('''\telse if (!avail_desc(ring->r.wp, ring->r.rp, ring->r.len))
\t\treturn -ENOSPC;''', '''\telse if (!avail_desc(ring->r.wp, ring->r.rp, ring->r.len)) {
\t\tspin_unlock_bh(&rtwpci->irq_lock);
\t\treturn -ENOSPC;
\t}''', 1)
    function = function.replace('''\tif (dma_mapping_error(&rtwpci->pdev->dev, dma))
\t\treturn -EBUSY;''', '''\tif (dma_mapping_error(&rtwpci->pdev->dev, dma)) {
\t\tspin_unlock_bh(&rtwpci->irq_lock);
\t\treturn -EBUSY;
\t}''', 1)
    assert function.index(lock) < function.index('avail_desc(') < function.index('get_tx_buffer_desc(')
    assert function.count('spin_unlock_bh(&rtwpci->irq_lock);') == 3
    # Count only published BE descriptors and actual completion dequeues.
    publish = '\tset_bit(queue, rtwpci->tx_queued);'
    function = function.replace(publish, publish + """
\tif (queue == RTW_TX_QUEUE_BE)
\t\t__atomic_fetch_add(&rtwpci->pdev->be_posted, 1, __ATOMIC_RELAXED);""")
    source = source[:start] + function + source[end:]
    isr = source.index('static void rtw_pci_tx_isr(')
    dequeue = source.index('\t\ttx_data = rtw_pci_get_tx_data(skb);', isr)
    source = source[:dequeue] + """\t\tif (hw_queue == RTW_TX_QUEUE_BE)
\t\t\t__atomic_fetch_add(&rtwpci->pdev->be_reclaimed, 1, __ATOMIC_RELAXED);
""" + source[dequeue:]

    # Only the completed RX slot uses a partial CPU sync. Recycle the full
    # mapping on every path, including malformed descriptors and OOM.
    rx = source.index('static u32 rtw_pci_rx_napi(')
    a = source.index('\t\tdma_sync_single_for_cpu(', rx)
    b = source.index('\t\trx_desc = skb->data;', a)
    source = source[:a] + """\t\tsize_t synced = rtw88_dma_sync_rx_for_cpu(rtwdev->dev, dma,
\t\t\t\t\tRTK_PCI_RX_BUF_SIZE, pkt_desc_sz);
\t\tif (!synced || synced < pkt_desc_sz || synced > RTK_PCI_RX_BUF_SIZE) {
\t\t\t__atomic_fetch_add(&rtwpci->pdev->rx_sync_drops, 1, __ATOMIC_RELAXED);
\t\t\tgoto next_rp;
\t\t}
\t\t__atomic_fetch_add(&rtwpci->pdev->rx_bytes_copied, synced, __ATOMIC_RELAXED);
\t\t__atomic_fetch_add(&rtwpci->pdev->rx_bytes_saved,
\t\t\t\t   RTK_PCI_RX_BUF_SIZE - synced, __ATOMIC_RELAXED);
""" + source[b:]
    a = source.index('\t\tnew = dev_alloc_skb(new_len);', rx)
    b = source.index('\t\t/* put the DMA data', a)
    return source[:a] + """\t\tif (new_len > synced) {
\t\t\t__atomic_fetch_add(&rtwpci->pdev->rx_sync_drops, 1, __ATOMIC_RELAXED);
\t\t\tgoto next_rp;
\t\t}
\t\tnew = dev_alloc_skb(new_len);
\t\tif (WARN_ONCE(!new, "rx routine starvation\\n")) {
\t\t\t__atomic_fetch_add(&rtwpci->pdev->rx_alloc_drops, 1, __ATOMIC_RELAXED);
\t\t\tgoto next_rp;
\t\t}

""" + source[b:]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    result = prepare(args.source.read_text())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(result)
