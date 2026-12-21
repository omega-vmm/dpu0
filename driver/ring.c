// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * The CPU port's and the controlq's split virtqueues, and the
 * representors' datapath on them.
 */

#include "dpu.h"

static struct device *dpu_dev(struct dpu_ring *r)
{
	return &r->dpu->pdev->dev;
}

/* Descriptor `id`, the next after it id + 1 with DESC_F_NEXT. */
void dpu_ring_desc(struct dpu_ring *r, u16 id, dma_addr_t addr,
		   u32 len, u16 flags)
{
	struct dpu_desc *d = &r->desc[id];

	d->addr = cpu_to_le64(addr);
	d->len = cpu_to_le32(len);
	d->flags = cpu_to_le16(flags);
	d->next = cpu_to_le16(id + 1);
}

/* Makes the chain from descriptor `id` available. */
void dpu_ring_post(struct dpu_ring *r, u16 id, dma_addr_t addr,
		   u32 len, u16 flags)
{
	dpu_ring_desc(r, id, addr, len, flags);
	r->avail->ring[r->avail_idx & (r->size - 1)] = cpu_to_le16(id);
	dma_wmb();
	r->avail->idx = cpu_to_le16(++r->avail_idx);
}

void dpu_ring_kick(struct dpu_ring *r)
{
	iowrite16(r->index, r->notify);
}

/*
 * The next used element, if the device has used one more; its id is the
 * ring's size if the device gave one past it.
 */
bool dpu_ring_used(struct dpu_ring *r, u16 *id, u32 *len)
{
	struct dpu_used_elem *e;
	u32 used;

	if (r->last_used == le16_to_cpu(READ_ONCE(r->used->idx)))
		return false;
	dma_rmb();
	e = &r->used->ring[r->last_used & (r->size - 1)];
	used = le32_to_cpu(e->id);
	*id = used < r->size ? used : r->size;
	*len = le32_to_cpu(e->len);
	r->last_used++;
	return true;
}

int dpu_rx_fill(struct dpu_ring *r, u16 id)
{
	struct dpu_buf *b = &r->bufs[id];
	struct sk_buff *skb;
	dma_addr_t dma;

	skb = netdev_alloc_skb_ip_align(&r->dpu->napi_dev, DPU_RX_BUF);
	if (!skb)
		return -ENOMEM;
	dma = dma_map_single(dpu_dev(r), skb->data, DPU_RX_BUF,
			     DMA_FROM_DEVICE);
	if (dma_mapping_error(dpu_dev(r), dma)) {
		dev_kfree_skb_any(skb);
		return -ENOMEM;
	}
	b->skb = skb;
	b->dma = dma;
	b->len = DPU_RX_BUF;
	dpu_ring_post(r, id, dma, DPU_RX_BUF, DESC_F_WRITE);
	return 0;
}

/* The representor a packet-in of `len` bytes in `b` is for, if any. */
static struct dpu_port *dpu_rx_port(struct dpu_ring *r, struct dpu_buf *b,
				    u32 len)
{
	struct dpu *dpu = r->dpu;
	u16 vport;

	if (len < DPU_HEAD + ETH_HLEN || len > DPU_RX_BUF)
		return NULL;
	dma_sync_single_for_cpu(dpu_dev(r), b->dma, len, DMA_FROM_DEVICE);
	vport = get_unaligned_le16(b->skb->data + DPU_HDR_LEN);
	return vport < dpu->nports ? dpu->ports[vport] : NULL;
}

static int dpu_rx(struct dpu *dpu, int budget)
{
	struct dpu_ring *r = &dpu->rx;
	int done = 0;
	u32 len;
	u16 id;

	while (done < budget && dpu_ring_used(r, &id, &len)) {
		struct dpu_buf *b = &r->bufs[id];
		struct sk_buff *skb = b->skb;
		dma_addr_t dma = b->dma;
		struct dpu_port *port;

		done++;
		if (id == r->size)
			continue;
		port = dpu_rx_port(r, b, len);
		/* A frame not taken leaves its buffer to be posted again. */
		if (!port || !netif_running(port->ndev) || dpu_rx_fill(r, id)) {
			if (port)
				port->ndev->stats.rx_dropped++;
			dma_sync_single_for_device(dpu_dev(r), dma, DPU_RX_BUF,
						   DMA_FROM_DEVICE);
			dpu_ring_post(r, id, dma, DPU_RX_BUF, DESC_F_WRITE);
			continue;
		}
		dma_unmap_single_attrs(dpu_dev(r), dma, DPU_RX_BUF,
				       DMA_FROM_DEVICE, DMA_ATTR_SKIP_CPU_SYNC);
		skb_put(skb, len);
		skb_pull(skb, DPU_HEAD);
		skb->protocol = eth_type_trans(skb, port->ndev);
		dev_sw_netstats_rx_add(port->ndev, skb->len);
		napi_gro_receive(&dpu->napi, skb);
	}
	if (done)
		dpu_ring_kick(r);
	return done;
}

/* Each running representor's queue, which a full transmit ring stops. */
static void dpu_wake_queues(struct dpu *dpu)
{
	u16 v;

	for (v = 0; v < dpu->nports; v++) {
		struct net_device *ndev = dpu->ports[v]->ndev;

		if (netif_running(ndev) && netif_queue_stopped(ndev))
			netif_wake_queue(ndev);
	}
}

static void dpu_stop_queues(struct dpu *dpu)
{
	u16 v;

	for (v = 0; v < dpu->nports; v++)
		netif_stop_queue(dpu->ports[v]->ndev);
}

static void dpu_tx_clean(struct dpu *dpu)
{
	struct dpu_ring *r = &dpu->tx;
	u32 len;
	u16 id;

	spin_lock(&r->lock);
	while (dpu_ring_used(r, &id, &len)) {
		struct dpu_buf *b = &r->bufs[id];

		if (id == r->size || !b->skb)
			continue;
		dma_unmap_single(dpu_dev(r), b->dma, b->len, DMA_TO_DEVICE);
		dev_sw_netstats_tx_add(b->skb->dev, 1, b->len - DPU_HEAD);
		napi_consume_skb(b->skb, 1);
		b->skb = NULL;
		r->free[r->nfree++] = id;
	}
	if (r->nfree)
		dpu_wake_queues(dpu);
	spin_unlock(&r->lock);
}

int dpu_poll(struct napi_struct *napi, int budget)
{
	struct dpu *dpu = container_of(napi, struct dpu, napi);
	int done;

	dpu_tx_clean(dpu);
	done = dpu_rx(dpu, budget);
	if (done < budget)
		napi_complete_done(napi, done);
	return done;
}

static irqreturn_t dpu_irq(int irq, void *data)
{
	struct dpu *dpu = data;

	napi_schedule(&dpu->napi);
	return IRQ_HANDLED;
}

/* A packet-out of `skb` to the representor's vport. */
netdev_tx_t dpu_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct dpu_port *port = netdev_priv(ndev);
	struct dpu_ring *r = &port->dpu->tx;
	struct dpu_buf *b;
	dma_addr_t dma;
	u16 id;

	if (skb_cow_head(skb, DPU_HEAD) || skb_linearize(skb))
		goto drop;
	put_unaligned_le32(port->vport, skb_push(skb, DPU_TAG_LEN));
	memset(skb_push(skb, DPU_HDR_LEN), 0, DPU_HDR_LEN);
	dma = dma_map_single(dpu_dev(r), skb->data, skb->len, DMA_TO_DEVICE);
	if (dma_mapping_error(dpu_dev(r), dma))
		goto drop;

	spin_lock(&r->lock);
	/* Another representor's frame took the last descriptor. */
	if (!r->nfree) {
		spin_unlock(&r->lock);
		dma_unmap_single(dpu_dev(r), dma, skb->len, DMA_TO_DEVICE);
		goto drop;
	}
	id = r->free[--r->nfree];
	b = &r->bufs[id];
	b->skb = skb;
	b->dma = dma;
	b->len = skb->len;
	dpu_ring_post(r, id, dma, skb->len, 0);
	if (!r->nfree)
		dpu_stop_queues(port->dpu);
	spin_unlock(&r->lock);
	dpu_ring_kick(r);
	return NETDEV_TX_OK;

drop:
	ndev->stats.tx_dropped++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

int dpu_open(struct net_device *ndev)
{
	struct dpu_port *port = netdev_priv(ndev);
	struct dpu_ring *r = &port->dpu->tx;

	spin_lock_bh(&r->lock);
	if (r->nfree)
		netif_start_queue(ndev);
	spin_unlock_bh(&r->lock);
	return 0;
}

int dpu_stop(struct net_device *ndev)
{
	netif_stop_queue(ndev);
	return 0;
}


/* Queue `index`'s ring, its interrupt its vector of the same number if
 * `irq`.
 */
int dpu_ring_init(struct dpu *dpu, struct dpu_ring *r, u16 index,
		  bool irq)
{
	struct virtio_pci_modern_device *mdev = &dpu->mdev;
	size_t avail, used;
	int err;
	u16 i;

	r->dpu = dpu;
	r->index = index;
	r->size = vp_modern_get_queue_size(mdev, index);
	if (!r->size || !is_power_of_2(r->size))
		return -EINVAL;
	spin_lock_init(&r->lock);

	avail = sizeof(struct dpu_desc) * r->size;
	used = ALIGN(avail + struct_size(r->avail, ring, r->size + 1), 4);
	r->bytes = used + struct_size(r->used, ring, r->size) + sizeof(__le16);
	r->desc = dma_alloc_coherent(&dpu->pdev->dev, r->bytes, &r->dma,
				     GFP_KERNEL);
	if (!r->desc)
		return -ENOMEM;
	r->avail = (void *)r->desc + avail;
	r->used = (void *)r->desc + used;
	r->bufs = kcalloc(r->size, sizeof(*r->bufs), GFP_KERNEL);
	r->free = kcalloc(r->size, sizeof(*r->free), GFP_KERNEL);
	if (!r->bufs || !r->free)
		return -ENOMEM;
	for (i = 0; i < r->size; i++)
		r->free[r->nfree++] = r->size - 1 - i;

	r->notify = vp_modern_map_vq_notify(mdev, index, NULL);
	if (!r->notify)
		return -EINVAL;
	vp_modern_queue_address(mdev, index, r->dma, r->dma + avail,
				r->dma + used);
	if (!irq) {
		vp_modern_queue_vector(mdev, index, VIRTIO_MSI_NO_VECTOR);
		vp_modern_set_queue_enable(mdev, index, true);
		return 0;
	}
	if (vp_modern_queue_vector(mdev, index, index) != index)
		return -EBUSY;

	snprintf(r->irq_name, sizeof(r->irq_name), "%s-q%u",
		 pci_name(dpu->pdev), index);
	err = request_irq(pci_irq_vector(dpu->pdev, index), dpu_irq, 0,
			  r->irq_name, dpu);
	if (err)
		return err;
	r->irq = true;
	vp_modern_set_queue_enable(mdev, index, true);
	return 0;
}

void dpu_ring_fini(struct dpu_ring *r, enum dma_data_direction dir)
{
	struct dpu *dpu = r->dpu;
	u16 i;

	if (!dpu)
		return;
	if (r->irq)
		free_irq(pci_irq_vector(dpu->pdev, r->index), dpu);
	for (i = 0; r->bufs && i < r->size; i++) {
		if (!r->bufs[i].skb)
			continue;
		dma_unmap_single(&dpu->pdev->dev, r->bufs[i].dma,
				 r->bufs[i].len, dir);
		dev_kfree_skb_any(r->bufs[i].skb);
	}
	/* Mapped for the queue alone without a notification BAR mapped. */
	if (r->notify && !dpu->mdev.notify_base)
		pci_iounmap(dpu->pdev, r->notify);
	kfree(r->free);
	kfree(r->bufs);
	if (r->desc)
		dma_free_coherent(&dpu->pdev->dev, r->bytes, r->desc, r->dma);
}
