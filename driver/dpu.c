// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * dpu0's eSwitch manager. Its eSwitch is in switchdev mode: each vport has
 * a representor, a netdev on the manager's queue pair of the same number,
 * and a devlink port of its flavour. Vport 0 is the uplink, p0; vport 1 is
 * the host's PF and 2 + n its VF n, on external controller 1: c1pf0 and
 * c1pf0vfN, as a BlueField's.
 *
 * The queues are on the virtio PCI transport, whose registers vp_modern
 * drives, as split virtqueues (virtio 1.4, 2.7) of frames behind a 12-byte
 * struct virtio_net_hdr; the device is no virtio device, so this driver
 * keeps the rings itself. Each chain is one descriptor; a receive buffer's
 * descriptor is its slot's, and a frame sent takes a free one.
 */
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/pci.h>
#include <linux/virtio_pci_modern.h>
#include <net/devlink.h>
#include <uapi/linux/virtio_config.h>
#include <uapi/linux/virtio_pci.h>

#define DRV_NAME "dpu"

#define DPU_MAX_VPORTS 8
#define DPU_HDR_LEN 12 /* struct virtio_net_hdr_mrg_rxbuf */
#define DPU_RX_BUF (DPU_HDR_LEN + VLAN_ETH_FRAME_LEN)
/* The host's functions' controller, as the DPU's own is 0. */
#define DPU_HOST_CONTROLLER 1

#define DESC_F_WRITE 2

struct dpu_desc {
	__le64 addr;
	__le32 len;
	__le16 flags;
	__le16 next;
};

struct dpu_avail {
	__le16 flags;
	__le16 idx;
	__le16 ring[];
};

struct dpu_used_elem {
	__le32 id;
	__le32 len;
};

struct dpu_used {
	__le16 flags;
	__le16 idx;
	struct dpu_used_elem ring[];
};

struct dpu_buf {
	struct sk_buff *skb;
	dma_addr_t dma;
	u32 len;
};

struct dpu_port;

struct dpu_ring {
	struct dpu_port *port;
	u16 index;
	u16 size;
	struct dpu_desc *desc;
	struct dpu_avail *avail;
	struct dpu_used *used;
	dma_addr_t dma;
	size_t bytes;
	void __iomem *notify;
	u16 avail_idx;
	u16 last_used;
	struct dpu_buf *bufs;
	/* Descriptors no frame sent holds. */
	u16 *free;
	u16 nfree;
	spinlock_t lock;
	bool irq;
	char irq_name[32];
};

struct dpu_port {
	struct dpu *dpu;
	struct net_device *ndev;
	u16 vport;
	struct napi_struct napi;
	struct dpu_ring rx;
	struct dpu_ring tx;
	struct devlink_port dl_port;
	bool dl_registered;
	bool nd_registered;
};

struct dpu {
	struct pci_dev *pdev;
	struct virtio_pci_modern_device mdev;
	struct netdev_phys_item_id switch_id;
	u16 nports;
	struct dpu_port *ports[DPU_MAX_VPORTS];
};

static struct device *dpu_dev(struct dpu_ring *r)
{
	return &r->port->dpu->pdev->dev;
}

static void dpu_ring_post(struct dpu_ring *r, u16 id, dma_addr_t addr,
			  u32 len, bool write)
{
	struct dpu_desc *d = &r->desc[id];

	d->addr = cpu_to_le64(addr);
	d->len = cpu_to_le32(len);
	d->flags = cpu_to_le16(write ? DESC_F_WRITE : 0);
	d->next = 0;
	r->avail->ring[r->avail_idx & (r->size - 1)] = cpu_to_le16(id);
	dma_wmb();
	r->avail->idx = cpu_to_le16(++r->avail_idx);
}

static void dpu_ring_kick(struct dpu_ring *r)
{
	iowrite16(r->index, r->notify);
}

/*
 * The next used element, if the device has used one more; its id is the
 * ring's size if the device gave one past it.
 */
static bool dpu_ring_used(struct dpu_ring *r, u16 *id, u32 *len)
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

static int dpu_rx_fill(struct dpu_ring *r, u16 id)
{
	struct dpu_buf *b = &r->bufs[id];
	struct sk_buff *skb;
	dma_addr_t dma;

	skb = netdev_alloc_skb_ip_align(r->port->ndev, DPU_RX_BUF);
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
	dpu_ring_post(r, id, dma, DPU_RX_BUF, true);
	return 0;
}

static int dpu_rx(struct dpu_port *port, int budget)
{
	struct dpu_ring *r = &port->rx;
	struct net_device *ndev = port->ndev;
	int done = 0;
	u32 len;
	u16 id;

	while (done < budget && dpu_ring_used(r, &id, &len)) {
		struct dpu_buf *b = &r->bufs[id];
		struct sk_buff *skb;
		dma_addr_t dma;

		done++;
		if (id == r->size)
			continue;
		skb = b->skb;
		dma = b->dma;
		if (dpu_rx_fill(r, id)) {
			/* The frame's buffer takes the place of a new one. */
			dpu_ring_post(r, id, dma, DPU_RX_BUF, true);
			ndev->stats.rx_dropped++;
			continue;
		}
		dma_unmap_single(dpu_dev(r), dma, DPU_RX_BUF, DMA_FROM_DEVICE);
		if (len < DPU_HDR_LEN + ETH_HLEN || len > DPU_RX_BUF) {
			ndev->stats.rx_length_errors++;
			dev_kfree_skb_any(skb);
			continue;
		}
		skb_put(skb, len);
		skb_pull(skb, DPU_HDR_LEN);
		skb->protocol = eth_type_trans(skb, ndev);
		dev_sw_netstats_rx_add(ndev, skb->len);
		napi_gro_receive(&port->napi, skb);
	}
	if (done)
		dpu_ring_kick(r);
	return done;
}

static void dpu_tx_clean(struct dpu_port *port)
{
	struct dpu_ring *r = &port->tx;
	u32 len;
	u16 id;

	spin_lock(&r->lock);
	while (dpu_ring_used(r, &id, &len)) {
		struct dpu_buf *b = &r->bufs[id];

		if (id == r->size || !b->skb)
			continue;
		dma_unmap_single(dpu_dev(r), b->dma, b->len, DMA_TO_DEVICE);
		dev_sw_netstats_tx_add(port->ndev, 1, b->len - DPU_HDR_LEN);
		napi_consume_skb(b->skb, 1);
		b->skb = NULL;
		r->free[r->nfree++] = id;
	}
	if (r->nfree && netif_queue_stopped(port->ndev))
		netif_wake_queue(port->ndev);
	spin_unlock(&r->lock);
}

static int dpu_poll(struct napi_struct *napi, int budget)
{
	struct dpu_port *port = container_of(napi, struct dpu_port, napi);
	int done;

	dpu_tx_clean(port);
	done = dpu_rx(port, budget);
	if (done < budget)
		napi_complete_done(napi, done);
	return done;
}

static irqreturn_t dpu_irq(int irq, void *data)
{
	struct dpu_port *port = data;

	napi_schedule(&port->napi);
	return IRQ_HANDLED;
}

static netdev_tx_t dpu_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct dpu_port *port = netdev_priv(ndev);
	struct dpu_ring *r = &port->tx;
	struct dpu_buf *b;
	dma_addr_t dma;
	u16 id;

	if (skb_cow_head(skb, DPU_HDR_LEN) || skb_linearize(skb))
		goto drop;
	memset(skb_push(skb, DPU_HDR_LEN), 0, DPU_HDR_LEN);
	dma = dma_map_single(dpu_dev(r), skb->data, skb->len, DMA_TO_DEVICE);
	if (dma_mapping_error(dpu_dev(r), dma))
		goto drop;

	spin_lock(&r->lock);
	id = r->free[--r->nfree];
	b = &r->bufs[id];
	b->skb = skb;
	b->dma = dma;
	b->len = skb->len;
	dpu_ring_post(r, id, dma, skb->len, false);
	if (!r->nfree)
		netif_stop_queue(ndev);
	spin_unlock(&r->lock);
	dpu_ring_kick(r);
	return NETDEV_TX_OK;

drop:
	ndev->stats.tx_dropped++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static int dpu_open(struct net_device *ndev)
{
	struct dpu_port *port = netdev_priv(ndev);

	napi_enable(&port->napi);
	netif_start_queue(ndev);
	/* What came while the representor was down. */
	napi_schedule(&port->napi);
	return 0;
}

static int dpu_stop(struct net_device *ndev)
{
	struct dpu_port *port = netdev_priv(ndev);

	netif_stop_queue(ndev);
	napi_disable(&port->napi);
	return 0;
}

static const struct net_device_ops dpu_netdev_ops = {
	.ndo_open = dpu_open,
	.ndo_stop = dpu_stop,
	.ndo_start_xmit = dpu_xmit,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

static int dpu_ring_init(struct dpu_port *port, struct dpu_ring *r, u16 index)
{
	struct dpu *dpu = port->dpu;
	struct virtio_pci_modern_device *mdev = &dpu->mdev;
	size_t avail, used;
	int err;
	u16 i;

	r->port = port;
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
	if (vp_modern_queue_vector(mdev, index, index) != index)
		return -EBUSY;

	snprintf(r->irq_name, sizeof(r->irq_name), "%s-q%u",
		 pci_name(dpu->pdev), index);
	err = request_irq(pci_irq_vector(dpu->pdev, index), dpu_irq, 0,
			  r->irq_name, port);
	if (err)
		return err;
	r->irq = true;
	vp_modern_set_queue_enable(mdev, index, true);
	return 0;
}

static void dpu_ring_fini(struct dpu_ring *r, enum dma_data_direction dir)
{
	struct dpu *dpu;
	u16 i;

	if (!r->port)
		return;
	dpu = r->port->dpu;
	if (r->irq)
		free_irq(pci_irq_vector(dpu->pdev, r->index), r->port);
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

static int dpu_port_init(struct dpu *dpu, u16 vport)
{
	struct net_device *ndev;
	struct dpu_port *port;
	u16 id;
	int err;

	ndev = alloc_etherdev(sizeof(*port));
	if (!ndev)
		return -ENOMEM;
	SET_NETDEV_DEV(ndev, &dpu->pdev->dev);
	ndev->netdev_ops = &dpu_netdev_ops;
	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	eth_hw_addr_random(ndev);

	port = netdev_priv(ndev);
	port->dpu = dpu;
	port->ndev = ndev;
	port->vport = vport;
	dpu->ports[vport] = port;
	netif_napi_add(ndev, &port->napi, dpu_poll);

	err = dpu_ring_init(port, &port->rx, 2 * vport);
	if (err)
		return err;
	err = dpu_ring_init(port, &port->tx, 2 * vport + 1);
	if (err)
		return err;
	for (id = 0; id < port->rx.size; id++) {
		err = dpu_rx_fill(&port->rx, id);
		if (err)
			return err;
	}
	return 0;
}

static int dpu_port_register(struct dpu *dpu, struct dpu_port *port)
{
	struct devlink *devlink = priv_to_devlink(dpu);
	struct devlink_port *dl = &port->dl_port;
	struct devlink_port_attrs attrs = {};
	int err;

	/* A port is the switch's if it has the switch's ID as its flavour is set. */
	if (port->vport == 0) {
		attrs.flavour = DEVLINK_PORT_FLAVOUR_PHYSICAL;
		attrs.phys.port_number = 0;
		attrs.switch_id = dpu->switch_id;
		devlink_port_attrs_set(dl, &attrs);
	} else if (port->vport == 1) {
		dl->attrs.switch_id = dpu->switch_id;
		devlink_port_attrs_pci_pf_set(dl, DPU_HOST_CONTROLLER, 0, true);
	} else {
		dl->attrs.switch_id = dpu->switch_id;
		devlink_port_attrs_pci_vf_set(dl, DPU_HOST_CONTROLLER, 0,
					      port->vport - 2, true);
	}
	err = devlink_port_register(devlink, dl, port->vport);
	if (err)
		return err;
	port->dl_registered = true;

	SET_NETDEV_DEVLINK_PORT(port->ndev, dl);
	err = register_netdev(port->ndev);
	if (err)
		return err;
	port->nd_registered = true;
	return 0;
}

/* Undoes as much of probe as was done. */
static void dpu_teardown(struct dpu *dpu)
{
	struct pci_dev *pdev = dpu->pdev;
	u16 v;

	for (v = 0; v < DPU_MAX_VPORTS; v++) {
		struct dpu_port *port = dpu->ports[v];

		if (port && port->nd_registered)
			unregister_netdev(port->ndev);
		if (port && port->dl_registered)
			devlink_port_unregister(&port->dl_port);
	}
	if (dpu->mdev.common)
		vp_modern_set_status(&dpu->mdev, 0);
	for (v = 0; v < DPU_MAX_VPORTS; v++) {
		struct dpu_port *port = dpu->ports[v];

		if (!port)
			continue;
		dpu_ring_fini(&port->tx, DMA_TO_DEVICE);
		dpu_ring_fini(&port->rx, DMA_FROM_DEVICE);
		netif_napi_del(&port->napi);
		free_netdev(port->ndev);
	}
	pci_free_irq_vectors(pdev);
	if (dpu->mdev.common)
		vp_modern_remove(&dpu->mdev);
	pci_disable_device(pdev);
	devlink_free(priv_to_devlink(dpu));
}

static int dpu_eswitch_mode_get(struct devlink *devlink, u16 *mode)
{
	*mode = DEVLINK_ESWITCH_MODE_SWITCHDEV;
	return 0;
}

static int dpu_eswitch_mode_set(struct devlink *devlink, u16 mode,
				struct netlink_ext_ack *extack)
{
	if (mode != DEVLINK_ESWITCH_MODE_SWITCHDEV) {
		NL_SET_ERR_MSG_MOD(extack, "the eSwitch is in switchdev mode alone");
		return -EOPNOTSUPP;
	}
	return 0;
}

static const struct devlink_ops dpu_devlink_ops = {
	.eswitch_mode_get = dpu_eswitch_mode_get,
	.eswitch_mode_set = dpu_eswitch_mode_set,
};

static int dpu_device_id(struct pci_dev *pdev)
{
	return pdev->device;
}

/* virtio 1.4, 3.1.1: reset, then the features it needs, then its queues. */
static int dpu_start(struct dpu *dpu)
{
	struct virtio_pci_modern_device *mdev = &dpu->mdev;
	const u64 features = BIT_ULL(VIRTIO_F_VERSION_1) |
			     BIT_ULL(VIRTIO_F_ACCESS_PLATFORM);
	u16 nq;

	vp_modern_set_status(mdev, 0);
	while (vp_modern_get_status(mdev))
		msleep(1);
	vp_modern_set_status(mdev, VIRTIO_CONFIG_S_ACKNOWLEDGE |
				   VIRTIO_CONFIG_S_DRIVER);
	if ((vp_modern_get_features(mdev) & features) != features)
		return -ENODEV;
	vp_modern_set_features(mdev, features);
	vp_modern_set_status(mdev, VIRTIO_CONFIG_S_ACKNOWLEDGE |
				   VIRTIO_CONFIG_S_DRIVER |
				   VIRTIO_CONFIG_S_FEATURES_OK);
	if (!(vp_modern_get_status(mdev) & VIRTIO_CONFIG_S_FEATURES_OK))
		return -ENODEV;
	vp_modern_config_vector(mdev, VIRTIO_MSI_NO_VECTOR);

	nq = vp_modern_get_num_queues(mdev);
	if (nq < 2 || nq % 2 || nq / 2 > DPU_MAX_VPORTS)
		return -ENODEV;
	dpu->nports = nq / 2;
	return 0;
}

static int dpu_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct devlink *devlink;
	struct dpu *dpu;
	u64 switch_id;
	u16 v;
	int err;

	devlink = devlink_alloc(&dpu_devlink_ops, sizeof(*dpu), &pdev->dev);
	if (!devlink)
		return -ENOMEM;
	dpu = devlink_priv(devlink);
	dpu->pdev = pdev;
	pci_set_drvdata(pdev, dpu);

	err = pci_enable_device(pdev);
	if (err) {
		devlink_free(devlink);
		return err;
	}
	pci_set_master(pdev);
	dpu->mdev.pci_dev = pdev;
	dpu->mdev.device_id_check = dpu_device_id;
	err = vp_modern_probe(&dpu->mdev);
	if (err) {
		dpu->mdev.common = NULL;
		goto err;
	}
	err = dpu_start(dpu);
	if (err)
		goto err;
	err = pci_alloc_irq_vectors(pdev, 2 * dpu->nports, 2 * dpu->nports,
				    PCI_IRQ_MSIX);
	if (err < 0)
		goto err;

	/* What tells the eSwitch from another's. */
	switch_id = (u64)pci_domain_nr(pdev->bus) << 16 | pci_dev_id(pdev);
	dpu->switch_id.id_len = sizeof(switch_id);
	memcpy(dpu->switch_id.id, &switch_id, sizeof(switch_id));

	for (v = 0; v < dpu->nports; v++) {
		err = dpu_port_init(dpu, v);
		if (err)
			goto err;
	}
	vp_modern_set_status(&dpu->mdev, VIRTIO_CONFIG_S_ACKNOWLEDGE |
					 VIRTIO_CONFIG_S_DRIVER |
					 VIRTIO_CONFIG_S_FEATURES_OK |
					 VIRTIO_CONFIG_S_DRIVER_OK);
	for (v = 0; v < dpu->nports; v++) {
		dpu_ring_kick(&dpu->ports[v]->rx);
		err = dpu_port_register(dpu, dpu->ports[v]);
		if (err)
			goto err;
	}
	devlink_register(devlink);
	return 0;

err:
	dpu_teardown(dpu);
	return err;
}

static void dpu_remove(struct pci_dev *pdev)
{
	struct dpu *dpu = pci_get_drvdata(pdev);

	devlink_unregister(priv_to_devlink(dpu));
	dpu_teardown(dpu);
}

static const struct pci_device_id dpu_ids[] = {
	{ PCI_DEVICE(0x1234, 0x0d01) },
	{}
};
MODULE_DEVICE_TABLE(pci, dpu_ids);

static struct pci_driver dpu_driver = {
	.name = DRV_NAME,
	.id_table = dpu_ids,
	.probe = dpu_probe,
	.remove = dpu_remove,
};
module_pci_driver(dpu_driver);

MODULE_DESCRIPTION("dpu0's eSwitch manager and its representors");
MODULE_LICENSE("Dual MIT/GPL");
