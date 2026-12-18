// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * dpu0's eSwitch manager. Its eSwitch is in switchdev mode: each vport has
 * a representor, a netdev, and a devlink port of its flavour. Vport 0 is
 * the uplink, p0; vport 1 is the host's PF and 2 + n its VF n, on external
 * controller 1: c1pf0 and c1pf0vfN, as a BlueField's.
 *
 * The representors share the manager's queue pair, the eSwitch's CPU port,
 * each frame on it behind a tag naming a vport (dpu0_esw): a frame received
 * is a packet-in from that vport, up its representor, and a frame sent a
 * packet-out to it.
 *
 * The queues are on the virtio PCI transport, whose registers vp_modern
 * drives, as split virtqueues (virtio 1.4, 2.7) of frames behind a struct
 * virtio_net_hdr_mrg_rxbuf; the device is no virtio device, so this driver
 * keeps the rings itself. Each chain is one descriptor; a receive buffer's
 * descriptor is its slot's, and a frame sent takes a free one.
 *
 * A tc flower rule on a representor's ingress, matching what of a frame
 * the eSwitch's key holds and mirroring and redirecting to representors
 * or dropping, goes in the eSwitch's flow table by a command on the controlq
 * (dpu0_ctrl), to take the represented vport's frames from then on; a frame
 * no rule takes still comes up its representor. The controlq is polled: a
 * command waits for the one before it under table_lock.
 *
 * Conntrack goes as a BlueField's: a rule in chain 0 whose action is ct
 * and a goto, and rules in that chain matching ct_state, go in the flow
 * table, and the ct rule binds the eSwitch to the zone's flowtable, whose
 * connections, once established, go in the connection table, each
 * direction an entry. A frame without its connection takes the slow path
 * whole, and tc runs it from chain 0 in software. A zone's flowtable is
 * bound and unbound under ct_lock, never under table_lock, which its
 * callbacks take under the flowtable's own lock. The table's lowest numbered rule wins, so a
 * rule goes between those of tc priorities before and after its own, and
 * none moves: each keeps its counters.
 */
#include <asm/unaligned.h>
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/iopoll.h>
#include <linux/mutex.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/pci.h>
#include <linux/virtio_pci_modern.h>
#include <net/devlink.h>
#include <net/flow_offload.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/pkt_cls.h>
#include <net/tcp.h>
#include <uapi/linux/virtio_config.h>
#include <uapi/linux/virtio_net.h>
#include <uapi/linux/virtio_pci.h>

#include "gen/dpu0_ecpf_regs.h"

#define DRV_NAME "dpu"

#define DPU_RXQ 0
#define DPU_TXQ 1
#define DPU_CTRLQ 2
#define DPU_CTRL_TIMEOUT_US (5 * USEC_PER_SEC)
#define DPU_HDR_LEN sizeof(struct virtio_net_hdr_mrg_rxbuf)
/* The CPU port's tag: the vport, le16, then two zero bytes. */
#define DPU_TAG_LEN 4
#define DPU_HEAD (DPU_HDR_LEN + DPU_TAG_LEN)
#define DPU_RX_BUF (DPU_HEAD + VLAN_ETH_FRAME_LEN)
/* The host's functions' controller, as the DPU's own is 0. */
#define DPU_HOST_CONTROLLER 1

#define DESC_F_NEXT 1
#define DESC_F_WRITE 2

#define REG(field) offsetof(dpu0_ecpf_regs_t, field)

/* A frame's key, as the eSwitch parses it (dpu0_pkg). */
#define KEY_LEN 32
#define KEY_VPORT 0
#define KEY_FLAGS 1
#define KEY_IPV4 BIT(0)
#define KEY_L4 BIT(1)
#define KEY_FRAG BIT(2)
#define KEY_FIRST_FRAG BIT(3)
#define KEY_ARP BIT(4)
#define KEY_DST_MAC 2
#define KEY_SRC_MAC 8
#define KEY_ETHERTYPE 14
#define KEY_IP_PROTO 16
#define KEY_CHAIN 17
#define KEY_CT 18
#define KEY_CT_TRK BIT(0)
#define KEY_CT_EST BIT(1)
#define KEY_CT_RPL BIT(2)
#define KEY_IP_SRC 20
#define KEY_IP_DST 24
#define KEY_SRC_PORT 28
#define KEY_DST_PORT 30

/* A command on the controlq, and the result of one that has one (dpu0_ctrl). */
#define DPU_CLASS_TABLE 0
#define DPU_CLASS_CT 1
#define DPU_SET 0
#define DPU_DEL 1
#define DPU_READ 2
#define DPU_ACTION_FORWARD 0
#define DPU_ACTION_DROP 1
#define DPU_ACTION_CT 2
#define DPU_CONN_REPLY BIT(0)

struct dpu_cmd {
	u8 class;
	u8 command;
	__le16 entry;
	/* A rule's action, or a connection's flags. */
	u8 action;
	u8 chain;
	/* ACTION_FORWARD's vports, or ACTION_CT's or a connection's zone. */
	__le16 vports;
	u8 key[KEY_LEN];
	u8 mask[KEY_LEN];
} __packed;

#define DPU_CMD_HEAD offsetof(struct dpu_cmd, action)
#define DPU_CONN_LEN offsetof(struct dpu_cmd, mask)

struct dpu_counters {
	__le64 packets;
	__le64 bytes;
} __packed;

/* What the controlq's chain points to: a command, then its result and ack. */
struct dpu_ctrl_buf {
	struct dpu_cmd cmd;
	union {
		struct dpu_counters counters;
		u8 out[sizeof(struct dpu_counters) + 1];
	};
};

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

struct dpu;

struct dpu_ring {
	struct dpu *dpu;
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
	struct devlink_port dl_port;
	bool dl_registered;
	bool nd_registered;
};

/* A rule in the table, as written there, to move it to another entry. Its
 * counts are those of its entry, the counts of entries it was moved from,
 * carried, and what of them tc has been told, reported.
 */
struct dpu_rule {
	bool used;
	unsigned long cookie;
	u32 prio;
	u8 key[KEY_LEN];
	u8 mask[KEY_LEN];
	u8 action;
	u8 chain;
	u16 vports;
	/* The zone a ct rule binds the eSwitch to. */
	struct dpu_ct_zone *zone;
	u64 carried_packets;
	u64 carried_bytes;
	u64 reported_packets;
	u64 reported_bytes;
	u64 lastused;
};

/* A conntrack zone's flowtable, bound while ct rules of it are offloaded. */
struct dpu_ct_zone {
	struct list_head list;
	struct dpu *dpu;
	struct nf_flowtable *ft;
	u16 zone;
	unsigned int rules;
};

/* A connection's direction in the connection table. */
struct dpu_conn {
	bool used;
	unsigned long cookie;
	struct dpu_ct_zone *zone;
	u64 reported_packets;
	u64 reported_bytes;
	u64 lastused;
};

struct dpu {
	struct pci_dev *pdev;
	struct virtio_pci_modern_device mdev;
	void __iomem *regs;
	struct netdev_phys_item_id switch_id;
	/* The CPU port's queue pair, polled on napi_dev's NAPI. */
	struct net_device napi_dev;
	struct napi_struct napi;
	bool napi_added;
	struct dpu_ring rx;
	struct dpu_ring tx;
	u16 nports;
	struct dpu_port **ports;
	/* The tables' entries and the controlq, under table_lock. */
	struct mutex table_lock;
	u16 entries;
	struct dpu_rule *rules;
	u16 nconns;
	struct dpu_conn *conns;
	/* The zones bound, under ct_lock. */
	struct mutex ct_lock;
	struct list_head zones;
	struct dpu_ring ctrl;
	struct dpu_ctrl_buf *ctrl_buf;
	dma_addr_t ctrl_dma;
	bool ctrl_broken;
};

static struct device *dpu_dev(struct dpu_ring *r)
{
	return &r->dpu->pdev->dev;
}

/* Descriptor `id`, the next after it id + 1 with DESC_F_NEXT. */
static void dpu_ring_desc(struct dpu_ring *r, u16 id, dma_addr_t addr,
			  u32 len, u16 flags)
{
	struct dpu_desc *d = &r->desc[id];

	d->addr = cpu_to_le64(addr);
	d->len = cpu_to_le32(len);
	d->flags = cpu_to_le16(flags);
	d->next = cpu_to_le16(id + 1);
}

/* Makes the chain from descriptor `id` available. */
static void dpu_ring_post(struct dpu_ring *r, u16 id, dma_addr_t addr,
			  u32 len, u16 flags)
{
	dpu_ring_desc(r, id, addr, len, flags);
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

static int dpu_poll(struct napi_struct *napi, int budget)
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
static netdev_tx_t dpu_xmit(struct sk_buff *skb, struct net_device *ndev)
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

static int dpu_open(struct net_device *ndev)
{
	struct dpu_port *port = netdev_priv(ndev);
	struct dpu_ring *r = &port->dpu->tx;

	spin_lock_bh(&r->lock);
	if (r->nfree)
		netif_start_queue(ndev);
	spin_unlock_bh(&r->lock);
	return 0;
}

static int dpu_stop(struct net_device *ndev)
{
	netif_stop_queue(ndev);
	return 0;
}

static const struct net_device_ops dpu_netdev_ops;

static void dpu_match(u8 *key, u8 *mask, unsigned int at, const void *value,
		      const void *value_mask, size_t len)
{
	const u8 *v = value, *m = value_mask;
	size_t i;

	for (i = 0; i < len; i++) {
		key[at + i] = v[i] & m[i];
		mask[at + i] = m[i];
	}
}

static void dpu_match_flag(u8 *key, u8 *mask, u8 flag)
{
	key[KEY_FLAGS] |= flag;
	mask[KEY_FLAGS] |= flag;
}

/* The key and mask of a frame from port's vport that `rule` matches. */
/* The connection state of key byte KEY_CT of tc flower's ct_state flags. */
static u8 dpu_ct_state(u16 flags)
{
	return (flags & TCA_FLOWER_KEY_CT_FLAGS_TRACKED ? KEY_CT_TRK : 0) |
	       (flags & TCA_FLOWER_KEY_CT_FLAGS_ESTABLISHED ? KEY_CT_EST : 0) |
	       (flags & TCA_FLOWER_KEY_CT_FLAGS_REPLY ? KEY_CT_RPL : 0);
}

/* The key's connection state of what `rule` matches of conntrack. A
 * connection the eSwitch takes a frame by is established, neither new,
 * related nor invalid, so a rule may only match those clear.
 */
static int dpu_flower_ct(struct flow_rule *rule, u8 *key, u8 *mask,
			 struct netlink_ext_ack *extack)
{
	const u16 known = TCA_FLOWER_KEY_CT_FLAGS_TRACKED |
			  TCA_FLOWER_KEY_CT_FLAGS_ESTABLISHED |
			  TCA_FLOWER_KEY_CT_FLAGS_REPLY;
	const u16 clear = TCA_FLOWER_KEY_CT_FLAGS_NEW |
			  TCA_FLOWER_KEY_CT_FLAGS_RELATED |
			  TCA_FLOWER_KEY_CT_FLAGS_INVALID;
	struct flow_match_ct m;

	flow_rule_match_ct(rule, &m);
	if (m.mask->ct_state & ~(known | clear) ||
	    m.key->ct_state & m.mask->ct_state & clear || m.mask->ct_zone ||
	    m.mask->ct_mark ||
	    memchr_inv(m.mask->ct_labels, 0, sizeof(m.mask->ct_labels))) {
		NL_SET_ERR_MSG_MOD(extack, "the eSwitch matches ct_state's trk, est and rpl, and new, rel and inv clear");
		return -EOPNOTSUPP;
	}
	key[KEY_CT] = dpu_ct_state(m.key->ct_state & m.mask->ct_state);
	mask[KEY_CT] = dpu_ct_state(m.mask->ct_state);
	return 0;
}

static int dpu_flower_key(struct dpu_port *port, struct flow_rule *rule,
			  u32 chain, u8 *key, u8 *mask,
			  struct netlink_ext_ack *extack)
{
	const u64 known = BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_ETH_ADDRS) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_PORTS) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_ARP) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_CT);
	bool ipv4 = false;
	u8 proto = 0;

	if (rule->match.dissector->used_keys & ~known) {
		NL_SET_ERR_MSG_MOD(extack, "the eSwitch matches Ethernet addresses, the EtherType, IPv4 addresses, protocol and fragment flags, TCP and UDP ports, ARP's opcode and IPv4 addresses, and ct_state");
		return -EOPNOTSUPP;
	}
	if (chain > U8_MAX) {
		NL_SET_ERR_MSG_MOD(extack, "the eSwitch has chains 0 to 255");
		return -EOPNOTSUPP;
	}
	key[KEY_VPORT] = port->vport;
	mask[KEY_VPORT] = 0xff;
	key[KEY_CHAIN] = chain;
	mask[KEY_CHAIN] = 0xff;
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CT)) {
		int err = dpu_flower_ct(rule, key, mask, extack);

		if (err)
			return err;
	}

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC)) {
		struct flow_match_basic m;

		flow_rule_match_basic(rule, &m);
		dpu_match(key, mask, KEY_ETHERTYPE, &m.key->n_proto,
			  &m.mask->n_proto, sizeof(m.key->n_proto));
		ipv4 = m.key->n_proto == htons(ETH_P_IP) &&
		       m.mask->n_proto == htons(0xffff);
		if (m.mask->ip_proto) {
			if (!ipv4) {
				NL_SET_ERR_MSG_MOD(extack, "the eSwitch matches the protocol of IPv4 alone");
				return -EOPNOTSUPP;
			}
			dpu_match_flag(key, mask, KEY_IPV4);
			dpu_match(key, mask, KEY_IP_PROTO, &m.key->ip_proto,
				  &m.mask->ip_proto, 1);
			if (m.mask->ip_proto == 0xff)
				proto = m.key->ip_proto;
		}
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL)) {
		const u32 known = FLOW_DIS_IS_FRAGMENT | FLOW_DIS_FIRST_FRAG;
		struct flow_match_control m;
		u8 set = 0, of = 0;

		flow_rule_match_control(rule, &m);
		if (m.mask->flags & ~known) {
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch matches the fragment flags alone");
			return -EOPNOTSUPP;
		}
		if (m.mask->flags && !ipv4) {
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch matches the fragment flags of IPv4 alone");
			return -EOPNOTSUPP;
		}
		if (m.mask->flags & FLOW_DIS_IS_FRAGMENT) {
			of |= KEY_FRAG;
			if (m.key->flags & FLOW_DIS_IS_FRAGMENT)
				set |= KEY_FRAG;
		}
		if (m.mask->flags & FLOW_DIS_FIRST_FRAG) {
			of |= KEY_FIRST_FRAG;
			if (m.key->flags & FLOW_DIS_FIRST_FRAG)
				set |= KEY_FIRST_FRAG;
		}
		if (of) {
			dpu_match_flag(key, mask, KEY_IPV4);
			key[KEY_FLAGS] |= set;
			mask[KEY_FLAGS] |= of;
		}
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_ETH_ADDRS)) {
		struct flow_match_eth_addrs m;

		flow_rule_match_eth_addrs(rule, &m);
		dpu_match(key, mask, KEY_DST_MAC, m.key->dst, m.mask->dst, ETH_ALEN);
		dpu_match(key, mask, KEY_SRC_MAC, m.key->src, m.mask->src, ETH_ALEN);
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS)) {
		struct flow_match_ipv4_addrs m;

		if (!ipv4) {
			NL_SET_ERR_MSG_MOD(extack, "IPv4 addresses need protocol ip");
			return -EOPNOTSUPP;
		}
		flow_rule_match_ipv4_addrs(rule, &m);
		dpu_match_flag(key, mask, KEY_IPV4);
		dpu_match(key, mask, KEY_IP_SRC, &m.key->src, &m.mask->src, 4);
		dpu_match(key, mask, KEY_IP_DST, &m.key->dst, &m.mask->dst, 4);
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS)) {
		struct flow_match_ports m;

		if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
			NL_SET_ERR_MSG_MOD(extack, "ports need ip_proto tcp or udp");
			return -EOPNOTSUPP;
		}
		flow_rule_match_ports(rule, &m);
		dpu_match_flag(key, mask, KEY_L4);
		dpu_match(key, mask, KEY_SRC_PORT, &m.key->src, &m.mask->src, 2);
		dpu_match(key, mask, KEY_DST_PORT, &m.key->dst, &m.mask->dst, 2);
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_ARP)) {
		struct flow_match_arp m;

		flow_rule_match_arp(rule, &m);
		if (!is_zero_ether_addr(m.mask->sha) ||
		    !is_zero_ether_addr(m.mask->tha)) {
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch matches ARP's opcode and IPv4 addresses");
			return -EOPNOTSUPP;
		}
		dpu_match_flag(key, mask, KEY_ARP);
		dpu_match(key, mask, KEY_IP_PROTO, &m.key->op, &m.mask->op, 1);
		dpu_match(key, mask, KEY_IP_SRC, &m.key->sip, &m.mask->sip, 4);
		dpu_match(key, mask, KEY_IP_DST, &m.key->tip, &m.mask->tip, 4);
	}
	return 0;
}

/* The representor of the same eSwitch that `act` sends to, if any. */
static struct dpu_port *dpu_action_port(struct dpu_port *port,
					const struct flow_action_entry *act)
{
	struct dpu_port *to;

	if (!act->dev || act->dev->netdev_ops != &dpu_netdev_ops)
		return NULL;
	to = netdev_priv(act->dev);
	return to->dpu == port->dpu ? to : NULL;
}

/* The action of `rule` for `r`: ct in a zone, without commit, NAT or
 * clear, and a goto, its zone's flowtable `ft`; a drop; or a copy to each
 * representor of the same eSwitch it mirrors to and one to that it
 * redirects to, last.
 */
static int dpu_flower_action(struct dpu_port *port, struct flow_rule *rule,
			     struct dpu_rule *r, struct nf_flowtable **ft,
			     struct netlink_ext_ack *extack)
{
	const struct flow_action_entry *act = rule->action.entries;
	struct dpu_port *to;
	int i;

	if (!flow_action_basic_hw_stats_check(&rule->action, extack))
		return -EOPNOTSUPP;
	if (rule->action.num_entries == 2 && act[0].id == FLOW_ACTION_CT &&
	    act[1].id == FLOW_ACTION_GOTO) {
		if (act[0].ct.action || act[1].chain_index > U8_MAX) {
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch looks connections up, without commit, NAT or clear, then goes to chains 0 to 255");
			return -EOPNOTSUPP;
		}
		r->action = DPU_ACTION_CT;
		r->chain = act[1].chain_index;
		r->vports = act[0].ct.zone;
		*ft = act[0].ct.flow_table;
		return 0;
	}
	if (flow_offload_has_one_action(&rule->action) &&
	    rule->action.entries[0].id == FLOW_ACTION_DROP) {
		r->action = DPU_ACTION_DROP;
		return 0;
	}
	if (!flow_action_has_entries(&rule->action))
		goto unsupported;
	r->action = DPU_ACTION_FORWARD;
	flow_action_for_each(i, act, &rule->action) {
		bool last = i == rule->action.num_entries - 1;

		if (act->id != (last ? FLOW_ACTION_REDIRECT : FLOW_ACTION_MIRRED))
			goto unsupported;
		to = dpu_action_port(port, act);
		if (!to)
			goto unsupported;
		r->vports |= BIT(to->vport);
	}
	return 0;

unsupported:
	NL_SET_ERR_MSG_MOD(extack, "the eSwitch mirrors and then redirects to representors of its own, drops, or looks connections up");
	return -EOPNOTSUPP;
}

/* Runs the command in ctrl_buf, `in` bytes of it, with room for `out`
 * bytes of result: 0 once the eSwitch has carried it out. A command that
 * times out leaves its chain to the device, and the controlq broken.
 */
static int dpu_ctrl(struct dpu *dpu, size_t in, size_t out)
{
	struct dpu_ring *r = &dpu->ctrl;
	bool used;
	u32 len;
	u16 id;

	lockdep_assert_held(&dpu->table_lock);
	if (dpu->ctrl_broken)
		return -EIO;
	dpu_ring_desc(r, 1, dpu->ctrl_dma + offsetof(struct dpu_ctrl_buf, out),
		      out + 1, DESC_F_WRITE);
	dpu_ring_post(r, 0, dpu->ctrl_dma, in, DESC_F_NEXT);
	dpu_ring_kick(r);
	if (read_poll_timeout(dpu_ring_used, used, used, 10, DPU_CTRL_TIMEOUT_US,
			      false, r, &id, &len)) {
		dpu->ctrl_broken = true;
		return -ETIMEDOUT;
	}
	/* The ack is the last byte written. */
	if (id || len != out + 1 || dpu->ctrl_buf->out[out] != VIRTIO_NET_OK)
		return -EIO;
	return 0;
}

/* The head of a command on entry `index` of the table of `class`. */
static struct dpu_cmd *dpu_cmd(struct dpu *dpu, u8 class, u8 command,
			       u16 index)
{
	struct dpu_cmd *c = &dpu->ctrl_buf->cmd;

	memset(c, 0, sizeof(*c));
	c->class = class;
	c->command = command;
	c->entry = cpu_to_le16(index);
	return c;
}

static int dpu_table_write(struct dpu *dpu, u16 index,
			   const struct dpu_rule *r)
{
	struct dpu_cmd *c = dpu_cmd(dpu, DPU_CLASS_TABLE, DPU_SET, index);

	c->action = r->action;
	c->chain = r->chain;
	c->vports = cpu_to_le16(r->vports);
	memcpy(c->key, r->key, KEY_LEN);
	memcpy(c->mask, r->mask, KEY_LEN);
	return dpu_ctrl(dpu, sizeof(*c), 0);
}

static int dpu_clear(struct dpu *dpu, u8 class, u16 index)
{
	dpu_cmd(dpu, class, DPU_DEL, index);
	return dpu_ctrl(dpu, DPU_CMD_HEAD, 0);
}

/* The counts of entry `index` of the table of `class`. */
static int dpu_counts(struct dpu *dpu, u8 class, u16 index, u64 *packets,
		      u64 *bytes)
{
	struct dpu_counters *c = &dpu->ctrl_buf->counters;
	int err;

	dpu_cmd(dpu, class, DPU_READ, index);
	err = dpu_ctrl(dpu, DPU_CMD_HEAD, sizeof(*c));
	if (err)
		return err;
	*packets = le64_to_cpu(c->packets);
	*bytes = le64_to_cpu(c->bytes);
	return 0;
}

/* Moves the rule at `from` to the free entry `to`: its frames match one
 * entry or the other throughout, and the counts of `from` are carried.
 */
static int dpu_rule_move(struct dpu *dpu, u16 from, u16 to)
{
	struct dpu_rule *r = &dpu->rules[from];
	u64 packets, bytes;
	int err;

	err = dpu_table_write(dpu, to, r) ?:
	      dpu_counts(dpu, DPU_CLASS_TABLE, from, &packets, &bytes) ?:
	      dpu_clear(dpu, DPU_CLASS_TABLE, from);
	if (err)
		return err;
	r->carried_packets += packets;
	r->carried_bytes += bytes;
	dpu->rules[to] = *r;
	r->used = false;
	return 0;
}

static struct dpu_rule *dpu_rule_find(struct dpu *dpu, unsigned long cookie,
				      u16 *index)
{
	u16 i;

	for (i = 0; i < dpu->entries; i++) {
		if (dpu->rules[i].used && dpu->rules[i].cookie == cookie) {
			*index = i;
			return &dpu->rules[i];
		}
	}
	return NULL;
}

/* A free entry after every rule of an earlier priority and before every
 * rule of a later one, as the lowest entry matching wins. Rules are kept in
 * that order, so if none is free there, the nearest free entry is moved to
 * it, the rules between moving one entry towards where it was.
 */
static int dpu_rule_place(struct dpu *dpu, u32 prio)
{
	int first = 0, last = dpu->entries - 1, i, j, err;

	for (i = 0; i < dpu->entries; i++) {
		struct dpu_rule *r = &dpu->rules[i];

		if (r->used && r->prio < prio)
			first = i + 1;
		if (r->used && r->prio > prio && i <= last)
			last = i - 1;
	}
	for (i = first; i <= last; i++)
		if (!dpu->rules[i].used)
			return i;
	for (j = last + 1; j < dpu->entries; j++) {
		if (!dpu->rules[j].used) {
			for (i = j; i > last + 1; i--) {
				err = dpu_rule_move(dpu, i - 1, i);
				if (err)
					return err;
			}
			return last + 1;
		}
	}
	for (j = first - 1; j >= 0; j--) {
		if (!dpu->rules[j].used) {
			for (i = j; i < first - 1; i++) {
				err = dpu_rule_move(dpu, i + 1, i);
				if (err)
					return err;
			}
			return first - 1;
		}
	}
	return -ENOSPC;
}

/* Whether `ifindex` is a representor's of the eSwitch. */
static bool dpu_is_port(struct dpu *dpu, int ifindex)
{
	u16 v;

	for (v = 0; v < dpu->nports; v++)
		if (dpu->ports[v]->ndev->ifindex == ifindex)
			return true;
	return false;
}

/* The key of the direction of a connection `rule` matches, as the
 * flowtable offloads one (nf_flow_rule_match): IPv4 TCP or UDP from a
 * representor, TCP's FIN, RST or SYN clear, which the eSwitch leaves to
 * software.
 */
static int dpu_conn_key(struct dpu *dpu, struct flow_rule *rule, u8 *key)
{
	const u64 known = BIT_ULL(FLOW_DISSECTOR_KEY_META) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_PORTS) |
			  BIT_ULL(FLOW_DISSECTOR_KEY_TCP);
	struct flow_match_ipv4_addrs addrs;
	struct flow_match_ports ports;
	struct flow_match_basic basic;
	struct flow_match_meta meta;

	if (rule->match.dissector->used_keys & ~known ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
		return -EOPNOTSUPP;
	flow_rule_match_meta(rule, &meta);
	flow_rule_match_basic(rule, &basic);
	flow_rule_match_ipv4_addrs(rule, &addrs);
	flow_rule_match_ports(rule, &ports);
	if (!dpu_is_port(dpu, meta.key->ingress_ifindex) ||
	    basic.key->n_proto != htons(ETH_P_IP) ||
	    (basic.key->ip_proto != IPPROTO_TCP &&
	     basic.key->ip_proto != IPPROTO_UDP) ||
	    basic.mask->ip_proto != U8_MAX || addrs.mask->src != U32_MAX ||
	    addrs.mask->dst != U32_MAX || ports.mask->src != U16_MAX ||
	    ports.mask->dst != U16_MAX)
		return -EOPNOTSUPP;
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_TCP)) {
		const u16 ctl = TCPHDR_FIN | TCPHDR_SYN | TCPHDR_RST;
		struct flow_match_tcp m;
		u16 mask;

		flow_rule_match_tcp(rule, &m);
		mask = be16_to_cpu(m.mask->flags);
		if (be16_to_cpu(m.key->flags) & mask || mask & ~ctl)
			return -EOPNOTSUPP;
	}
	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL)) {
		struct flow_match_control m;

		flow_rule_match_control(rule, &m);
		if (m.mask->flags)
			return -EOPNOTSUPP;
	}
	key[KEY_IP_PROTO] = basic.key->ip_proto;
	memcpy(key + KEY_IP_SRC, &addrs.key->src, 4);
	memcpy(key + KEY_IP_DST, &addrs.key->dst, 4);
	memcpy(key + KEY_SRC_PORT, &ports.key->src, 2);
	memcpy(key + KEY_DST_PORT, &ports.key->dst, 2);
	return 0;
}

/* Whether `rule` is the reply's direction: its one action, the
 * connection's metadata, which the eSwitch keeps none of but its direction.
 */
static int dpu_conn_reply(struct flow_rule *rule, bool *reply)
{
	const struct flow_action_entry *act = rule->action.entries;

	if (rule->action.num_entries != 1 || act->id != FLOW_ACTION_CT_METADATA)
		return -EOPNOTSUPP;
	*reply = !act->ct_metadata.orig_dir;
	return 0;
}

static struct dpu_conn *dpu_conn_find(struct dpu *dpu, unsigned long cookie,
				      u16 *index)
{
	u16 i;

	for (i = 0; i < dpu->nconns; i++) {
		if (dpu->conns[i].used && dpu->conns[i].cookie == cookie) {
			*index = i;
			return &dpu->conns[i];
		}
	}
	return NULL;
}

static int dpu_conn_replace(struct dpu_ct_zone *z, struct flow_cls_offload *f)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct dpu *dpu = z->dpu;
	u8 key[KEY_LEN] = {};
	struct dpu_cmd *c;
	bool reply;
	u16 index;
	int err;

	err = dpu_conn_key(dpu, rule, key) ?: dpu_conn_reply(rule, &reply);
	if (err)
		return err;
	mutex_lock(&dpu->table_lock);
	if (!dpu_conn_find(dpu, f->cookie, &index)) {
		for (index = 0; index < dpu->nconns; index++)
			if (!dpu->conns[index].used)
				break;
		err = index < dpu->nconns ? 0 : -ENOSPC;
	}
	if (!err) {
		c = dpu_cmd(dpu, DPU_CLASS_CT, DPU_SET, index);
		c->action = reply ? DPU_CONN_REPLY : 0;
		c->vports = cpu_to_le16(z->zone);
		memcpy(c->key, key, KEY_LEN);
		err = dpu_ctrl(dpu, DPU_CONN_LEN, 0);
	}
	if (!err)
		dpu->conns[index] = (struct dpu_conn){
			.used = true,
			.cookie = f->cookie,
			.zone = z,
			.lastused = jiffies,
		};
	mutex_unlock(&dpu->table_lock);
	return err;
}

static int dpu_conn_destroy(struct dpu *dpu, struct flow_cls_offload *f)
{
	struct dpu_conn *c;
	int err = -ENOENT;
	u16 index;

	mutex_lock(&dpu->table_lock);
	c = dpu_conn_find(dpu, f->cookie, &index);
	if (c)
		err = dpu_clear(dpu, DPU_CLASS_CT, index);
	if (!err)
		c->used = false;
	mutex_unlock(&dpu->table_lock);
	return err;
}

static int dpu_conn_stats(struct dpu *dpu, struct flow_cls_offload *f)
{
	u64 packets, bytes;
	struct dpu_conn *c;
	u16 index;
	int err;

	mutex_lock(&dpu->table_lock);
	c = dpu_conn_find(dpu, f->cookie, &index);
	err = c ? dpu_counts(dpu, DPU_CLASS_CT, index, &packets, &bytes) : -ENOENT;
	if (!err) {
		if (packets != c->reported_packets)
			c->lastused = jiffies;
		flow_stats_update(&f->stats, bytes - c->reported_bytes,
				  packets - c->reported_packets, 0, c->lastused,
				  FLOW_ACTION_HW_STATS_DELAYED);
		c->reported_packets = packets;
		c->reported_bytes = bytes;
	}
	mutex_unlock(&dpu->table_lock);
	return err;
}

/* A zone's flowtable's offload of a direction of its connections. */
static int dpu_ct_cb(enum tc_setup_type type, void *type_data, void *cb_priv)
{
	struct flow_cls_offload *f = type_data;
	struct dpu_ct_zone *z = cb_priv;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;
	switch (f->command) {
	case FLOW_CLS_REPLACE:
		return dpu_conn_replace(z, f);
	case FLOW_CLS_DESTROY:
		return dpu_conn_destroy(z->dpu, f);
	case FLOW_CLS_STATS:
		return dpu_conn_stats(z->dpu, f);
	default:
		return -EOPNOTSUPP;
	}
}

/* Zone `zone`'s flowtable `ft`, bound for one more ct rule. */
static struct dpu_ct_zone *dpu_ct_zone_get(struct dpu *dpu,
					   struct nf_flowtable *ft, u16 zone)
{
	struct dpu_ct_zone *z;
	int err;

	mutex_lock(&dpu->ct_lock);
	list_for_each_entry(z, &dpu->zones, list) {
		if (z->ft == ft) {
			z->rules++;
			goto out;
		}
	}
	z = kzalloc(sizeof(*z), GFP_KERNEL);
	if (!z) {
		z = ERR_PTR(-ENOMEM);
		goto out;
	}
	*z = (struct dpu_ct_zone){ .dpu = dpu, .ft = ft, .zone = zone, .rules = 1 };
	err = nf_flow_table_offload_add_cb(ft, dpu_ct_cb, z);
	if (err) {
		kfree(z);
		z = ERR_PTR(err);
		goto out;
	}
	list_add(&z->list, &dpu->zones);
out:
	mutex_unlock(&dpu->ct_lock);
	return z;
}

/* Lets go of `z` for a ct rule: with the last, unbinds its flowtable and
 * takes its connections out of the connection table.
 */
static void dpu_ct_zone_put(struct dpu *dpu, struct dpu_ct_zone *z)
{
	u16 i;

	if (!z)
		return;
	mutex_lock(&dpu->ct_lock);
	if (--z->rules) {
		mutex_unlock(&dpu->ct_lock);
		return;
	}
	list_del(&z->list);
	nf_flow_table_offload_del_cb(z->ft, dpu_ct_cb, z);
	mutex_lock(&dpu->table_lock);
	for (i = 0; i < dpu->nconns; i++) {
		if (dpu->conns[i].used && dpu->conns[i].zone == z) {
			dpu_clear(dpu, DPU_CLASS_CT, i);
			dpu->conns[i].used = false;
		}
	}
	mutex_unlock(&dpu->table_lock);
	mutex_unlock(&dpu->ct_lock);
	kfree(z);
}

static int dpu_flower_replace(struct dpu_port *port, struct flow_cls_offload *f)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct netlink_ext_ack *extack = f->common.extack;
	struct dpu *dpu = port->dpu;
	struct dpu_rule new = {
		.used = true,
		.cookie = f->cookie,
		.prio = f->common.prio,
		.lastused = jiffies,
	};
	struct dpu_ct_zone *old = NULL;
	struct nf_flowtable *ft = NULL;
	struct dpu_rule *r;
	u16 index;
	int err;

	err = dpu_flower_key(port, rule, f->common.chain_index, new.key,
			     new.mask, extack);
	if (err)
		return err;
	err = dpu_flower_action(port, rule, &new, &ft, extack);
	if (err)
		return err;
	if (ft) {
		new.zone = dpu_ct_zone_get(dpu, ft, new.vports);
		if (IS_ERR(new.zone))
			return PTR_ERR(new.zone);
	}

	mutex_lock(&dpu->table_lock);
	r = dpu_rule_find(dpu, f->cookie, &index);
	if (r) {
		old = r->zone;
	} else {
		err = dpu_rule_place(dpu, f->common.prio);
		if (err == -ENOSPC)
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch's flow table has no room for the rule");
		if (err < 0)
			goto out;
		index = err;
	}
	err = dpu_table_write(dpu, index, &new);
	if (!err)
		dpu->rules[index] = new;
out:
	mutex_unlock(&dpu->table_lock);
	dpu_ct_zone_put(dpu, err ? new.zone : old);
	return err;
}

static int dpu_flower_destroy(struct dpu *dpu, struct flow_cls_offload *f)
{
	struct dpu_ct_zone *zone = NULL;
	struct dpu_rule *r;
	int err = -ENOENT;
	u16 index;

	mutex_lock(&dpu->table_lock);
	r = dpu_rule_find(dpu, f->cookie, &index);
	if (r) {
		err = dpu_clear(dpu, DPU_CLASS_TABLE, index);
		r->used = err;
		/* Even if the command failed: tc frees the flowtable next. */
		zone = r->zone;
		r->zone = NULL;
	}
	mutex_unlock(&dpu->table_lock);
	dpu_ct_zone_put(dpu, zone);
	return err;
}

static int dpu_flower_stats(struct dpu *dpu, struct flow_cls_offload *f)
{
	struct dpu_rule *r;
	u64 packets, bytes;
	u16 index;
	int err;

	mutex_lock(&dpu->table_lock);
	r = dpu_rule_find(dpu, f->cookie, &index);
	err = r ? dpu_counts(dpu, DPU_CLASS_TABLE, index, &packets, &bytes) : -ENOENT;
	if (err) {
		mutex_unlock(&dpu->table_lock);
		return err;
	}
	packets += r->carried_packets;
	bytes += r->carried_bytes;
	if (packets != r->reported_packets)
		r->lastused = jiffies;
	flow_stats_update(&f->stats, bytes - r->reported_bytes,
			  packets - r->reported_packets, 0, r->lastused,
			  FLOW_ACTION_HW_STATS_DELAYED);
	r->reported_packets = packets;
	r->reported_bytes = bytes;
	mutex_unlock(&dpu->table_lock);
	return 0;
}

static int dpu_setup_tc_block_cb(enum tc_setup_type type, void *type_data,
				 void *cb_priv)
{
	struct dpu_port *port = cb_priv;
	struct flow_cls_offload *f = type_data;

	if (type != TC_SETUP_CLSFLOWER ||
	    !tc_can_offload_extack(port->ndev, f->common.extack))
		return -EOPNOTSUPP;
	switch (f->command) {
	case FLOW_CLS_REPLACE:
		return dpu_flower_replace(port, f);
	case FLOW_CLS_DESTROY:
		return dpu_flower_destroy(port->dpu, f);
	case FLOW_CLS_STATS:
		return dpu_flower_stats(port->dpu, f);
	default:
		return -EOPNOTSUPP;
	}
}

static LIST_HEAD(dpu_block_cb_list);

static int dpu_setup_tc(struct net_device *ndev, enum tc_setup_type type,
			void *type_data)
{
	struct dpu_port *port = netdev_priv(ndev);

	if (type != TC_SETUP_BLOCK)
		return -EOPNOTSUPP;
	return flow_block_cb_setup_simple(type_data, &dpu_block_cb_list,
					  dpu_setup_tc_block_cb, port, port,
					  true);
}

static const struct net_device_ops dpu_netdev_ops = {
	.ndo_open = dpu_open,
	.ndo_stop = dpu_stop,
	.ndo_start_xmit = dpu_xmit,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_setup_tc = dpu_setup_tc,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

/* Queue `index`'s ring, its interrupt its vector of the same number if
 * `irq`.
 */
static int dpu_ring_init(struct dpu *dpu, struct dpu_ring *r, u16 index,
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

static void dpu_ring_fini(struct dpu_ring *r, enum dma_data_direction dir)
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

static int dpu_port_init(struct dpu *dpu, u16 vport)
{
	struct net_device *ndev;
	struct dpu_port *port;

	ndev = alloc_etherdev(sizeof(*port));
	if (!ndev)
		return -ENOMEM;
	SET_NETDEV_DEV(ndev, &dpu->pdev->dev);
	ndev->netdev_ops = &dpu_netdev_ops;
	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	ndev->hw_features |= NETIF_F_HW_TC;
	ndev->features |= NETIF_F_HW_TC;
	eth_hw_addr_random(ndev);

	port = netdev_priv(ndev);
	port->dpu = dpu;
	port->ndev = ndev;
	port->vport = vport;
	dpu->ports[vport] = port;
	return 0;
}

/* The CPU port's queue pair, its receive ring filled. */
static int dpu_cpu_port_init(struct dpu *dpu)
{
	int err;
	u16 id;

	init_dummy_netdev(&dpu->napi_dev);
	netif_napi_add(&dpu->napi_dev, &dpu->napi, dpu_poll);
	napi_enable(&dpu->napi);
	dpu->napi_added = true;

	err = dpu_ring_init(dpu, &dpu->rx, DPU_RXQ, true);
	if (err)
		return err;
	err = dpu_ring_init(dpu, &dpu->tx, DPU_TXQ, true);
	if (err)
		return err;
	for (id = 0; id < dpu->rx.size; id++) {
		err = dpu_rx_fill(&dpu->rx, id);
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

	for (v = 0; dpu->ports && v < dpu->nports; v++) {
		struct dpu_port *port = dpu->ports[v];

		if (port && port->nd_registered)
			unregister_netdev(port->ndev);
		if (port && port->dl_registered)
			devlink_port_unregister(&port->dl_port);
	}
	if (dpu->mdev.common)
		vp_modern_set_status(&dpu->mdev, 0);
	if (dpu->napi_added) {
		napi_disable(&dpu->napi);
		netif_napi_del(&dpu->napi);
	}
	dpu_ring_fini(&dpu->ctrl, DMA_TO_DEVICE);
	if (dpu->ctrl_buf)
		dma_free_coherent(&pdev->dev, sizeof(*dpu->ctrl_buf),
				  dpu->ctrl_buf, dpu->ctrl_dma);
	dpu_ring_fini(&dpu->tx, DMA_TO_DEVICE);
	dpu_ring_fini(&dpu->rx, DMA_FROM_DEVICE);
	for (v = 0; dpu->ports && v < dpu->nports; v++)
		if (dpu->ports[v])
			free_netdev(dpu->ports[v]->ndev);
	kfree(dpu->ports);
	pci_free_irq_vectors(pdev);
	kfree(dpu->conns);
	kfree(dpu->rules);
	if (dpu->regs)
		pci_iounmap(pdev, dpu->regs);
	WARN_ON(!list_empty(&dpu->zones));
	mutex_destroy(&dpu->ct_lock);
	mutex_destroy(&dpu->table_lock);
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
	return vp_modern_get_num_queues(mdev) == 3 ? 0 : -ENODEV;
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
	mutex_init(&dpu->table_lock);
	mutex_init(&dpu->ct_lock);
	INIT_LIST_HEAD(&dpu->zones);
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
	err = pci_alloc_irq_vectors(pdev, 2, 2, PCI_IRQ_MSIX);
	if (err < 0)
		goto err;

	/* The eSwitch's registers; the reset emptied its flow table. */
	dpu->regs = pci_iomap(pdev, 0, 0);
	if (!dpu->regs) {
		err = -ENOMEM;
		goto err;
	}
	dpu->entries = FIELD_GET(DPU0_ECPF_REGS__ENTRIES__ENTRIES_bm,
				 ioread32(dpu->regs + REG(ENTRIES)));
	dpu->rules = kcalloc(dpu->entries, sizeof(*dpu->rules), GFP_KERNEL);
	dpu->nconns = FIELD_GET(DPU0_ECPF_REGS__CONNS__CONNS_bm,
				ioread32(dpu->regs + REG(CONNS)));
	dpu->conns = kcalloc(dpu->nconns, sizeof(*dpu->conns), GFP_KERNEL);
	dpu->nports = FIELD_GET(DPU0_ECPF_REGS__VPORTS__VPORTS_bm,
				ioread32(dpu->regs + REG(VPORTS)));
	dpu->ports = kcalloc(dpu->nports, sizeof(*dpu->ports), GFP_KERNEL);
	if (!dpu->rules || !dpu->conns || !dpu->ports) {
		err = -ENOMEM;
		goto err;
	}

	/* What tells the eSwitch from another's. */
	switch_id = (u64)pci_domain_nr(pdev->bus) << 16 | pci_dev_id(pdev);
	dpu->switch_id.id_len = sizeof(switch_id);
	memcpy(dpu->switch_id.id, &switch_id, sizeof(switch_id));

	err = dpu_cpu_port_init(dpu);
	if (err)
		goto err;
	dpu->ctrl_buf = dma_alloc_coherent(&pdev->dev, sizeof(*dpu->ctrl_buf),
					   &dpu->ctrl_dma, GFP_KERNEL);
	if (!dpu->ctrl_buf) {
		err = -ENOMEM;
		goto err;
	}
	err = dpu_ring_init(dpu, &dpu->ctrl, DPU_CTRLQ, false);
	if (err)
		goto err;
	for (v = 0; v < dpu->nports; v++) {
		err = dpu_port_init(dpu, v);
		if (err)
			goto err;
	}
	vp_modern_set_status(&dpu->mdev, VIRTIO_CONFIG_S_ACKNOWLEDGE |
					 VIRTIO_CONFIG_S_DRIVER |
					 VIRTIO_CONFIG_S_FEATURES_OK |
					 VIRTIO_CONFIG_S_DRIVER_OK);
	dpu_ring_kick(&dpu->rx);
	for (v = 0; v < dpu->nports; v++) {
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
