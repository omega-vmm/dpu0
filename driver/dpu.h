/* SPDX-License-Identifier: GPL-2.0 OR MIT */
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
 * connections, once established, go in the exact table, each direction an
 * entry, in this memory and cached by the eSwitch (exact.c). A frame without its connection takes the slow path
 * whole, and tc runs it from chain 0 in software. A zone's flowtable is
 * bound and unbound under ct_lock, never under table_lock, which its
 * callbacks take under the flowtable's own lock. The table's lowest numbered rule wins, so a
 * rule goes between those of tc priorities before and after its own, and
 * none moves: each keeps its counters.
 */

#ifndef DPU_H
#define DPU_H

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

/* A frame's key, as the eSwitch parses it (dpu0_pkg): the first KEY_LEN of
 * its bytes, the rest zero. The eSwitch says how many it has, key_len.
 */
#define KEY_LEN 32
#define DPU_KEY_MAX 128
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
#define DPU_CLASS_EXACT 1
#define DPU_CLASS_PARSER 2
#define DPU_CLASS_KEYSET 3
#define DPU_CLASS_EDIT 4
#define DPU_CLASS_FLOWS 5
#define DPU_SET 0
#define DPU_DEL 1
#define DPU_READ 2
#define DPU_COMMIT 3
#define DPU_ACTION_FORWARD 0
#define DPU_ACTION_DROP 1
#define DPU_ACTION_CT 2
#define DPU_ACTION_NEXT 4

struct dpu_cmd {
	u8 class;
	u8 command;
	/* Or that of an edit, for an entry's SET in the exact table. */
	__le16 entry;
	u8 action;
	/* ACTION_CT's chain, or a connection's KEY_CT, ACTION_NEXT's; or the
	 * low half of a rule's edit, ACTION_FORWARD's.
	 */
	u8 chain;
	/* ACTION_FORWARD's vports and, above them, its edit's high half; or
	 * ACTION_CT's or a connection's zone.
	 */
	__le16 vports;
	/* The key, and then a rule's mask, each the eSwitch's key_len bytes;
	 * or a connection's struct dpu_tuple, and zeros to its exact_len.
	 */
	u8 match[2 * DPU_KEY_MAX];
} __packed;

/* A connection's direction, as the eSwitch's keyset for one picks it. */
struct dpu_tuple {
	u8 proto;
	__be32 src;
	__be32 dst;
	__be16 sport;
	__be16 dport;
} __packed;

#define DPU_CMD_HEAD offsetof(struct dpu_cmd, action)
#define DPU_CMD_MATCH offsetof(struct dpu_cmd, match)

/* A P4 program, as p4/dpu0-p4c compiles it: the bytes of its key and of the
 * exact table's match and the parser's steps it takes, and the first header's
 * sel. After it are its rows, each as a row's command has it after its head;
 * keysets 1 and on, each exact_len of the key's bytes and then as many masks;
 * and its nrules own rules, each its action's 4 bytes, its edit, its key and its
 * mask.
 */
#define DPU_PROGRAM_MAGIC "DPU0"
#define DPU_PROGRAM_VERSION 3
#define DPU_ROW_LEN 32
#define DPU_NAME_LEN 32
/* An edit, as its command has it after its head: zeros are none. */
#define DPU_EDIT_LEN 44

struct dpu_program {
	u8 magic[4];
	__le16 version;
	__le16 nrows;
	__le16 key_len;
	__le16 steps;
	u8 sel[4];
	char name[DPU_NAME_LEN];
	__le16 exact_len;
	__le16 nrules;
	u8 data[];
} __packed;

/* What root writes to the device's p4_entries, by p4/dpu0-p4ctl: an entry of
 * the P4 program's to put in or, of the same cookie, to change, or to take
 * out. A cookie is the writer's, and not 0. A rule, of the flow table, goes
 * after those of a lower prio, and its head, key and mask are its command's;
 * and an entry in the exact table has its value for a key. One that forwards
 * may have an edit, for which the driver finds a place.
 */
#define DPU_P4_SET 0
#define DPU_P4_DEL 1

struct dpu_p4_write {
	u8 op;
	u8 exact;
	__le16 zero;
	__le32 prio;
	__le64 cookie;
	u8 head[4];
	u8 key[DPU_KEY_MAX];
	u8 mask[DPU_KEY_MAX];
	u8 edit[DPU_EDIT_LEN];
} __packed;

/* And what is read there: each place of the flow table and then of the exact
 * table, zeros if none of the writer's is in it.
 */
struct dpu_p4_read {
	__le64 cookie;
	__le64 packets;
	__le64 bytes;
	__le64 exact;
} __packed;

struct dpu_counters {
	__le64 packets;
	__le64 bytes;
} __packed;

/* An entry of the exact table in memory, as the eSwitch reads it (dpu0_flows):
 * that it is one, its edit and its command's head, then its match's value, and
 * its counts, which the eSwitch writes.
 */
struct dpu_flow {
	union {
		struct {
			__le16 used;
			__le16 edit;
			u8 action;
			u8 chain;
			__le16 number;
		};
		u64 word;
	};
	u8 value[40];
	__le64 packets;
	__le64 bytes;
};

/* What the controlq's chain points to: a command, then its result and ack. */
struct dpu_ctrl_buf {
	struct dpu_cmd cmd;
	union {
		struct dpu_counters counters;
		/* Where a connection was set. */
		__le16 entry;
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
	u8 key[DPU_KEY_MAX];
	u8 mask[DPU_KEY_MAX];
	u8 action;
	u8 chain;
	u16 vports;
	/* A P4 entry's, or 0; chain and vports have it too. */
	u16 edit;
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

/* A connection's direction in the exact table. */
struct dpu_conn {
	bool used;
	unsigned long cookie;
	struct dpu_ct_zone *zone;
	/* A P4 entry's, or 0. */
	u16 edit;
	/* What its place in memory had counted before it. */
	u64 before_packets;
	u64 before_bytes;
	u64 reported_packets;
	u64 reported_bytes;
	u64 lastused;
};

/* An edit in the eSwitch, and how many entries have it. */
struct dpu_edit {
	u32 refs;
	u8 data[DPU_EDIT_LEN];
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
	u16 key_len;
	u16 exact_len;
	u16 entries;
	struct dpu_rule *rules;
	/* The exact table's, in `flows`, if it is in memory, in sets of flow_ways,
	 * and what is known of each; and their indices by their cookies.
	 */
	u32 nconns;
	struct dpu_conn *conns;
	struct xarray cookies;
	struct dpu_flow *flows;
	dma_addr_t flows_dma;
	size_t flows_bytes;
	u32 flow_ways;
	u16 nedits;
	struct dpu_edit *edits;
	/* The P4 program loaded, if any: from the eSwitch's reset, it has that
	 * of flower's key. The rules and connections are then its entries.
	 */
	char program[DPU_NAME_LEN];
	/* The zones bound, under ct_lock. */
	struct mutex ct_lock;
	struct list_head zones;
	struct dpu_ring ctrl;
	struct dpu_ctrl_buf *ctrl_buf;
	dma_addr_t ctrl_dma;
	bool ctrl_broken;
};

/* ring.c */
void dpu_ring_desc(struct dpu_ring *r, u16 id, dma_addr_t addr, u32 len,
		   u16 flags);
void dpu_ring_post(struct dpu_ring *r, u16 id, dma_addr_t addr, u32 len,
		   u16 flags);
void dpu_ring_kick(struct dpu_ring *r);
bool dpu_ring_used(struct dpu_ring *r, u16 *id, u32 *len);
int dpu_rx_fill(struct dpu_ring *r, u16 id);
int dpu_poll(struct napi_struct *napi, int budget);
int dpu_open(struct net_device *ndev);
int dpu_stop(struct net_device *ndev);
netdev_tx_t dpu_xmit(struct sk_buff *skb, struct net_device *ndev);
int dpu_ring_init(struct dpu *dpu, struct dpu_ring *r, u16 index,
		  bool irq);
void dpu_ring_fini(struct dpu_ring *r, enum dma_data_direction dir);

/* flower.c */
int dpu_ctrl(struct dpu *dpu, size_t in, size_t out);
struct dpu_cmd *dpu_cmd(struct dpu *dpu, u8 class, u8 command, u16 index);
int dpu_table_write(struct dpu *dpu, u16 index, const struct dpu_rule *r);
int dpu_clear(struct dpu *dpu, u8 class, u16 index);
int dpu_counts(struct dpu *dpu, u8 class, u16 index, u64 *packets, u64 *bytes);
struct dpu_rule *dpu_rule_find(struct dpu *dpu, unsigned long cookie,
			       u16 *index);
int dpu_rule_place(struct dpu *dpu, u32 prio);
int dpu_setup_tc(struct net_device *ndev, enum tc_setup_type type,
		 void *type_data);

/* exact.c */
int dpu_exact_init(struct dpu *dpu);
int dpu_exact_start(struct dpu *dpu);
void dpu_exact_fini(struct dpu *dpu);
int dpu_exact_set(struct dpu *dpu, const u8 *head, u16 edit, const u8 *value);
int dpu_exact_clear(struct dpu *dpu, u32 index);
int dpu_exact_counts(struct dpu *dpu, u32 index, u64 *packets, u64 *bytes);
struct dpu_conn *dpu_conn_find(struct dpu *dpu, unsigned long cookie,
			       u32 *index);
int dpu_conn_put(struct dpu *dpu, u32 index, struct dpu_conn conn);
int dpu_conn_del(struct dpu *dpu, u32 index);

/* program.c */
void dpu_edit_put(struct dpu *dpu, u16 edit);
int dpu_flash_update(struct devlink *devlink,
		     struct devlink_flash_update_params *params,
		     struct netlink_ext_ack *extack);
int dpu_info_get(struct devlink *devlink, struct devlink_info_req *req,
		 struct netlink_ext_ack *extack);

extern const struct attribute_group *dpu_groups[];
extern const struct net_device_ops dpu_netdev_ops;

#endif
