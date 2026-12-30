// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * tc flower rules and conntrack's connections, in the eSwitch's
 * tables by commands on the controlq.
 */

#include "dpu.h"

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
int dpu_ctrl(struct dpu *dpu, size_t in, size_t out)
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
struct dpu_cmd *dpu_cmd(struct dpu *dpu, u8 class, u8 command, u16 index)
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
	memcpy(c->match, r->key, KEY_LEN);
	memcpy(c->match + dpu->key_len, r->mask, KEY_LEN);
	return dpu_ctrl(dpu, DPU_CMD_MATCH + 2 * dpu->key_len, 0);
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

/* The tuple of the direction of a connection `rule` matches, as the
 * flowtable offloads one (nf_flow_rule_match): IPv4 TCP or UDP from a
 * representor, TCP's FIN, RST or SYN clear, which the eSwitch leaves to
 * software.
 */
static int dpu_conn_key(struct dpu *dpu, struct flow_rule *rule,
			struct dpu_tuple *t)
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
	*t = (struct dpu_tuple){
		.proto = basic.key->ip_proto,
		.src = addrs.key->src,
		.dst = addrs.key->dst,
		.sport = ports.key->src,
		.dport = ports.key->dst,
	};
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
	struct dpu_tuple tuple;
	struct dpu_cmd *c;
	u16 index, old;
	bool reply;
	int err;

	err = dpu_conn_key(dpu, rule, &tuple) ?: dpu_conn_reply(rule, &reply);
	if (err)
		return err;
	mutex_lock(&dpu->table_lock);
	/* The eSwitch chooses its entry: the one it has, if it is there. */
	c = dpu_cmd(dpu, DPU_CLASS_EXACT, DPU_SET, 0);
	c->action = DPU_ACTION_NEXT;
	c->chain = KEY_CT_TRK | KEY_CT_EST | (reply ? KEY_CT_RPL : 0);
	c->vports = cpu_to_le16(z->zone);
	memcpy(c->match, &tuple, sizeof(tuple));
	err = dpu_ctrl(dpu, DPU_CMD_MATCH + dpu->exact_len,
		       sizeof(dpu->ctrl_buf->entry));
	if (err)
		goto unlock;
	index = le16_to_cpu(dpu->ctrl_buf->entry);
	if (index >= dpu->nconns) {
		err = -EIO;
		goto unlock;
	}
	/* One flow is one connection: an entry it had elsewhere is stale. */
	if (dpu_conn_find(dpu, f->cookie, &old) && old != index) {
		dpu_clear(dpu, DPU_CLASS_EXACT, old);
		dpu->conns[old].used = false;
	}
	dpu->conns[index] = (struct dpu_conn){
		.used = true,
		.cookie = f->cookie,
		.zone = z,
		.lastused = jiffies,
	};
unlock:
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
		err = dpu_clear(dpu, DPU_CLASS_EXACT, index);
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
	err = c ? dpu_counts(dpu, DPU_CLASS_EXACT, index, &packets, &bytes) : -ENOENT;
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
 * takes its connections out of the exact table.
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
			dpu_clear(dpu, DPU_CLASS_EXACT, i);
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
	if (dpu->program[0]) {
		NL_SET_ERR_MSG_MOD(extack, "the eSwitch's parser has a program loaded, whose key is not flower's");
		err = -EOPNOTSUPP;
		goto out;
	}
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

int dpu_setup_tc(struct net_device *ndev, enum tc_setup_type type,
		 void *type_data)
{
	struct dpu_port *port = netdev_priv(ndev);

	if (type != TC_SETUP_BLOCK)
		return -EOPNOTSUPP;
	return flow_block_cb_setup_simple(type_data, &dpu_block_cb_list,
					  dpu_setup_tc_block_cb, port, port,
					  true);
}
