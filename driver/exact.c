// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * The exact table's entries: in this memory, table_entries of them at most,
 * of which the eSwitch then caches those in use (dpu0_flows), or without it
 * in the eSwitch alone. In memory it is a hash table of sets, by the CRC-32
 * of a table's number and a match's value, whose entries this writes and the
 * eSwitch reads, but for their counts, which it writes as it lets go of them.
 */

#include "dpu.h"

#include <linux/crc32.h>
#include <linux/mm.h>

static unsigned int table_entries = 65536;
module_param(table_entries, uint, 0444);
MODULE_PARM_DESC(table_entries,
		 "entries of the exact table in memory, 64 bytes each, 0 for the eSwitch's own alone");

/* An entry's first 8 bytes, which are written, and so read, at once. */
static u64 dpu_flow_head(const u8 *head, u16 edit)
{
	union {
		struct {
			__le16 used;
			__le16 edit;
			u8 head[4];
		};
		u64 word;
	} h = { .used = cpu_to_le16(1), .edit = cpu_to_le16(edit) };

	memcpy(h.head, head, sizeof(h.head));
	return h.word;
}

/* A command of the match of `f`, with `out` bytes of result. */
static int dpu_flow_ctrl(struct dpu *dpu, u8 command, const struct dpu_flow *f,
			 size_t out)
{
	struct dpu_cmd *c = dpu_cmd(dpu, DPU_CLASS_FLOWS, command, 0);

	c->vports = f->number;
	memcpy(c->match, f->value, dpu->exact_len);
	return dpu_ctrl(dpu, DPU_CMD_MATCH + dpu->exact_len, out);
}

static void dpu_flow_counts(const struct dpu_flow *f, u64 *packets, u64 *bytes)
{
	*packets = le64_to_cpu(READ_ONCE(f->packets));
	*bytes = le64_to_cpu(READ_ONCE(f->bytes));
}

/* The entry of a match, or else a free one of its set. */
static int dpu_flow_place(struct dpu *dpu, const u8 *head, const u8 *value,
			  bool *found)
{
	int i, first, spare = -ENOSPC;
	u32 crc;

	crc = crc32_le(0, head + 2, sizeof(__le16));
	crc = crc32_le(crc, value, dpu->exact_len);
	first = (crc & (dpu->nconns / dpu->flow_ways - 1)) * dpu->flow_ways;
	*found = false;
	for (i = first; i < first + dpu->flow_ways; i++) {
		const struct dpu_flow *f = &dpu->flows[i];

		if (!dpu->conns[i].used) {
			if (spare < 0)
				spare = i;
		} else if (!memcmp(&f->number, head + 2, sizeof(f->number)) &&
			   !memcmp(f->value, value, dpu->exact_len)) {
			*found = true;
			return i;
		}
	}
	return spare;
}

static int dpu_flow_set(struct dpu *dpu, const u8 *head, u16 edit,
			const u8 *value)
{
	struct dpu_flow *f;
	bool found;
	int i, err;

	i = dpu_flow_place(dpu, head, value, &found);
	if (i < 0)
		return i;
	f = &dpu->flows[i];
	if (!found) {
		memcpy(f->value, value, dpu->exact_len);
		f->packets = 0;
		f->bytes = 0;
		dma_wmb();
	}
	WRITE_ONCE(f->word, dpu_flow_head(head, edit));
	dma_wmb();
	/* What the eSwitch has of it, or of there being none, is old. */
	err = dpu_flow_ctrl(dpu, DPU_DEL, f, 0);
	if (err)
		return err;
	dma_rmb();
	dpu_flow_counts(f, &dpu->conns[i].before_packets,
			&dpu->conns[i].before_bytes);
	return i;
}

/* Puts a match in the table, or changes its entry: its command's head, but
 * for its edit, and its value, exact_len bytes. Its index, whose counts are
 * from here on, or -ENOSPC if its set has no room. What the index had before,
 * the caller lets go of.
 */
int dpu_exact_set(struct dpu *dpu, const u8 *head, u16 edit, const u8 *value)
{
	struct dpu_cmd *c;
	u16 index;
	int err;

	lockdep_assert_held(&dpu->table_lock);
	if (dpu->flows)
		return dpu_flow_set(dpu, head, edit, value);
	c = dpu_cmd(dpu, DPU_CLASS_EXACT, DPU_SET, edit);
	memcpy((u8 *)c + DPU_CMD_HEAD, head, 4);
	memcpy(c->match, value, dpu->exact_len);
	err = dpu_ctrl(dpu, DPU_CMD_MATCH + dpu->exact_len,
		       sizeof(dpu->ctrl_buf->entry));
	/* Refused: its set is full, if the entry is one at all. */
	if (err)
		return err == -EIO && !dpu->ctrl_broken ? -ENOSPC : err;
	index = le16_to_cpu(dpu->ctrl_buf->entry);
	return index < dpu->nconns ? index : -EIO;
}

/* Takes entry `index` out: no frame goes by it from here on. */
int dpu_exact_clear(struct dpu *dpu, u32 index)
{
	struct dpu_flow *f;

	if (!dpu->flows)
		return dpu_clear(dpu, DPU_CLASS_EXACT, index);
	f = &dpu->flows[index];
	WRITE_ONCE(f->word, f->word & ~(u64)cpu_to_le64(1));
	dma_wmb();
	return dpu_flow_ctrl(dpu, DPU_DEL, f, 0);
}

/* Its counts since it was set: those the eSwitch has, if it caches it, or
 * else those in memory, which are then all of them.
 */
int dpu_exact_counts(struct dpu *dpu, u32 index, u64 *packets, u64 *bytes)
{
	const struct dpu_conn *c = &dpu->conns[index];
	struct dpu_counters *n = &dpu->ctrl_buf->counters;
	int err;

	if (!dpu->flows)
		return dpu_counts(dpu, DPU_CLASS_EXACT, index, packets, bytes);
	err = dpu_flow_ctrl(dpu, DPU_READ, &dpu->flows[index], sizeof(*n));
	if (err)
		return err;
	*packets = le64_to_cpu(n->packets);
	*bytes = le64_to_cpu(n->bytes);
	if (*packets == U64_MAX) {
		dma_rmb();
		dpu_flow_counts(&dpu->flows[index], packets, bytes);
	}
	*packets -= c->before_packets;
	*bytes -= c->before_bytes;
	return 0;
}

/* The entries there are to be: as many in memory as asked for, or as there is
 * memory for in one piece, or the eSwitch's own.
 */
int dpu_exact_init(struct dpu *dpu)
{
	u32 reg = ioread32(dpu->regs + REG(FLOWS));
	u32 ways = FIELD_GET(DPU0_ECPF_REGS__FLOWS__WAYS_bm, reg);
	u32 most = FIELD_GET(DPU0_ECPF_REGS__FLOWS__LOG2_bm, reg);
	u32 sets;

	BUILD_BUG_ON(sizeof(struct dpu_flow) != 64);
	dpu->nconns = FIELD_GET(DPU0_ECPF_REGS__CONNS__CONNS_bm,
				ioread32(dpu->regs + REG(CONNS)));
	if (table_entries && is_power_of_2(ways) &&
	    dpu->exact_len <= sizeof_field(struct dpu_flow, value)) {
		sets = clamp(table_entries / ways, 1U, 1U << min(most, 24U));
		for (sets = rounddown_pow_of_two(sets); sets; sets /= 2) {
			dpu->flows_bytes = (size_t)sets * ways * sizeof(*dpu->flows);
			/* At its size's alignment, so at a page's. */
			dpu->flows_bytes = PAGE_ALIGN(dpu->flows_bytes);
			dpu->flows = dma_alloc_coherent(&dpu->pdev->dev,
							dpu->flows_bytes,
							&dpu->flows_dma,
							GFP_KERNEL | __GFP_NOWARN);
			if (dpu->flows)
				break;
		}
		if (dpu->flows) {
			dpu->nconns = sets * ways;
			dpu->flow_ways = ways;
		}
	}
	dpu->conns = kvcalloc(dpu->nconns, sizeof(*dpu->conns), GFP_KERNEL);
	return dpu->conns ? 0 : -ENOMEM;
}

/* Has the eSwitch use the memory, once its controlq is there. */
int dpu_exact_start(struct dpu *dpu)
{
	struct dpu_cmd *c;
	__le64 dma;
	int err;

	if (!dpu->flows)
		return 0;
	mutex_lock(&dpu->table_lock);
	c = dpu_cmd(dpu, DPU_CLASS_FLOWS, DPU_SET,
		    ilog2(dpu->nconns / dpu->flow_ways));
	dma = cpu_to_le64(dpu->flows_dma);
	memcpy(c->match, &dma, sizeof(dma));
	err = dpu_ctrl(dpu, DPU_CMD_MATCH + sizeof(dma), 0);
	mutex_unlock(&dpu->table_lock);
	return err;
}

/* Once the eSwitch is reset, and what it had under way to memory is over. */
void dpu_exact_fini(struct dpu *dpu)
{
	u32 reg;

	if (dpu->flows &&
	    read_poll_timeout(ioread32, reg,
			      !(reg & DPU0_ECPF_REGS__FLOWS__ACTIVE_bm), 10,
			      DPU_CTRL_TIMEOUT_US, false,
			      dpu->regs + REG(FLOWS)))
		dev_err(&dpu->pdev->dev, "the eSwitch still has its table's memory, which is left to it\n");
	else if (dpu->flows)
		dma_free_coherent(&dpu->pdev->dev, dpu->flows_bytes, dpu->flows,
				  dpu->flows_dma);
	kvfree(dpu->conns);
	xa_destroy(&dpu->cookies);
}

struct dpu_conn *dpu_conn_find(struct dpu *dpu, unsigned long cookie,
			       u32 *index)
{
	void *at = xa_load(&dpu->cookies, cookie);

	if (!at)
		return NULL;
	*index = xa_to_value(at);
	return &dpu->conns[*index];
}

/* Has entry `index` be `conn`'s. One of its cookie elsewhere is stale, and
 * goes; as does what was known of the index, whose match this one is.
 */
int dpu_conn_put(struct dpu *dpu, u32 index, struct dpu_conn conn)
{
	struct dpu_conn *c = &dpu->conns[index];
	u32 old;
	int err;

	if (dpu_conn_find(dpu, conn.cookie, &old) && old != index)
		dpu_conn_del(dpu, old);
	if (c->used && c->cookie != conn.cookie)
		xa_erase(&dpu->cookies, c->cookie);
	if (c->used)
		dpu_edit_put(dpu, c->edit);
	conn.used = true;
	conn.before_packets = c->before_packets;
	conn.before_bytes = c->before_bytes;
	*c = conn;
	err = xa_err(xa_store(&dpu->cookies, c->cookie, xa_mk_value(index),
			      GFP_KERNEL));
	if (err) {
		dpu_exact_clear(dpu, index);
		c->used = false;
	}
	return err;
}

/* Takes entry `index` out, and lets go of what is known of it. */
int dpu_conn_del(struct dpu *dpu, u32 index)
{
	struct dpu_conn *c = &dpu->conns[index];
	int err = dpu_exact_clear(dpu, index);

	if (err)
		return err;
	xa_erase(&dpu->cookies, c->cookie);
	dpu_edit_put(dpu, c->edit);
	c->used = false;
	return 0;
}
