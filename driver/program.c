// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * A P4 program, loaded by `devlink dev flash` as p4/dpu0-p4c has compiled it,
 * and its tables' entries, written to the device's p4_entries by
 * p4/dpu0-p4ctl. The eSwitch swaps a program's parser and keysets in between
 * two frames; its reset, as the driver's probe has, puts back those that
 * flower's rules are for.
 */

#include "dpu.h"

#include <linux/sysfs.h>

/* Whether a rule or connection is in the eSwitch. */
static bool dpu_offloads(struct dpu *dpu)
{
	u16 i;

	for (i = 0; i < dpu->entries; i++)
		if (dpu->rules[i].used)
			return true;
	for (i = 0; i < dpu->nconns; i++)
		if (dpu->conns[i].used)
			return true;
	return false;
}

/* Takes every entry of the P4 program loaded out: its frames then take the
 * slow path.
 */
static int dpu_program_empty(struct dpu *dpu)
{
	u16 i;
	int err;

	for (i = 0; i < dpu->entries; i++) {
		if (!dpu->rules[i].used)
			continue;
		err = dpu_clear(dpu, DPU_CLASS_TABLE, i);
		if (err)
			return err;
		dpu->rules[i].used = false;
	}
	for (i = 0; i < dpu->nconns; i++) {
		if (!dpu->conns[i].used)
			continue;
		err = dpu_clear(dpu, DPU_CLASS_EXACT, i);
		if (err)
			return err;
		dpu->conns[i].used = false;
	}
	for (i = 0; i < dpu->nedits; i++)
		dpu->edits[i].refs = 0;
	return 0;
}

/* The number of the edit `data`, for one more entry, or 0 if it is none:
 * that of another entry's which is the same, or a free one that it is written
 * to. No frame has a free one: those that did, of an entry gone since, came
 * before the command that took that out.
 */
static int dpu_edit_get(struct dpu *dpu, const u8 *data)
{
	u16 i, spare = 0;
	int err;

	if (!memchr_inv(data, 0, DPU_EDIT_LEN))
		return 0;
	for (i = 1; i < dpu->nedits; i++) {
		struct dpu_edit *e = &dpu->edits[i];

		if (e->refs && !memcmp(e->data, data, DPU_EDIT_LEN)) {
			e->refs++;
			return i;
		}
		if (!e->refs && !spare)
			spare = i;
	}
	if (!spare)
		return -ENOSPC;
	memcpy((u8 *)dpu_cmd(dpu, DPU_CLASS_EDIT, DPU_SET, spare) + DPU_CMD_HEAD,
	       data, DPU_EDIT_LEN);
	err = dpu_ctrl(dpu, DPU_CMD_HEAD + DPU_EDIT_LEN, 0);
	if (err)
		return err;
	memcpy(dpu->edits[spare].data, data, DPU_EDIT_LEN);
	dpu->edits[spare].refs = 1;
	return spare;
}

static void dpu_edit_put(struct dpu *dpu, u16 edit)
{
	if (edit)
		dpu->edits[edit].refs--;
}

/* Whether a command's first four bytes after its entry's number, and an edit,
 * go together: that is ACTION_FORWARD's alone, and the driver's to number.
 */
static bool dpu_edit_ok(const u8 *head, const u8 *edit, bool exact)
{
	if (head[0] != DPU_ACTION_FORWARD)
		return !memchr_inv(edit, 0, DPU_EDIT_LEN);
	return exact || (!head[1] && !head[3]);
}

/* The rule of a command's first four bytes after its entry's number, but for
 * its edit.
 */
static struct dpu_rule dpu_rule_of(const u8 *head, unsigned long cookie,
				   u32 prio)
{
	return (struct dpu_rule){
		.used = true,
		.cookie = cookie,
		.prio = prio,
		.action = head[0],
		.chain = head[1],
		.vports = get_unaligned_le16(head + 2),
	};
}

static void dpu_rule_edit(struct dpu_rule *r, u16 edit)
{
	r->edit = edit;
	if (r->action != DPU_ACTION_FORWARD)
		return;
	r->chain = edit & 0xff;
	r->vports = (r->vports & 0xff) | (edit & 0xff00);
}

/* The parser's rows and the keysets not in use are written, and then put in
 * use: a failure before that leaves the others as they were. The program's
 * own rules, its tables' defaults, are after every other.
 */
static int dpu_program_write(struct dpu *dpu, const struct dpu_program *p,
			     u16 rows, u16 keysets)
{
	u16 nrows = le16_to_cpu(p->nrows), exact = le16_to_cpu(p->exact_len);
	u16 key = le16_to_cpu(p->key_len);
	const u8 *data = p->data;
	struct dpu_cmd *c;
	u8 *args;
	u16 i;
	int err;

	for (i = 0; i < rows; i++) {
		c = dpu_cmd(dpu, DPU_CLASS_PARSER, i < nrows ? DPU_SET : DPU_DEL, i);
		if (i < nrows) {
			memcpy((u8 *)c + DPU_CMD_HEAD, data, DPU_ROW_LEN);
			data += DPU_ROW_LEN;
		}
		err = dpu_ctrl(dpu, DPU_CMD_HEAD + (i < nrows ? DPU_ROW_LEN : 0), 0);
		if (err)
			return err;
	}
	for (i = 1; i < keysets; i++) {
		args = (u8 *)dpu_cmd(dpu, DPU_CLASS_KEYSET, DPU_SET, i) + DPU_CMD_HEAD;
		memcpy(args, data, exact);
		memcpy(args + dpu->exact_len, data + exact, exact);
		data += 2 * exact;
		err = dpu_ctrl(dpu, DPU_CMD_HEAD + 2 * dpu->exact_len, 0);
		if (err)
			return err;
	}
	args = (u8 *)dpu_cmd(dpu, DPU_CLASS_PARSER, DPU_COMMIT, 0) + DPU_CMD_HEAD;
	memcpy(args, p->sel, sizeof(p->sel));
	err = dpu_ctrl(dpu, DPU_CMD_HEAD + sizeof(p->sel), 0);
	if (err)
		return err;
	strscpy(dpu->program, p->name, sizeof(dpu->program));

	for (i = 0; i < le16_to_cpu(p->nrules); i++) {
		struct dpu_rule r = dpu_rule_of(data, 0, U32_MAX);
		int index = dpu_rule_place(dpu, U32_MAX), edit;

		if (index < 0)
			return index;
		if (!dpu_edit_ok(data, data + 4, false))
			return -EINVAL;
		edit = dpu_edit_get(dpu, data + 4);
		if (edit < 0)
			return edit;
		dpu_rule_edit(&r, edit);
		data += 4 + DPU_EDIT_LEN;
		memcpy(r.key, data, key);
		memcpy(r.mask, data + key, key);
		data += 2 * key;
		err = dpu_table_write(dpu, index, &r);
		if (err) {
			dpu_edit_put(dpu, edit);
			return err;
		}
		dpu->rules[index] = r;
	}
	return 0;
}

int dpu_flash_update(struct devlink *devlink,
		     struct devlink_flash_update_params *params,
		     struct netlink_ext_ack *extack)
{
	const struct dpu_program *p = (const void *)params->fw->data;
	struct dpu *dpu = devlink_priv(devlink);
	size_t len = params->fw->size;
	u32 parser = ioread32(dpu->regs + REG(PARSER));
	u16 rows = FIELD_GET(DPU0_ECPF_REGS__PARSER__ROWS_bm, parser);
	u16 steps = FIELD_GET(DPU0_ECPF_REGS__PARSER__STEPS_bm, parser);
	u16 keysets = FIELD_GET(DPU0_ECPF_REGS__EXACT__KEYSETS_bm,
				ioread32(dpu->regs + REG(EXACT)));
	int err;

	if (len < sizeof(*p) ||
	    memcmp(p->magic, DPU_PROGRAM_MAGIC, sizeof(p->magic)) ||
	    le16_to_cpu(p->version) != DPU_PROGRAM_VERSION ||
	    len != sizeof(*p) + (size_t)le16_to_cpu(p->nrows) * DPU_ROW_LEN +
		   2 * (size_t)le16_to_cpu(p->exact_len) * (keysets - 1) +
		   le16_to_cpu(p->nrules) *
			   (4 + DPU_EDIT_LEN +
			    2 * (size_t)le16_to_cpu(p->key_len)) ||
	    !p->name[0] || p->name[DPU_NAME_LEN - 1]) {
		NL_SET_ERR_MSG_MOD(extack, "not a program of dpu0-p4c's");
		return -EINVAL;
	}
	if (le16_to_cpu(p->nrows) > rows || le16_to_cpu(p->steps) > steps ||
	    le16_to_cpu(p->key_len) > dpu->key_len ||
	    le16_to_cpu(p->exact_len) > dpu->exact_len ||
	    le16_to_cpu(p->nrules) > dpu->entries) {
		NL_SET_ERR_MSG_FMT_MOD(extack,
				       "the program takes %u rows, %u steps and matches of %u and %u bytes; the eSwitch has %u, %u, %u and %u",
				       le16_to_cpu(p->nrows), le16_to_cpu(p->steps),
				       le16_to_cpu(p->key_len),
				       le16_to_cpu(p->exact_len), rows, steps,
				       dpu->key_len, dpu->exact_len);
		return -EINVAL;
	}

	mutex_lock(&dpu->table_lock);
	if (!dpu->program[0] && dpu_offloads(dpu)) {
		NL_SET_ERR_MSG_MOD(extack, "flower rules are offloaded, whose key is not the program's");
		err = -EBUSY;
	} else {
		err = dpu_program_empty(dpu) ?:
		      dpu_program_write(dpu, p, rows, keysets);
		if (err)
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch did not take the program");
	}
	mutex_unlock(&dpu->table_lock);
	return err;
}

int dpu_info_get(struct devlink *devlink, struct devlink_info_req *req,
		 struct netlink_ext_ack *extack)
{
	struct dpu *dpu = devlink_priv(devlink);
	char name[DPU_NAME_LEN];

	mutex_lock(&dpu->table_lock);
	strscpy(name, dpu->program[0] ? dpu->program : "flower", sizeof(name));
	mutex_unlock(&dpu->table_lock);
	/* As Intel's ice names its packet pipeline's package. */
	return devlink_info_version_running_put(req, "fw.app.name", name);
}

static int dpu_p4_rule_set(struct dpu *dpu, const struct dpu_p4_write *w)
{
	struct dpu_rule r = dpu_rule_of(w->head, le64_to_cpu(w->cookie),
					le32_to_cpu(w->prio));
	struct dpu_rule *old;
	int err, edit;
	u16 index;

	/* After the program's own there is none. */
	if (r.prio == U32_MAX || !dpu_edit_ok(w->head, w->edit, false))
		return -EINVAL;
	memcpy(r.key, w->key, sizeof(r.key));
	memcpy(r.mask, w->mask, sizeof(r.mask));
	old = dpu_rule_find(dpu, r.cookie, &index);
	if (old && old->prio != r.prio)
		return -EEXIST;
	if (!old) {
		err = dpu_rule_place(dpu, r.prio);
		if (err < 0)
			return err;
		index = err;
	}
	edit = dpu_edit_get(dpu, w->edit);
	if (edit < 0)
		return edit;
	dpu_rule_edit(&r, edit);
	err = dpu_table_write(dpu, index, &r);
	if (err) {
		dpu_edit_put(dpu, edit);
		return err;
	}
	if (old)
		dpu_edit_put(dpu, dpu->rules[index].edit);
	dpu->rules[index] = r;
	return 0;
}

static int dpu_p4_exact_set(struct dpu *dpu, const struct dpu_p4_write *w)
{
	unsigned long cookie = le64_to_cpu(w->cookie);
	struct dpu_cmd *c;
	u16 index, old;
	int err, edit;

	if (!dpu_edit_ok(w->head, w->edit, true))
		return -EINVAL;
	edit = dpu_edit_get(dpu, w->edit);
	if (edit < 0)
		return edit;
	c = dpu_cmd(dpu, DPU_CLASS_EXACT, DPU_SET, edit);
	memcpy((u8 *)c + DPU_CMD_HEAD, w->head, sizeof(w->head));
	memcpy(c->match, w->key, dpu->exact_len);
	err = dpu_ctrl(dpu, DPU_CMD_MATCH + dpu->exact_len,
		       sizeof(dpu->ctrl_buf->entry));
	/* Refused: its set of the table is full, if the entry is one at all. */
	if (err) {
		dpu_edit_put(dpu, edit);
		return err == -EIO && !dpu->ctrl_broken ? -ENOSPC : err;
	}
	index = le16_to_cpu(dpu->ctrl_buf->entry);
	if (index >= dpu->nconns)
		return -EIO;
	/* A cookie of another value's before has that no more. */
	if (dpu_conn_find(dpu, cookie, &old) && old != index) {
		dpu_clear(dpu, DPU_CLASS_EXACT, old);
		dpu_edit_put(dpu, dpu->conns[old].edit);
		dpu->conns[old].used = false;
	}
	if (dpu->conns[index].used)
		dpu_edit_put(dpu, dpu->conns[index].edit);
	dpu->conns[index] = (struct dpu_conn){
		.used = true,
		.cookie = cookie,
		.edit = edit,
	};
	return 0;
}

static int dpu_p4_del(struct dpu *dpu, const struct dpu_p4_write *w)
{
	unsigned long cookie = le64_to_cpu(w->cookie);
	struct dpu_conn *c;
	struct dpu_rule *r;
	int err = -ENOENT;
	u16 index;

	if (w->exact) {
		c = dpu_conn_find(dpu, cookie, &index);
		if (c)
			err = dpu_clear(dpu, DPU_CLASS_EXACT, index);
		if (!err) {
			c->used = false;
			dpu_edit_put(dpu, c->edit);
		}
	} else {
		r = dpu_rule_find(dpu, cookie, &index);
		if (r)
			err = dpu_clear(dpu, DPU_CLASS_TABLE, index);
		if (!err) {
			r->used = false;
			dpu_edit_put(dpu, r->edit);
		}
	}
	return err;
}

static ssize_t p4_entries_write(struct file *file, struct kobject *kobj,
				struct bin_attribute *attr, char *buf,
				loff_t off, size_t len)
{
	struct dpu *dpu = dev_get_drvdata(kobj_to_dev(kobj));
	const struct dpu_p4_write *w = (const void *)buf;
	int err;

	/* A write is one entry whole; where in the file is no matter. */
	if (len != sizeof(*w) || w->op > DPU_P4_DEL || w->exact > 1 ||
	    w->zero || !w->cookie)
		return -EINVAL;
	mutex_lock(&dpu->table_lock);
	if (!dpu->program[0])
		err = -ENODEV;
	else if (w->op == DPU_P4_DEL)
		err = dpu_p4_del(dpu, w);
	else
		err = w->exact ? dpu_p4_exact_set(dpu, w) : dpu_p4_rule_set(dpu, w);
	mutex_unlock(&dpu->table_lock);
	return err ?: len;
}

static ssize_t p4_entries_read(struct file *file, struct kobject *kobj,
			       struct bin_attribute *attr, char *buf,
			       loff_t off, size_t len)
{
	struct dpu *dpu = dev_get_drvdata(kobj_to_dev(kobj));
	struct dpu_p4_read *out = (void *)buf;
	size_t i, first, n;
	int err = 0;

	if (off % sizeof(*out))
		return -EINVAL;
	first = off / sizeof(*out);
	if (first >= (size_t)dpu->entries + dpu->nconns)
		return 0;
	n = min(len / sizeof(*out), (size_t)dpu->entries + dpu->nconns - first);
	memset(out, 0, n * sizeof(*out));
	mutex_lock(&dpu->table_lock);
	for (i = 0; dpu->program[0] && !err && i < n; i++) {
		size_t at = first + i;
		bool exact = at >= dpu->entries;
		u64 cookie, packets, bytes, more = 0, much = 0;

		if (exact) {
			struct dpu_conn *c = &dpu->conns[at - dpu->entries];

			cookie = c->used ? c->cookie : 0;
		} else {
			struct dpu_rule *r = &dpu->rules[at];

			cookie = r->used ? r->cookie : 0;
			more = r->carried_packets;
			much = r->carried_bytes;
		}
		/* None's, or the program's own rule. */
		if (!cookie)
			continue;
		err = dpu_counts(dpu, exact ? DPU_CLASS_EXACT : DPU_CLASS_TABLE,
				 exact ? at - dpu->entries : at, &packets, &bytes);
		out[i] = (struct dpu_p4_read){
			.cookie = cpu_to_le64(cookie),
			.packets = cpu_to_le64(packets + more),
			.bytes = cpu_to_le64(bytes + much),
			.exact = cpu_to_le64(exact),
		};
	}
	mutex_unlock(&dpu->table_lock);
	return err ?: n * sizeof(*out);
}

static BIN_ATTR_ADMIN_RW(p4_entries, 0);

static struct bin_attribute *dpu_p4_attrs[] = {
	&bin_attr_p4_entries,
	NULL,
};

static const struct attribute_group dpu_p4_group = {
	.bin_attrs = dpu_p4_attrs,
};

const struct attribute_group *dpu_groups[] = {
	&dpu_p4_group,
	NULL,
};
