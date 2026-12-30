// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * The parser's program, loaded by `devlink dev flash` as p4/dpu0-p4c has
 * compiled it. The eSwitch swaps it in between two frames; its reset, as the
 * driver's probe has, puts back that which flower's rules are for.
 */

#include "dpu.h"

/* Whether a rule or connection is offloaded, by flower's key. */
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

/* The program not in use is written, and then put in use: a failure before
 * that leaves the other as it was.
 */
static int dpu_program_write(struct dpu *dpu, const struct dpu_program *p,
			     u16 rows)
{
	struct dpu_cmd *c;
	u16 i;
	int err;

	for (i = 0; i < rows; i++) {
		if (i < le16_to_cpu(p->nrows)) {
			c = dpu_cmd(dpu, DPU_CLASS_PARSER, DPU_SET, i);
			memcpy((u8 *)c + DPU_CMD_HEAD, p->rows[i], DPU_ROW_LEN);
			err = dpu_ctrl(dpu, DPU_CMD_HEAD + DPU_ROW_LEN, 0);
		} else {
			dpu_cmd(dpu, DPU_CLASS_PARSER, DPU_DEL, i);
			err = dpu_ctrl(dpu, DPU_CMD_HEAD, 0);
		}
		if (err)
			return err;
	}
	c = dpu_cmd(dpu, DPU_CLASS_PARSER, DPU_COMMIT, 0);
	memcpy((u8 *)c + DPU_CMD_HEAD, p->sel, sizeof(p->sel));
	return dpu_ctrl(dpu, DPU_CMD_HEAD + sizeof(p->sel), 0);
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
	int err;

	if (len < sizeof(*p) ||
	    memcmp(p->magic, DPU_PROGRAM_MAGIC, sizeof(p->magic)) ||
	    le16_to_cpu(p->version) != DPU_PROGRAM_VERSION ||
	    len != struct_size(p, rows, le16_to_cpu(p->nrows)) ||
	    !p->name[0] || p->name[DPU_NAME_LEN - 1]) {
		NL_SET_ERR_MSG_MOD(extack, "not a program of dpu0-p4c's");
		return -EINVAL;
	}
	if (le16_to_cpu(p->nrows) > rows || le16_to_cpu(p->steps) > steps ||
	    le16_to_cpu(p->key_len) > dpu->key_len) {
		NL_SET_ERR_MSG_FMT_MOD(extack,
				       "the program takes %u rows, %u steps and a key of %u bytes; the eSwitch has %u, %u and %u",
				       le16_to_cpu(p->nrows), le16_to_cpu(p->steps),
				       le16_to_cpu(p->key_len), rows, steps,
				       dpu->key_len);
		return -EINVAL;
	}

	mutex_lock(&dpu->table_lock);
	if (dpu_offloads(dpu)) {
		NL_SET_ERR_MSG_MOD(extack, "flower rules are offloaded, whose key is not the program's");
		err = -EBUSY;
	} else {
		err = dpu_program_write(dpu, p, rows);
		if (err)
			NL_SET_ERR_MSG_MOD(extack, "the eSwitch did not take the program");
		else
			strscpy(dpu->program, p->name, sizeof(dpu->program));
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
