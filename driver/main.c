// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * The representors, their devlink ports, and the device's probe.
 */

#include "dpu.h"

const struct net_device_ops dpu_netdev_ops = {
	.ndo_open = dpu_open,
	.ndo_stop = dpu_stop,
	.ndo_start_xmit = dpu_xmit,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_setup_tc = dpu_setup_tc,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};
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
	kfree(dpu->edits);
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
	.flash_update = dpu_flash_update,
	.info_get = dpu_info_get,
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
	dpu->key_len = FIELD_GET(DPU0_ECPF_REGS__KEY__BYTES_bm,
				 ioread32(dpu->regs + REG(KEY)));
	if (dpu->key_len < KEY_LEN || dpu->key_len > DPU_KEY_MAX) {
		dev_err(&pdev->dev, "a key of %u bytes, not %u to %u\n",
			dpu->key_len, KEY_LEN, DPU_KEY_MAX);
		err = -EINVAL;
		goto err;
	}
	dpu->exact_len = FIELD_GET(DPU0_ECPF_REGS__EXACT__BYTES_bm,
				   ioread32(dpu->regs + REG(EXACT)));
	if (dpu->exact_len < sizeof(struct dpu_tuple) ||
	    dpu->exact_len > dpu->key_len) {
		dev_err(&pdev->dev, "an exact match of %u bytes, not %zu to %u\n",
			dpu->exact_len, sizeof(struct dpu_tuple), dpu->key_len);
		err = -EINVAL;
		goto err;
	}
	dpu->entries = FIELD_GET(DPU0_ECPF_REGS__ENTRIES__ENTRIES_bm,
				 ioread32(dpu->regs + REG(ENTRIES)));
	dpu->rules = kcalloc(dpu->entries, sizeof(*dpu->rules), GFP_KERNEL);
	dpu->nconns = FIELD_GET(DPU0_ECPF_REGS__CONNS__CONNS_bm,
				ioread32(dpu->regs + REG(CONNS)));
	dpu->conns = kcalloc(dpu->nconns, sizeof(*dpu->conns), GFP_KERNEL);
	dpu->nedits = FIELD_GET(DPU0_ECPF_REGS__EDITS__EDITS_bm,
				ioread32(dpu->regs + REG(EDITS)));
	dpu->edits = kcalloc(dpu->nedits, sizeof(*dpu->edits), GFP_KERNEL);
	dpu->nports = FIELD_GET(DPU0_ECPF_REGS__VPORTS__VPORTS_bm,
				ioread32(dpu->regs + REG(VPORTS)));
	dpu->ports = kcalloc(dpu->nports, sizeof(*dpu->ports), GFP_KERNEL);
	if (!dpu->rules || !dpu->conns || !dpu->edits || !dpu->ports) {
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
	.dev_groups = dpu_groups,
};
module_pci_driver(dpu_driver);

MODULE_DESCRIPTION("dpu0's eSwitch manager and its representors");
MODULE_LICENSE("Dual MIT/GPL");
