This project is a PoC of command and control over ICMP and is intended for educational use only.

## For cloned Ubuntu VMs with random mac

```bash
sudo rm /etc/machine-id
sudo systemd-machine-id-setup
sudo hostnamectl set-hostname <hostname>
```

```bash
sudo sh -c 'echo network: {config: disabled} > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg'
```

**`/etc/netplan/50-cloud-init.yaml`**

```yaml
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: true
    enp0s8:
      dhcp4: false
      addresses: [192.168.67.20/24]   # .20 for c2, .30 for operator
```

```bash
sudo netplan apply
```
