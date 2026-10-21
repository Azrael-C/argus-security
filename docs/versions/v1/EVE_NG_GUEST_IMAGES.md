# EVE-NG guest images for the ARGUS v1 trial

This is the planned image preparation for the first SSH failure-burst trial. Record actual image versions, node settings, and outcomes in [RESULTS.md](RESULTS.md) after EVE-NG is installed. This page does not claim a completed lab test.

## Source image

Use Canonical's [Ubuntu Server 24.04.5 LTS ISO](https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso) for the disposable Linux guests. The expected size is 4,080,486,400 bytes. The [published SHA-256 list](https://releases.ubuntu.com/24.04/SHA256SUMS) gives `97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8` for this exact file. Verify both before uploading it to EVE-NG.

**2026-10-20 host check:** The saved ISO at `C:\Users\Aki\Documents\MEGA downloads\ubuntu-24.04.5-live-server-amd64.iso` has the expected byte length and SHA-256. It has not yet been imported into EVE-NG.

EVE-NG's [Linux image instructions](https://www.eve-ng.net/index.php/documentation/howtos/howto-create-own-linux-host-image/) use a `linux-...` image directory, an installer named `cdrom.iso`, and a `virtioa.qcow2` virtual disk. Use one Ubuntu Server base image, then create separate EVE-NG nodes for each lab role. Do not import an unverified, preconfigured image with unknown credentials.

## Small initial topology

| Role | Initial node sizing | Purpose |
| --- | --- | --- |
| SSH target | 1 vCPU, 2 GiB RAM | OpenSSH Server, `tcpdump`, capture collector; DHCP client on lab NIC |
| Test client | 1 vCPU, 1 GiB RAM | `sshpass` and controlled failed-login script; DHCP client |
| DHCP/DNS | 1 vCPU, 1 GiB RAM | `dnsmasq` on the isolated lab segment, as in [DHCP_SETUP.md](DHCP_SETUP.md) |

These are starting allocations for this 8 GiB EVE-NG VM, not measured performance claims. Keep the lab to these three guests at first. Use EVE-NG's management/NAT network only for initial package installation; connect the trial interfaces to the isolated lab network before generating test traffic.

## Image import checklist

1. On Windows, verify the Canonical ISO with `Get-FileHash -Algorithm SHA256` and compare it to the value above.
2. Complete EVE-NG first boot and confirm that its management interface has a DHCP address and SSH access.
3. Create `/opt/unetlab/addons/qemu/linux-ubuntu-24.04.5/` on EVE-NG. Upload the ISO into that directory as `cdrom.iso` and create a thin 16 GiB `virtioa.qcow2` with `/opt/qemu/bin/qemu-img create -f qcow2 virtioa.qcow2 16G`.
4. Add a Linux node using that image, install Ubuntu Server, and select OpenSSH Server. Enter lab credentials directly in the installer. Install `tcpdump`, `sshpass`, and `dnsmasq` only on the roles that need them.
5. Shut down the template node and follow EVE-NG's documented image commit procedure. Remove `cdrom.iso` only after the committed disk boots. Run `/opt/unetlab/wrappers/unl_wrapper -a fixpermissions` as the EVE-NG image instructions require.
6. Instantiate the three roles above and follow the [DHCP setup](DHCP_SETUP.md) and [SSH trial quickstart](EVE_NG_QUICKSTART.md).

Do not start the traffic trial until target/client clocks, DHCP leases, DNS resolution, and SSH reachability have been checked. Preserve the resulting PCAP, target log, metadata, and capture statistics together.
