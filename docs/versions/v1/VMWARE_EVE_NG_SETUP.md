# VMware EVE-NG 7.2 setup for ARGUS v1

This records the Windows/VMware host setup for the first ARGUS lab. It is a setup record, not an EVE-NG validation result. Follow the [first-trial quickstart](EVE_NG_QUICKSTART.md) only after EVE-NG and its guest images work.

## Selected edition and host

- Edition: [EVE-NG 7.2 Freemium](https://www.eve-ng.net/index.php/download/), ISO `eve-pro-prod-bm-7.2.0-18-full.iso`. Freemium permits a small seven-node lab; keep the first topology to the SSH target, client, and DHCP/DNS node.
- Official SHA-256: `47add8c261dfb5c3d53a01fb185fcd692f1132c66b79d267fe6d7f8452b52502`. Compare the complete download with this value before mounting it.
- Host observed on 2026-10-20: Windows with Intel Core i5-11400H (6 physical cores, 12 logical processors), 15.7 GiB RAM, and VMware Workstation Pro 26.0.0. Available host disk space was about 64 GiB before the ISO download.
- Existing `EVE-NG-CE-DFA` VM was left intact. Its configured CE ISO path is missing. CE is no longer the selected installation.

## Prepared VM

VMware Workstation created `EVE-NG-7.2-ARGUS` at `C:\Users\Aki\Documents\Virtual Machines\EVE-NG-7.2-ARGUS\EVE-NG-7.2-ARGUS.vmx`. It is powered off. Its configuration is Ubuntu 64-bit guest, one socket with six virtual cores, 8192 MiB memory, NAT, a new 60 GiB growable split SCSI disk, and `vhv.enable = "TRUE"` for nested VT-x/EPT. The optical drive is still set to automatic detection until the ISO is fully downloaded and its hash verified.

These RAM and disk allocations fit the current host's limited free resources but are below the larger configurations in EVE-NG's [hardware guidance](https://www.eve-ng.net/index.php/supported-hardware-and-software-systems/). Start with only a few lightweight nodes and watch host free memory and disk space. Expand the VM disk later if images need it.

## Resolve Windows hypervisor conflict before starting the VM

The existing CE VM's `vmware.log` recorded `Hyper-V detected by CPUID`, followed by `Virtualized Intel VT-x/EPT is not supported on this platform` and `Module 'CPUID' power on failed`. A read-only Windows query also reported VBS running. EVE-NG needs nested virtualization to run its lab nodes. [Broadcom's troubleshooting article](https://knowledge.broadcom.com/external/article/389469/virtualized-intel-vtxept-is-not-supporte.html) identifies Windows Hyper-V/VBS as the cause of this VMware error.

Use a separate Windows boot entry with the hypervisor off, so the normal boot option can keep its current settings. This requires an **administrator PowerShell** and a restart. Before changing the boot configuration, check device-encryption status and keep its recovery key available if protection is enabled. Do not disable BIOS virtualization: VMware needs it.

**2026-10-20 host update:** An administrator check found C: fully encrypted with BitLocker protection currently off. The `Windows for EVE-NG (hypervisor off)` entry was created and verified with `hypervisorlaunchtype Off`; the normal `Windows 11` entry remains `Auto`. The boot manager lists both entries and still defaults to normal Windows. The one-time EVE-NG boot completed, and `Win32_ComputerSystem.HypervisorPresent` returned `False` after restart. The ISO transfer resumed from its saved partial file; ISO verification and the EVE-NG installation remain pending.

In administrator PowerShell, inspect the current boot entry, then create a second entry and set only that entry's hypervisor launch to off:

```powershell
bcdedit /enum {current}
bcdedit /copy {current} /d "Windows for EVE-NG (hypervisor off)"
# Copy the new {GUID} printed by the previous command:
bcdedit /set {GUID} hypervisorlaunchtype off
bcdedit /enum {GUID}
```

Restart Windows and choose **Windows for EVE-NG (hypervisor off)**. The normal Windows entry remains available. On the EVE-NG entry, verify that `Get-CimInstance Win32_ComputerSystem | Select-Object HypervisorPresent` reports `False` before booting the VM. If it remains `True`, Windows security or optional-feature policy is still starting the hypervisor; stop and resolve that specific setting before installing EVE-NG. Turning the hypervisor off pauses Hyper-V/WSL2 and virtualization-based Windows protection for that boot session. The normal boot entry restores its usual behavior.

## ISO and first boot

Download the ISO from the [official EVE-NG page](https://www.eve-ng.net/index.php/download/). The expected length is 10,775,506,944 bytes. On Windows:

```powershell
$iso = 'C:\Users\Aki\Documents\MEGA downloads\eve-pro-prod-bm-7.2.0-18-full.iso'
(Get-Item -LiteralPath $iso).Length
Get-FileHash -LiteralPath $iso -Algorithm SHA256
```

If the transfer was interrupted by a reboot, resume the same file in PowerShell and rerun both checks:

```powershell
curl.exe --fail --location --continue-at - --retry 4 --retry-delay 10 --output $iso 'https://customers.eve-ng.net/eve-pro-prod-bm-7.2.0-18-full.iso'
```

Only after both checks pass, attach the ISO in VMware **VM Settings → CD/DVD → Use ISO image file** and connect it at power on. Boot the new VM and follow the EVE-NG installer. Select its new 60 GiB virtual disk, never the older CE VM disk. Use DHCP for the EVE-NG management interface during [first-boot configuration](https://www.eve-ng.net/index.php/documentation/installation/howto-configure-eve-during-first-boot/); record its assigned address. The first boot also needs a hostname, domain, NTP choice, and a new root password. Enter passwords directly at the VM console.

After installation, eject the ISO and reboot from the virtual disk. Confirm the EVE-NG web interface loads at the DHCP address, then add the small guest images and build the isolated trial network described in [DHCP_SETUP.md](DHCP_SETUP.md). Record the EVE-NG release, guest image versions, topology, and measured outcomes in [RESULTS.md](RESULTS.md). Do not mark the ARGUS v1 lab gate passed from successful VM installation alone.
