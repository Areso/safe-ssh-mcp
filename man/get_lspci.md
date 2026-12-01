# get_lspci

`get_lspci()`

Lists the PCI devices of a remote Linux host via SSH (lspci -nnk): network, storage and
display controllers, bridges, GPUs and accelerators, each with its class, its
[vendor:device] IDs and the kernel driver in use (and the kernel modules that could drive it).

A device with no 'Kernel driver in use' line has no driver bound.

Where pciutils is not installed (e.g. Alpine), the output starts with a
'# lspci (pciutils) is not installed' line and lists one line per device from
/sys/bus/pci/devices: slot, class [code], [vendor:device] IDs, subsystem IDs and driver
('none' if no driver is bound), without vendor or device names.

A host with no PCI bus (some VMs) gets a 'no PCI devices' line.
