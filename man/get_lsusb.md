# get_lsusb

`get_lsusb()`

Lists the USB devices of a remote Linux host via SSH: `lsusb` (bus, device number,
[vendor:product] ID and name of each device, root hubs included), then `lsusb -t`
(the device tree: which port each device is on, its class, the driver bound to each
interface, e.g. usbhid, usb-storage, uas, and the speed).

Where usbutils is not installed (e.g. Alpine), the output starts with a
'# lsusb (usbutils) is not installed' line and lists one line per device from
/sys/bus/usb/devices: bus, device number, ID, the manufacturer and product names the
device reports, its speed and the drivers of its interfaces ('none' if none is bound).

Serial numbers are not shown. A host with no USB controller gets a 'no USB devices' line.
