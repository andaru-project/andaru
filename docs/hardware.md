# Hardware

## Network adapters

Prefer built-in or PCIe network ports. Removing and re-adding a network adapter while Andaru runs is not supported.
This happens when a USB adapter is unplugged, or resets in a way that makes it disappear and come back as a new
device, or when a virtual machine's network adapter is detached and attached again.

After such an adapter returns, DHCP can stop serving on its port, even though the port keeps the same name. To recover,
reboot the box. Confirm any pending apply first: a reboot rolls back an apply that is not yet confirmed.

Unplugging and replugging a network cable is not affected.
