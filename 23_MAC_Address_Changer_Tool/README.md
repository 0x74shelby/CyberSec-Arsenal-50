# 23 · MAC Address Changer Tool

**Author:** [0x74shelby](https://github.com/0x74shelby)

**Level:** Easy  |  **Area:** Network Security  |  **Stack:** Python 3, Linux iproute2

> Simulate MAC spoofing (controlled env)

<p align="center"><img src="assets/diagram.png" alt="How it works" width="100%"></p>

## What problem it solves

It shows how a device's hardware address can be changed, which explains why MAC filtering is weak and how privacy-randomised MACs work. It runs in dry-run mode unless you pass --apply as root, and it can restore the original.

## Key concepts

- **MAC address**: 48-bit layer-2 address
- **Local-admin bit**: 0x02 marks a self-assigned MAC
- **Unicast bit**: the first octet must be even
- **ip link**: Linux command that sets the address

## How it works

1. **Read current**: Read the current MAC from the /sys/class/net folder
2. **Generate**: Random MAC with the correct bits, or a user value
3. **Save original**: Store it in original_mac.json for restore
4. **Apply**: ip link down → set address → up (only with --apply)
5. **Verify**: Re-read and confirm the change

## Files

| File | Purpose |
|---|---|
| `mac_changer.py` | random_mac(), change(), restore |

## How to run

```bash
cd 23_MAC_Address_Changer_Tool
pip install -r requirements.txt   # if not already installed
python3 mac_changer.py eth0 --random
sudo python3 mac_changer.py eth0 --random --apply
sudo python3 mac_changer.py eth0 --restore --apply
```

## Security lessons / defences

- Don't rely on MAC filtering
- Use 802.1X authentication
- Port security on switches

## Ethical use

This project is for education. Run it only on your own computer, lab virtual machines or localhost, or on systems you have written permission to test. Unauthorised scanning, interception or access is illegal.

## Author

**0x74shelby** · [GitHub](https://github.com/0x74shelby) · Part of [CyberSec-Arsenal-50](../README.md)
