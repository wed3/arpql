#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sudo -v
sudo ip tuntap add dev arpql mode tap user "$(id -un)"
trap 'sudo ip tuntap del dev arpql mode tap' EXIT
sudo ip link set dev arpql address 02:00:00:00:00:01
sudo ip addr add 192.0.2.1/30 dev arpql
sudo ip link set dev arpql mtu 1500 up
python3 arpql.py --resolve 192.0.2.1
