#!/usr/bin/env bash
# Lets the runner's user open /dev/kvm, so that the Android emulator runs
# with hardware acceleration. Run by the os-rng Android job
# (make ci-enable-kvm).
#
# Usage: enable-kvm.sh
set -euo pipefail

echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' |
    sudo tee /etc/udev/rules.d/99-kvm4all.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
