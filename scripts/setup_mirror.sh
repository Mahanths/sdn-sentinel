#!/usr/bin/env bash
# Sets up OVS port mirroring on bridge s1 to interface mirror0
set -e

echo "Setting up OVS mirror0 on bridge s1..."

# Create internal port mirror0 if it doesn't exist
if ! sudo -n ovs-vsctl list-ports s1 | grep -q "^mirror0$"; then
    sudo -n ovs-vsctl add-port s1 mirror0 -- set Interface mirror0 type=internal
fi

sudo -n ip link set mirror0 up

# Configure OVS to mirror all traffic to mirror0
# First, clear existing mirrors to be safe
sudo -n ovs-vsctl clear Bridge s1 mirrors

# Add new mirror
sudo -n ovs-vsctl -- --id=@mirror0 get Port mirror0 \
  -- --id=@m create Mirror name=mirror_all select-all=true output-port=@mirror0 \
  -- set Bridge s1 mirrors=@m

echo "Mirroring configured successfully."
