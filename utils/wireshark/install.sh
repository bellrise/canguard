#!/bin/sh
# Install the wireshark dissector for CANguard.

P="$HOME/.local/lib/wireshark/plugins/canguard/"
mkdir -p $P
cp ./init.lua $P
