#!/bin/bash

echo "===== NETSHIELD FIREWALL STATUS ====="
sudo iptables -L DOCKER-USER -n -v --line-numbers
