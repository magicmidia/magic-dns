#!/bin/sh
# sshd (agente SSH do MagicDNS) + named em primeiro plano, logando no stderr.
set -e
/usr/sbin/sshd
exec /usr/sbin/named -u bind -g -c /etc/bind/named.conf
