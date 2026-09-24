#!/bin/bash

####
#
# Cleanup script for stopping all running processes related to the experiment when using CTRL-C to terminate the experiment
#
#### 


pkill -f 'main.sh'
pkill -f 'monitor_interface.sh'

sudo kill -9 $(ps aux | grep suricata | grep -v grep | awk '{print $2}')
if [[ -f /usr/local/var/run/suricata.pid ]]; then
    sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
    sudo rm /usr/local/var/run/suricata.pid
fi

sudo kill -9 $(ps aux | grep t-rex | grep -v grep | awk '{print $2}')
sudo pkill -f 'tcpreplay'