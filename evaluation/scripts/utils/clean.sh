pkill -f 'main.sh'
pkill -f 'monitor_interface.sh'
sudo kill -9 $(ps aux | grep suricata | grep -v grep | awk '{print $2}')
if [[ -f /usr/local/var/run/suricata.pid ]]; then
    sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
    sudo rm /usr/local/var/run/suricata.pid
fi
sudo pkill -f 'iperf3'
sudo kill -9 $(ps aux | grep t-rex | grep -v grep | awk '{print $2}')

sudo pkill -f 'tcpreplay'
sudo pkill -f 'trace_pipe'