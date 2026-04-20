# SDN ARP Controller (Ryu)

## Run
pip install -r requirements.txt
ryu-manager app/arp_switch.py

## Mininet test
sudo mn --topo single,3 --mac --controller remote --switch ovsk,protocols=OpenFlow13
