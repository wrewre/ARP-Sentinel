import argparse
import time
import requests
from scapy.all import ARP, Ether, sniff, sendp
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s - VICTIM - %(levelname)s - %(message)s")

class VictimClient:
    def __init__(self, interface, gateway_ip, switch_url):
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.switch_url = switch_url
        self.replies = []
        self.blocked_count = 0

    def get_quarantined_macs(self):
        try:
            response = requests.get(f"{self.switch_url}/api/vlans", timeout=3)
            if response.status_code == 200:
                vlan_db = response.json().get("vlan_db", {})
                return {mac for mac, vlan in vlan_db.items() if vlan == 999}
        except Exception as e:
            logging.error(f"Failed to fetch VLAN DB from Switch: {e}")
        return set()

    def handle_reply(self, packet):
        if not (packet.haslayer(ARP) and packet[ARP].op == 2):
            return

        sender_ip = packet[ARP].psrc
        sender_mac = packet[ARP].hwsrc

        # Dynamically check switch for quarantined MACs
        quarantined = self.get_quarantined_macs()

        if sender_mac in quarantined:
            self.blocked_count += 1
            logging.warning(f"🚫 Reply from QUARANTINED MAC dropped | IP: {sender_ip} | MAC: {sender_mac}")
            return

        logging.info(f"✅ ARP Reply accepted | IP: {sender_ip} | MAC: {sender_mac}")
        self.replies.append((sender_ip, sender_mac))

    def start(self):
        logging.info(f"Sending ARP request for {self.gateway_ip}...")
        arp_request = ARP(pdst=self.gateway_ip)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        sendp(broadcast / arp_request, iface=self.interface, verbose=False)

        logging.info("Listening for ARP replies for 15 seconds...")
        sniff(
            filter="arp and arp[6:2] = 2",
            prn=self.handle_reply,
            iface=self.interface,
            timeout=15,
            store=False
        )

        logging.info("========================================")
        logging.info(f"Total replies accepted : {len(self.replies)}")
        logging.info(f"Replies blocked        : {self.blocked_count}")
        logging.info("========================================")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Victim Client")
    parser.add_argument("-i", "--interface", required=True, help="Network interface")
    parser.add_argument("-g", "--gateway", required=True, help="Gateway IP")
    parser.add_argument("-s", "--switch-url", required=True, help="Switch API URL")
    args = parser.parse_args()

    victim = VictimClient(args.interface, args.gateway, args.switch_url)
    victim.start()