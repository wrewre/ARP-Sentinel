import argparse
import time
import requests
import logging
from scapy.all import ARP, Ether, srp, get_if_hwaddr

logging.basicConfig(level=logging.INFO, format="%(asctime)s - DEFENDER - %(levelname)s - %(message)s")

class ArpDefender:
    def __init__(self, interface, gateway_ip, switch_url, interval=10):
        self.interface = interface
        self.gateway_ip = gateway_ip
        self.switch_url = switch_url
        self.interval = interval
        try:
            self.my_mac = get_if_hwaddr(interface)
        except Exception as e:
            logging.warning(f"Could not get MAC for interface {interface}: {e}")
            self.my_mac = "Unknown"
        self.arp_table = {}
        self.blocklist = set()

    def quarantine_attacker(self, mac):
        if mac in self.blocklist:
            logging.info(f"MAC {mac} is already quarantined.")
            return

        logging.warning(f"Initiating quarantine for MAC {mac}...")
        try:
            response = requests.post(f"{self.switch_url}/api/quarantine", json={"mac_address": mac}, timeout=5)
            if response.status_code == 200:
                logging.info(f"✅ Switch confirmed quarantine of MAC: {mac}")
                self.blocklist.add(mac)
                logging.info("🎯 Threat neutralized! Mission accomplished. Exiting defender...")
                import sys
                sys.exit(0)
            else:
                logging.error(f"❌ Switch API rejected request: {response.text}")
        except Exception as e:
            logging.error(f"❌ Failed to reach Switch API at {self.switch_url}: {e}")

    def probe_ip(self):
        logging.info(f"Sending ARP probe for {self.gateway_ip} on {self.interface}...")
        answered, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=self.gateway_ip),
            iface=self.interface, timeout=3, multi=True, verbose=False
        )
        
        replies = []
        seen = set()
        for _, received in answered:
            if not received.haslayer(ARP):
                continue
            mac = received[ARP].hwsrc
            src_ip = received[ARP].psrc
            if (src_ip, mac) not in seen:
                seen.add((src_ip, mac))
                replies.append(mac)
                
        return replies

    def monitor(self):
        logging.info("==================================================")
        logging.info("      ARP SPOOF DEFENDER - SIMULATION MODE")
        logging.info("==================================================")
        logging.info(f"Interface : {self.interface}")
        logging.info(f"Gateway   : {self.gateway_ip}")
        logging.info(f"Switch API: {self.switch_url}")
        logging.info("==================================================")

        # Phase 1: Ground Truth
        # We need to know the real gateway MAC before the attacker tries to trick us
        replies = self.probe_ip()
        if not replies:
            logging.error(f"Could not establish ground truth for {self.gateway_ip}. Exiting.")
            return
            
        trusted_mac = replies[0]
        self.arp_table[self.gateway_ip] = trusted_mac
        logging.info(f"🔒 Ground truth established: {self.gateway_ip} -> {trusted_mac}")

        # Phase 2: Monitoring Loop
        probe_count = 1
        while True:
            time.sleep(self.interval)
            logging.info(f"--- Probe #{probe_count} ---")
            macs_seen = self.probe_ip()
            
            if not macs_seen:
                logging.warning(f"No reply received for {self.gateway_ip}.")
            else:
                logging.info(f"Current replies: {macs_seen}")
                
                # If we get more than one reply for the gateway IP, someone is definitely spoofing!
                if len(set(macs_seen)) > 1:
                    fake_macs = [m for m in macs_seen if m != trusted_mac]
                    logging.critical(f"🚨 ARP SPOOFING DETECTED! 🚨")
                    logging.critical(f"Trusted MAC: {trusted_mac} | Attacker MACs: {fake_macs}")
                    
                    # Quarantine all the fake ones
                    for fake_mac in fake_macs:
                        self.quarantine_attacker(fake_mac)
                        
                # Or maybe the attacker was so fast they beat the real gateway to the punch
                elif macs_seen[0] != trusted_mac:
                    logging.critical(f"🚨 GATEWAY MAC CHANGED! 🚨")
                    logging.critical(f"Old: {trusted_mac} | New: {macs_seen[0]}")
                    self.quarantine_attacker(macs_seen[0])
                else:
                    logging.info(f"✅ Network is clean.")
            probe_count += 1

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ARP Spoof Defender")
    parser.add_argument("-i", "--interface", required=True, help="Network interface to bind to (e.g., eth0)")
    parser.add_argument("-g", "--gateway", required=True, help="Gateway IP to monitor")
    parser.add_argument("-s", "--switch-url", required=True, help="Simulated Switch API URL (e.g., http://switch:5000)")
    parser.add_argument("-t", "--interval", type=int, default=10, help="Probe interval in seconds")
    
    args = parser.parse_args()
    
    defender = ArpDefender(args.interface, args.gateway, args.switch_url, args.interval)
    defender.monitor()