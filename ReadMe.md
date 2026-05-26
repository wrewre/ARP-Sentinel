# CyberHackathon: ARP Spoofing Detection & Automated Network Segmentation

This repository contains a containerized security simulation for detecting and mitigating ARP spoofing (cache poisoning) attacks in an isolated Local Area Network (LAN). 

It perfectly matches the hackathon requirement of **detecting ARP spoofing** and **automatically pushing a VLAN isolation rule to a simulated managed switch** to quarantine the attacker.

---

## 🏗️ Architecture & Interaction Flow

The project uses Docker Compose to spin up an isolated virtual network consisting of 5 nodes:
1. **Gateway (`10.80.17.135`)**: The router everyone wants to talk to.
2. **Switch (`10.80.17.100`)**: A Simulated Managed Switch providing a REST API for VLAN assignments.
3. **Defender (`10.80.17.10`)**: An ARP watchdog daemon continuously monitoring network health.
4. **Attacker (`10.80.17.30`)**: A rogue node injecting malicious ARP replies.
5. **Victim (`10.80.17.20`)**: A standard node trying to reach the gateway.

### Mitigation Lifecycle
```mermaid
sequenceDiagram
    autonumber
    participant Switch as Switch API
    actor Attacker as Attacker
    actor Victim as Victim
    participant Defender as Defender
    
    Note over Defender: 1. Normal State
    Defender->>Gateway: ARP Request (Ground Truth Probe)
    Gateway-->>Defender: ARP Reply (Trusted MAC)
    
    Note over Attacker, Victim: 2. ARP Spoofing Attack
    Attacker->>Victim: Fake ARP Reply (Gateway IP is-at Attacker MAC)
    
    Note over Defender: 3. Detection
    Defender->>Gateway: Periodic ARP Probe
    Attacker-->>Defender: Fake ARP Reply (Attacker MAC)
    Gateway-->>Defender: Real ARP Reply (Trusted MAC)
    Note over Defender: Conflicting replies detected! Attacker MAC identified.
    
    Note over Defender, Switch: 4. Automated Quarantine
    Defender->>Switch: POST /api/quarantine {mac_address: Attacker MAC}
    Note over Switch: Switch assigns Attacker MAC to Quarantine VLAN 999
    Switch-->>Defender: 200 OK
    
    Note over Victim, Switch: 5. Victim Protection
    Victim->>Switch: GET /api/vlans
    Note over Victim: Victim drops packets from quarantined VLAN 999 MACs
```

---

## 📂 File Directory & Analysis

| File Name | Role | Primary Libraries | Description |
| :--- | :--- | :--- | :--- |
| [**`attacker.py`**](attacker.py) | **Offensive** | `scapy`, `argparse` | Listens for ARP requests targeting the router and injects malicious ARP replies to poison caches. |
| [**`defender.py`**](defender.py) | **Defensive** | `scapy`, `requests`, `argparse` | Actively probes the network to establish ground truth. Upon detecting a spoof, it makes a REST API call to the Switch to quarantine the attacker. |
| [**`switch_api.py`**](switch_api.py) | **Infrastructure** | `flask` | A simulated Managed Switch exposing an API to update and fetch VLAN port assignments dynamically. |
| [**`victim.py`**](victim.py) | **Victim** | `scapy`, `requests` | Sends ARP requests and checks the Switch API to drop any responses from quarantined MAC addresses. |
| [**`docker-compose.yml`**](docker-compose.yml) | **Deployment** | Docker | Spins up the entire isolated 5-node LAN simulation network effortlessly. |
| [**`Dockerfile`**](Dockerfile) | **Deployment** | Docker | Builds the Python environment containing `scapy`, `flask`, and core networking tools like `tcpdump` and `iproute2`. |

---

## 🚀 How to Run the Simulation

> [!TIP]
> The entire simulation is containerized! You don't need to install any messy dependencies or mess with your host OS's firewalls.

### Prerequisites
- Install **Docker** and **Docker Compose**.

### Execution Steps

1. **Start the Network**:
   Open a terminal in this directory and run:
   ```bash
   docker-compose up --build
   ```
   This command starts the Switch, Gateway, Defender, Victim, and Attacker simultaneously.

2. **Watch the Output**:
   You will see professional, color-coded logging from all nodes directly in your terminal:
   - **Switch** will start on port `5000`.
   - **Defender** will establish Ground Truth and begin monitoring every 10 seconds.
   - **Attacker** will automatically begin spoofing.
   - **Defender** will immediately detect the discrepancy and fire a `POST` request to the Switch API.
   - **Switch** will log a `PORT SECURITY ALERT` and move the attacker to VLAN 999.
   - **Victim** will notice the quarantine state and successfully drop the malicious packets.

3. **Cleanup**:
   To stop the simulation and tear down the virtual network:
   ```bash
   docker-compose down
   ```
