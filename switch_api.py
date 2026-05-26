from flask import Flask, request, jsonify
import logging

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s - SWITCH - %(levelname)s - %(message)s")

# This dict acts as our switch's internal memory
# Everyone starts on VLAN 10. If they act up, we throw them in VLAN 999 (quarantine)
vlan_db = {}

@app.route('/api/quarantine', methods=['POST'])
def quarantine():
    data = request.json
    if not data or 'mac_address' not in data:
        return jsonify({"error": "mac_address required"}), 400
    
    mac = data['mac_address']
    
    # Don't quarantine them again if they are already in the penalty box
    if vlan_db.get(mac) == 999:
        return jsonify({"message": f"MAC {mac} is already in Quarantine VLAN 999"}), 200

    # Boom. You're quarantined.
    vlan_db[mac] = 999
    logging.warning(f"🚨 PORT SECURITY ALERT: MAC {mac} has been moved to QUARANTINE VLAN 999 🚨")
    
    return jsonify({
        "status": "success",
        "message": f"MAC {mac} successfully quarantined to VLAN 999.",
        "vlan_db": vlan_db
    }), 200

@app.route('/api/vlans', methods=['GET'])
def get_vlans():
    return jsonify({"vlan_db": vlan_db}), 200

if __name__ == '__main__':
    logging.info("Starting Simulated Managed Switch API on port 5000...")
    app.run(host='0.0.0.0', port=5000)
