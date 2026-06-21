import subprocess
import re

def scan_wifi_networks():
    """
    Scans for available WiFi networks using netsh command.
    Returns a list of dictionaries with network information.
    """
    try:
        # Run netsh command to show networks
        result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                               capture_output=True, text=True, encoding='utf-8')
        
        if result.returncode != 0:
            print("Error running netsh command:", result.stderr)
            return []
        
        output = result.stdout
        return parse_netsh_output(output)
    except Exception as e:
        print(f"Error scanning WiFi networks: {e}")
        return []

def parse_netsh_output(output):
    """
    Parses the output from netsh wlan show networks.
    Returns a list of network dictionaries.
    """
    networks = []
    lines = output.split('\n')
    current_network = None
    
    for line in lines:
        line = line.strip()
        if line.startswith('SSID'):
            if current_network:
                networks.append(current_network)
            ssid_match = re.search(r'SSID\s+\d+\s*:\s*(.+)', line)
            if ssid_match:
                current_network = {'SSID': ssid_match.group(1), 'BSSIDs': []}
        elif line.startswith('Network type'):
            match = re.search(r'Network type\s*:\s*(.+)', line)
            if match and current_network:
                current_network['Network type'] = match.group(1)
        elif line.startswith('Authentication'):
            match = re.search(r'Authentication\s*:\s*(.+)', line)
            if match and current_network:
                current_network['Authentication'] = match.group(1)
        elif line.startswith('Encryption'):
            match = re.search(r'Encryption\s*:\s*(.+)', line)
            if match and current_network:
                current_network['Encryption'] = match.group(1)
        elif line.startswith('BSSID'):
            match = re.search(r'BSSID\s+\d+\s*:\s*([0-9a-f:]+)', line, re.IGNORECASE)
            if match and current_network:
                bssid_info = {'BSSID': match.group(1)}
                current_network['BSSIDs'].append(bssid_info)
        elif line.startswith('Signal'):
            match = re.search(r'Signal\s*:\s*(\d+)%', line)
            if match and current_network and current_network['BSSIDs']:
                current_network['BSSIDs'][-1]['Signal'] = int(match.group(1))
        elif line.startswith('Radio type'):
            match = re.search(r'Radio type\s*:\s*(.+)', line)
            if match and current_network and current_network['BSSIDs']:
                current_network['BSSIDs'][-1]['Radio type'] = match.group(1)
        elif line.startswith('Band'):
            match = re.search(r'Band\s*:\s*(.+)', line)
            if match and current_network and current_network['BSSIDs']:
                current_network['BSSIDs'][-1]['Band'] = match.group(1)
        elif line.startswith('Channel'):
            match = re.search(r'Channel\s*:\s*(\d+)', line)
            if match and current_network and current_network['BSSIDs']:
                current_network['BSSIDs'][-1]['Channel'] = int(match.group(1))
    
    if current_network:
        networks.append(current_network)
    
    return networks

if __name__ == "__main__":
    networks = scan_wifi_networks()
    for net in networks:
        print(net)