def analyze_networks(networks):
    """
    Analyzes the scanned WiFi networks for security vulnerabilities.
    Returns a list of networks with added analysis fields.
    """
    analyzed_networks = []
    
    for network in networks:
        analysis = {
            'security_score': 10,  # Start with max score
            'vulnerabilities': [],
            'recommendations': []
        }
        
        # Check authentication
        auth = network.get('Authentication', '').upper()
        if auth == 'OPEN':
            analysis['vulnerabilities'].append('Open network - no authentication required')
            analysis['security_score'] -= 5
            analysis['recommendations'].append('Avoid connecting to open networks')
        elif auth == 'WEP':
            analysis['vulnerabilities'].append('Uses WEP encryption - easily cracked')
            analysis['security_score'] -= 4
            analysis['recommendations'].append('Upgrade to WPA3 encryption')
        elif auth == 'WPA2-PERSONAL':
            analysis['security_score'] -= 1  # WPA2 is decent but not best
            analysis['recommendations'].append('Consider upgrading to WPA3 for better security')
        elif auth == 'WPA3-PERSONAL':
            analysis['security_score'] += 0  # Best
        else:
            analysis['vulnerabilities'].append(f'Unknown authentication: {auth}')
            analysis['security_score'] -= 2
        
        # Check encryption
        enc = network.get('Encryption', '').upper()
        if enc == 'WEP':
            if 'WEP' not in [v.split(' - ')[0] for v in analysis['vulnerabilities']]:
                analysis['vulnerabilities'].append('Uses WEP encryption')
                analysis['security_score'] -= 3
        elif enc not in ['CCMP', 'GCMP', 'TKIP']:  # Common secure encryptions
            analysis['vulnerabilities'].append(f'Potentially weak encryption: {enc}')
            analysis['security_score'] -= 2
        
        # Check signal strength (low signal might indicate rogue AP)
        for bssid in network.get('BSSIDs', []):
            signal = bssid.get('Signal', 0)
            if signal < 30:
                analysis['vulnerabilities'].append(f'Low signal strength ({signal}%) - possible rogue access point')
                analysis['security_score'] -= 1
                analysis['recommendations'].append('Verify the legitimacy of low-signal networks')
        
        # Check for hidden SSID
        ssid = network.get('SSID', '')
        if not ssid or ssid.strip() == '':
            analysis['vulnerabilities'].append('Hidden SSID - network is trying to conceal its identity')
            analysis['security_score'] -= 2
            analysis['recommendations'].append('Hidden SSIDs do not provide security; use proper encryption instead')
        
        # Ensure score doesn't go below 0
        analysis['security_score'] = max(0, analysis['security_score'])
        
        # Add overall rating
        if analysis['security_score'] >= 8:
            analysis['rating'] = 'Secure'
        elif analysis['security_score'] >= 5:
            analysis['rating'] = 'Moderate'
        else:
            analysis['rating'] = 'Vulnerable'
        
        network_copy = network.copy()
        network_copy['analysis'] = analysis
        analyzed_networks.append(network_copy)
    
    return analyzed_networks

if __name__ == "__main__":
    # Example networks for testing
    example_networks = [
        {
            'SSID': 'MyHomeWiFi',
            'Network type': 'Infrastructure',
            'Authentication': 'WPA2-Personal',
            'Encryption': 'CCMP',
            'BSSIDs': [{'BSSID': '00:11:22:33:44:55', 'Signal': 85, 'Radio type': '802.11ac', 'Band': '5 GHz', 'Channel': 36}]
        },
        {
            'SSID': 'OpenCafe',
            'Network type': 'Infrastructure',
            'Authentication': 'Open',
            'Encryption': 'None',
            'BSSIDs': [{'BSSID': 'AA:BB:CC:DD:EE:FF', 'Signal': 60, 'Radio type': '802.11n', 'Band': '2.4 GHz', 'Channel': 6}]
        }
    ]
    
    analyzed = analyze_networks(example_networks)
    for net in analyzed:
        print(f"SSID: {net['SSID']}")
        print(f"Security Score: {net['analysis']['security_score']}/10")
        print(f"Rating: {net['analysis']['rating']}")
        print(f"Vulnerabilities: {net['analysis']['vulnerabilities']}")
        print(f"Recommendations: {net['analysis']['recommendations']}")
        print("---")