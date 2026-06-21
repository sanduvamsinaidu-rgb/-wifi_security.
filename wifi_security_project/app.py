from flask import Flask, render_template, request
from scanner import scan_wifi_networks
from analyzer import analyze_networks

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan')
def scan():
    networks = scan_wifi_networks()
    analyzed_networks = analyze_networks(networks)
    return render_template('index.html', networks=analyzed_networks)

if __name__ == '__main__':
    app.run(debug=True)