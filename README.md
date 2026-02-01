# Simple PPPoE Server

This is a lightweight implementation of a fake PPPoE server using Scapy. It is designed to capture PAP authentication credentials from clients trying to connect via PPPoE.

## Features

- Responds to PADI and PADR packets.
- Establishes a basic session.
- Requests PAP authentication.
- Captures and displays credentials (username/password).

## Requirements

- Python 3.x
- Scapy (install via `pip install -r requirements.txt`)
- Root privileges (required for raw socket access)

## Installation & Setup

1. **Create a Virtual Environment:**
   ```bash
   python3 -m venv venv
   ```

2. **Activate the Virtual Environment:**
   ```bash
   source venv/bin/activate
   ```

3. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

2. **Run the server:**
   You can specify the network interface using the `-i` flag. If not specified, Scapy will select the default interface.

   ```bash
   sudo ./venv/bin/python server.py -i eth0
   ```

   Replace `eth0` with your actual network interface.

3. **Capture:**
   The script will listen for PPPoE discovery packets. Once a client (modem) attempts to connect, the server will negotiate the session and print the captured credentials to the console.

## Disclaimer

This tool is for educational and testing purposes only. Ensure you have authorization before using it on any network.
