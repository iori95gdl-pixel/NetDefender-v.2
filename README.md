# NetDefender

NetDefender is a desktop tool (Python + tkinter) that watches the active connections of your own router or gateway over SSH. It classifies every public IP it sees (ISP, company, hosting or unknown), scores it with WHOIS/RDAP data and public threat feeds, and lets you block or allow it from a window.

It runs on Windows, Linux and macOS. The GUI runs on your computer; the monitored device must be a Linux machine (iptables + conntrack) or a MikroTik router.

## Features

- Live log with color-coded verdicts: green (trusted), yellow (suspicious), red (possible attack)
- Manual mode (a pop-up asks what to do with each unknown IP) and automatic mode (blocks dangerous IPs by itself, with an hourly limit)
- Pending queue to review IPs later
- Whitelist and blacklist manager (single IPs or whole networks)
- Blacklist is re-applied to the device every time the tool starts
- Threat intelligence: Spamhaus DROP, Feodo Tracker, Emerging Threats, blocklist.de, Tor exit nodes, Shodan InternetDB, and optional AbuseIPDB
- Adjustable scoring thresholds, check interval and automatic actions from the Settings tab
- Automatic SSH reconnection if the session drops

## Requirements

- Python 3.8 or newer
- tkinter (included with Python on Windows and macOS)
- The monitored device must allow SSH, and the SSH user needs permission to run `iptables` and `conntrack` (root, or passwordless sudo)

## Installation

### Windows

```
git clone https://github.com/iori95gdl-pixel/NetDefender.git
cd NetDefender
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python netdefender.py
```

### Linux (Debian / Ubuntu)

```
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv python3-tk
git clone https://github.com/iori95gdl-pixel/NetDefender.git
cd NetDefender
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 netdefender.py
```

### Linux (Fedora)

```
sudo dnf install -y git python3 python3-pip python3-tkinter
git clone https://github.com/iori95gdl-pixel/NetDefender.git
cd NetDefender
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 netdefender.py
```

### macOS

```
git clone https://github.com/iori95gdl-pixel/NetDefender.git
cd NetDefender
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 netdefender.py
```

## Usage

1. Start the program and enter the SSH host, port, username and password of your router or gateway.
2. Choose manual or automatic mode. You can switch at any time from the top bar.
3. Watch the Live log tab. In manual mode a window appears for every suspicious IP with three options: block and blacklist, allow and whitelist, or decide later.
4. Use the Pending, Whitelist and Blacklist tabs to manage decisions, and the Settings tab to tune the scoring.

## Optional configuration

**AbuseIPDB**: set the `ABUSEIPDB_KEY` environment variable, or paste the key in the Settings tab.

Windows (PowerShell):

```
$env:ABUSEIPDB_KEY = "your_key"
```

Linux / macOS:

```
export ABUSEIPDB_KEY="your_key"
```

**Extra provider names**: create a `providers.txt` file next to the script, one name per line. Prefix a line with `isp:`, `company:` or `hosting:` to choose its category (default is `company`).

```
isp: my local provider
hosting: my favorite vps
```

## Files created at runtime

- `whitelist.txt`: IPs and networks that are never blocked
- `blacklist.txt`: IPs and networks that are always blocked

Both are listed in `.gitignore` so your personal lists are not uploaded.

## Security notes

- Credentials are kept in memory only and are never written to disk.
- Unknown SSH host keys are accepted automatically on the first connection.
- The scoring can produce false positives. Review the Pending tab before relying on automatic mode.

## Disclaimer

Use NetDefender only on networks and devices you own or are authorized to manage. The author is not responsible for any misuse.

## License

MIT. See the [LICENSE](LICENSE) file.
