import os
import sys
import platform
import json
import socket
import re
import time
import queue
import threading
import ipaddress
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import paramiko
from ipwhois import IPWhois


def names(text):
    return [x.strip().lower() for x in text.split(",") if x.strip()]


ISP_NAMES = names("""totalplay, total play, telmex, uninet, telcel, radiomovil, izzi, cablevision,
televisión internacional, megacable, mega cable, axtel, alestra, maxcom, bestel, iusacell, at&t, att,
movistar, telefonica, claro, america movil, dish, bait, altan, virgin mobile, unefon, cablemas, cablecom,
telecable, sky mexico, netcom, marcatel, kio networks, triara, transtelco, ufinet, metrored, tigo, liberty,
digicel, cable & wireless, flow, etb, une epm, entel, vtr, gtd, wom, vivo, tim brasil, oi s.a., embratel,
algar, copel, personal, telecom argentina, arnet, antel, ancel, cantv, movilnet, digitel, ucom, tricom, cnt,
claro peru, verizon, comcast, xfinity, spectrum, charter, cox, centurylink, frontier, windstream, optimum,
altice, suddenlink, t-mobile, sprint, google fiber, rogers, bell canada, telus, shaw, videotron, cogeco,
vodafone, orange, deutsche telekom, telekom, bt group, british telecom, sky broadband, virgin media,
talktalk, plusnet, jazztel, masmovil, digi, swisscom, sunrise, salt, telenor, telia, tele2, proximus,
telecom italia, fastweb, wind tre, iliad, free sas, bouygues, sfr, kpn, ziggo, odido, a1 telekom, magenta,
eir, ntt, kddi, softbank, china telecom, china unicom, china mobile, korea telecom, sk broadband, lg uplus,
singtel, starhub, telstra, optus, vocus, spark new zealand, airtel, reliance jio, bsnl, tata communications,
pldt, globe telecom, true corporation, chunghwa, hkt, pccw, maxis, telkom, etisalat, du telecom, stc, zain,
mtn, safaricom, orange africa, turkcell, turk telekom, rostelecom, mts, beeline, megafon, level 3, lumen,
cogent, gtt, zayo, arelion, telxius, sparkle, hurricane electric, tata, pccw global, he.net""")

COMPANY_NAMES = names("""google, youtube, cloudflare, amazon, aws, microsoft, azure, akamai, facebook,
meta platforms, meta, instagram, whatsapp, apple, netflix, fastly, github, gitlab, bitbucket, atlassian,
twitter, x corp, tiktok, bytedance, spotify, valve, steam, oracle, ibm, zoom, dropbox, adobe, salesforce,
slack, shopify, paypal, stripe, ebay, alibaba, tencent, baidu, samsung, sony, nintendo, playstation,
electronic arts, epic games, riot games, blizzard, activision, twitch, discord, reddit, pinterest, linkedin,
snapchat, snap inc, telegram, signal, openai, anthropic, cloudfront, edgecast, limelight, stackpath,
imperva, incapsula, sucuri, verizon digital media, bunny, cdn77, keycdn, jsdelivr, unpkg, wikimedia,
mozilla, canonical, debian, ubuntu, redhat, red hat, docker, npm, pypi, cisco, juniper, palo alto,
fortinet, check point, sophos, mcafee, symantec, broadcom, vmware, dell, hp inc, hewlett, lenovo, asus,
intel, nvidia, amd, qualcomm, xiaomi, huawei, oppo, vivo mobile, tp-link, netgear, ubiquiti, mikrotik,
roku, sonos, ring, nest, tuya, philips, cloudflarenet, teamviewer, anydesk, notion, figma, canva, trello,
asana, hubspot, zendesk, twilio, sendgrid, mailchimp, intercom, datadog, newrelic, sentry, okta, auth0,
duo security, mercadolibre, mercado libre, mercadopago, rappi, uber, didi, cabify, bbva, banorte,
santander, citibanamex, hsbc, scotiabank, inbursa, banregio, visa, mastercard, american express, walmart,
costco, liverpool, coppel, elektra, cfe, pemex, sat mexico, imss, gob.mx, unam, ipn, tec de monterrey,
bing, yahoo, duckduckgo, brave software, opera, avast, kaspersky, eset, malwarebytes, bitdefender, 1e100,
fbcdn""")

HOSTING_NAMES = names("""digitalocean, digital ocean, linode, akamai connected cloud, vultr, choopa, ovh,
hetzner, scaleway, online sas, leaseweb, contabo, hostinger, godaddy, namecheap, bluehost, hostgator,
siteground, dreamhost, wpengine, kinsta, rackspace, softlayer, equinix, packet host, cherry servers,
upcloud, ionos, 1&1, strato, hostwinds, liquid web, inmotion, a2 hosting, heroku, netlify, vercel,
render services, fly.io, railway, google cloud, alibaba cloud, tencent cloud, oracle cloud, ibm cloud,
cloudflare workers, backblaze, wasabi, cloudsigma, kamatera, ramnode, interserver, hostpapa, ipage,
web.com, network solutions, register.com, tucows, enom, hover, gandi, ovhcloud, infomaniak, aruba,
register.it, seeweb, serverplan, netcup, hosteurope, host europe, webhostingpad, greengeeks, fatcow,
ipower, hostmonster, arvixe, justhost, lunarpages, midphase, site5, webfaction, pair networks,
jaguar network, datapacket, cdnetworks, nforce, worldstream, tzulo, limestone, nocix, reliablesite,
servermania, singlehop, steadfast, webair, hivelocity, colo4, cyrusone, digital realty, coresite,
switch inc, flexential, iron mountain, mexico hosting, hostgator mexico, hostmx, dattaweb, cpanel, plesk,
hostdime, bluehost mexico, wix, squarespace, weebly, godaddy mexico, dreamhost mexico""")

TRUSTED_ASNS = {
    "15169": ("company", "google"),
    "13335": ("company", "cloudflare"),
    "16509": ("hosting", "amazon aws"),
    "14618": ("hosting", "amazon aws"),
    "8075": ("company", "microsoft"),
    "32934": ("company", "meta"),
    "20940": ("company", "akamai"),
    "714": ("company", "apple"),
    "2906": ("company", "netflix"),
    "54113": ("company", "fastly"),
    "36459": ("company", "github"),
    "8151": ("isp", "telmex"),
    "17072": ("isp", "totalplay"),
    "28403": ("isp", "telcel"),
}

BAD_ASNS = set()
WATCH_COUNTRIES = set()
PROTECTED_IPS = set()

INTEL_REFRESH = 10800
ANALYSIS_TIMEOUT = 10
AUTO_BLOCK_WINDOW = 3600

FEEDS = {
    "spamhaus-drop": (["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop.txt"], 80),
    "feodo": (["https://feodotracker.abuse.ch/downloads/ipblocklist.txt"], 90),
    "et-compromised": (["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"], 50),
    "blocklist-de": (["https://lists.blocklist.de/lists/all.txt"], 40),
}

TAG_WEIGHTS = {
    "malware": 60,
    "compromised": 60,
    "doublepulsar": 70,
    "scanner": 30,
    "tor": 40,
    "proxy": 10,
    "vpn": 10,
}

CATEGORY_NAMES = {"isp": list(ISP_NAMES), "company": list(COMPANY_NAMES), "hosting": list(HOSTING_NAMES)}
CATEGORY_LABELS = {"isp": "ISP", "company": "COMPANY", "hosting": "HOSTING"}
VERDICT_TAGS = {"ok": "[OK]", "suspicious": "[?]", "danger": "[ALERT]"}
VERDICT_LEVEL = {"ok": "ok", "suspicious": "warn", "danger": "danger"}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WHITELIST_FILE = os.path.join(BASE_DIR, "whitelist.txt")
BLACKLIST_FILE = os.path.join(BASE_DIR, "blacklist.txt")
PROVIDERS_FILE = os.path.join(BASE_DIR, "providers.txt")

_system = platform.system()
if _system == "Windows":
    UI_FONT, MONO_FONT = "Segoe UI", "Consolas"
elif _system == "Darwin":
    UI_FONT, MONO_FONT = "Helvetica Neue", "Menlo"
else:
    UI_FONT, MONO_FONT = "DejaVu Sans", "DejaVu Sans Mono"

BG = "#0f172a"
PANEL = "#1e293b"
FG = "#e2e8f0"
ACCENT = "#2563eb"
LEVEL_COLORS = {"ok": "#4ade80", "warn": "#facc15", "danger": "#f87171", "info": "#22d3ee", "dim": "#94a3b8"}


def now():
    return time.strftime("%Y-%m-%d %H:%M")


def net_text(net):
    return str(net.network_address) if net.num_addresses == 1 else str(net)


class IPList:
    def __init__(self, path):
        self.path = path
        self.entries = {}
        self.lock = threading.Lock()
        self.load()

    def load(self):
        entries = {}
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    raw = line.strip()
                    if not raw or raw.startswith("#"):
                        continue
                    value, _, note = raw.partition("#")
                    try:
                        net = ipaddress.ip_network(value.strip(), strict=False)
                    except ValueError:
                        continue
                    entries[net] = note.strip()
        except OSError:
            pass
        self.entries = entries

    def save(self):
        with open(self.path, "w", encoding="utf-8") as f:
            for net, note in list(self.entries.items()):
                f.write(f"{net_text(net)}  # {note}\n" if note else f"{net_text(net)}\n")

    def snapshot(self):
        with self.lock:
            return list(self.entries.items())

    def contains(self, ip):
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net, _ in self.snapshot())

    def note_for(self, ip):
        addr = ipaddress.ip_address(ip)
        for net, note in self.snapshot():
            if addr in net:
                return note
        return ""

    def add(self, value, note=""):
        with self.lock:
            self.entries[ipaddress.ip_network(value, strict=False)] = note
            self.save()

    def remove(self, value):
        net = ipaddress.ip_network(value, strict=False)
        with self.lock:
            if net in self.entries:
                del self.entries[net]
                self.save()
                return True
        return False


def load_extra_names():
    try:
        with open(PROVIDERS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if not line:
                    continue
                category = "company"
                for prefix in ("isp:", "company:", "hosting:"):
                    if line.startswith(prefix):
                        category = prefix[:-1]
                        line = line[len(prefix):].strip()
                        break
                if line:
                    CATEGORY_NAMES[category].append(line)
    except OSError:
        pass


load_extra_names()


def fetch_text(url, timeout=20, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "wifi-monitor/1.0"})
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", errors="ignore")


def is_public(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def extract_ips(output):
    found = set()
    for line in output.splitlines():
        if "src=" in line and "dst=" in line:
            src = re.search(r"src=([\d.]+)", line)
            dst = re.search(r"dst=([\d.]+)", line)
            candidates = [m.group(1) for m in (src, dst) if m]
        else:
            candidates = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        for c in candidates:
            if is_public(c):
                found.add(c)
    return found


def match_any(text, items):
    for name in items:
        if len(name) >= 6:
            if name in text:
                return True
        elif re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text):
            return True
    return False


def classify(text):
    for category in ("hosting", "isp", "company"):
        if match_any(text, CATEGORY_NAMES[category]):
            return category
    return None


def rdap(ip):
    try:
        data = IPWhois(ip, timeout=6).lookup_rdap(depth=0, retry_count=1, inc_nir=False, rate_limit_timeout=5)
    except Exception:
        return {}
    asn = str(data.get("asn") or "")
    if asn.upper() == "NA":
        asn = ""
    return {
        "asn": asn,
        "asn_desc": data.get("asn_description") or "",
        "cc": data.get("asn_country_code") or "",
        "net_name": (data.get("network") or {}).get("name") or "",
    }


def reverse_dns(ip):
    try:
        host = socket.gethostbyaddr(ip)[0]
        if ip in socket.gethostbyname_ex(host)[2]:
            return host.lower()
    except Exception:
        pass
    return ""


class Core:
    def __init__(self, ui_queue):
        self.ui = ui_queue
        self.ssh = None
        self.ssh_lock = threading.RLock()
        self.host = ""
        self.port = "22"
        self.user = ""
        self.password = ""
        self.sudo = ""
        self.mode = "manual"
        self.profile = None
        self.active_command = None
        self.tor_exits = set()
        self.feed_ips = {}
        self.feed_nets = {}
        self.intel_last = 0
        self.mikrotik_ready = False
        self.checked = {}
        self.pending = {}
        self.auto_block_times = deque()
        self.protected_ips = set(PROTECTED_IPS)
        self.whitelist = IPList(WHITELIST_FILE)
        self.blacklist = IPList(BLACKLIST_FILE)
        self.executor = ThreadPoolExecutor(max_workers=16)
        self.analysis_pool = ThreadPoolExecutor(max_workers=4)
        self.stop_flag = threading.Event()
        self.paused = False
        self.thread = None
        self.allow_hosting = True
        self.use_internetdb = True
        self.apply_blacklist_on_start = True
        self.auto_suspicious_action = "queue"
        self.abuse_key = os.environ.get("ABUSEIPDB_KEY", "")
        self.suspicious_at = 25
        self.danger_at = 60
        self.auto_block_limit = 10
        self.interval = 0.5

    def emit(self, *item):
        self.ui.put(item)

    def log(self, text, level="info"):
        self.emit("log", now(), text, level)

    def bg(self, fn, *args):
        def run():
            try:
                fn(*args)
            except Exception as e:
                self.log(f"Error: {e}", "danger")
        threading.Thread(target=run, daemon=True).start()

    def connect_ssh(self):
        with self.ssh_lock:
            try:
                if self.ssh:
                    self.ssh.close()
            except Exception:
                pass
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(self.host, port=int(self.port), username=self.user, password=self.password, timeout=10)
            transport = client.get_transport()
            if transport:
                transport.set_keepalive(30)
            self.ssh = client
            self.sudo = "" if self.user == "root" else "sudo -n "

    def ensure_ssh(self):
        with self.ssh_lock:
            if self.ssh:
                try:
                    transport = self.ssh.get_transport()
                    if transport and transport.is_active():
                        return
                except Exception:
                    pass
            self.log("SSH session dropped or unresponsive. Reconnecting...", "warn")
            while not self.stop_flag.is_set():
                try:
                    self.connect_ssh()
                    self.log("SSH reconnected.", "ok")
                    return
                except Exception as e:
                    self.log(f"Reconnection failed: {e}. Retrying in 5s...", "danger")
                    self.stop_flag.wait(5)
            raise RuntimeError("Monitor stopped")

    def run_remote(self, cmd):
        for attempt in range(2):
            self.ensure_ssh()
            try:
                stdin, stdout, stderr = self.ssh.exec_command(cmd, timeout=20)
                return stdout.read().decode(errors="ignore"), stderr.read().decode(errors="ignore")
            except Exception:
                try:
                    if self.ssh:
                        self.ssh.close()
                except Exception:
                    pass
                self.ssh = None
                if attempt == 1:
                    raise

    def detect_profile(self):
        out, _ = self.run_remote("/system identity print")
        return "mikrotik" if "name:" in out.lower() else "linux"

    def get_list_commands(self):
        if self.profile == "mikrotik":
            return ["/ip firewall connection print terse"]
        return [
            self.sudo + "cat /proc/net/nf_conntrack",
            self.sudo + "cat /proc/net/ip_conntrack",
            self.sudo + "conntrack -L",
            "ss -tnH state established",
        ]

    def get_remote_ips(self):
        if self.active_command:
            out, _ = self.run_remote(self.active_command)
            return extract_ips(out)
        for cmd in self.get_list_commands():
            out, _ = self.run_remote(cmd)
            if out.strip():
                self.active_command = cmd
                self.log(f"Using command: {cmd}", "ok")
                return extract_ips(out)
        return None

    def fetch_tor_exits(self):
        try:
            raw = fetch_text("https://check.torproject.org/torbulkexitlist", timeout=30)
            self.tor_exits = set(x.strip() for x in raw.splitlines() if x.strip())
            self.log(f"Tor exit list loaded: {len(self.tor_exits)} nodes.", "ok")
        except Exception as e:
            self.log(f"Could not load Tor exit list: {e}", "warn")

    def load_feeds(self):
        pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
        for name, (urls, weight) in FEEDS.items():
            text = None
            for url in urls:
                try:
                    text = fetch_text(url)
                    break
                except Exception:
                    continue
            if text is None:
                self.log(f"Could not load feed {name}", "warn")
                continue
            ips = set()
            nets = []
            for token in pattern.findall(text):
                if "/" in token:
                    try:
                        nets.append(ipaddress.ip_network(token, strict=False))
                    except ValueError:
                        pass
                else:
                    ips.add(token)
            self.feed_ips[name] = ips
            self.feed_nets[name] = nets
            self.log(f"Feed {name} loaded: {len(ips)} IPs, {len(nets)} networks.", "ok")

    def refresh_intel(self):
        self.fetch_tor_exits()
        self.load_feeds()
        self.intel_last = time.time()
        self.emit("intel", now())

    def feed_hits(self, ip):
        addr = ipaddress.ip_address(ip)
        hits = []
        for name in FEEDS:
            if ip in self.feed_ips.get(name, ()) or any(addr in n for n in self.feed_nets.get(name, ())):
                hits.append(name)
        return hits

    def internetdb(self, ip):
        if not self.use_internetdb:
            return {}
        try:
            return json.loads(fetch_text(f"https://internetdb.shodan.io/{ip}", timeout=8))
        except Exception:
            return {}

    def abuseipdb(self, ip):
        if not self.abuse_key:
            return {}
        try:
            text = fetch_text(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                timeout=10,
                headers={"Key": self.abuse_key, "Accept": "application/json", "User-Agent": "wifi-monitor/1.0"},
            )
            return json.loads(text).get("data", {})
        except Exception:
            return {}

    def analyze(self, ip):
        futures = {
            "rdap": self.executor.submit(rdap, ip),
            "dns": self.executor.submit(reverse_dns, ip),
            "idb": self.executor.submit(self.internetdb, ip),
            "abuse": self.executor.submit(self.abuseipdb, ip),
        }
        deadline = time.time() + ANALYSIS_TIMEOUT
        results = {}
        for key, fut in futures.items():
            try:
                results[key] = fut.result(timeout=max(0.1, deadline - time.time()))
            except Exception:
                results[key] = "" if key == "dns" else {}

        rd = results["rdap"]
        host = results["dns"]
        idb = results["idb"]
        ab = results["abuse"]

        asn = rd.get("asn", "")
        cc = rd.get("cc", "")
        desc = " | ".join(p for p in (rd.get("asn_desc", ""), rd.get("net_name", "")) if p)

        if asn in TRUSTED_ASNS:
            category = TRUSTED_ASNS[asn][0]
        else:
            category = classify(" ".join([desc, host]).lower())

        score = 0
        reasons = []

        if category in ("isp", "company"):
            pass
        elif category == "hosting":
            if not self.allow_hosting:
                score += 25
                reasons.append("hosting provider")
        else:
            score += 25
            reasons.append("owner not in any list")
            if not host:
                score += 5
                reasons.append("no confirmed reverse dns")

        if not desc and not asn:
            score += 10
            reasons.append("no whois data")

        if asn and asn in BAD_ASNS:
            score += 60
            reasons.append("ASN in bad list")

        if cc and cc in WATCH_COUNTRIES:
            score += 15
            reasons.append(f"watched country {cc}")

        if ip in self.tor_exits:
            score += 60
            reasons.append("tor exit node")

        hits = self.feed_hits(ip)
        if hits:
            weight = max(FEEDS[h][1] for h in hits) + 10 * (len(hits) - 1)
            score += weight
            reasons.append("listed in " + ", ".join(hits))

        tag_score = 0
        used_tags = []
        for tag in idb.get("tags") or []:
            weight = TAG_WEIGHTS.get(tag, 0)
            if tag == "tor" and ip in self.tor_exits:
                continue
            if weight:
                tag_score = max(tag_score, weight)
                used_tags.append(tag)
        if tag_score:
            score += tag_score
            reasons.append("tags: " + ", ".join(used_tags))

        vulns = idb.get("vulns") or []
        if len(vulns) >= 5:
            score += 5
            reasons.append(f"{len(vulns)} known vulns exposed")

        conf = ab.get("abuseConfidenceScore")
        if isinstance(conf, int) and conf >= 10:
            score += int(conf * 0.8)
            reasons.append(f"abuseipdb {conf}%")

        return {
            "score": min(100, score),
            "reasons": reasons,
            "label": CATEGORY_LABELS.get(category, "UNKNOWN"),
            "desc": desc,
            "asn": asn,
            "cc": cc,
            "host": host,
        }

    def verdict_of(self, score):
        if score >= self.danger_at:
            return "danger"
        if score >= self.suspicious_at:
            return "suspicious"
        return "ok"

    def describe(self, ip, res):
        parts = [f"{ip} -> {res['desc'] or 'no whois data'}"]
        if res["asn"]:
            parts.append(f"AS{res['asn']} {res['cc']}".strip())
        if res["host"]:
            parts.append(res["host"])
        parts.append(f"score {res['score']}")
        if res["reasons"]:
            parts.append("; ".join(res["reasons"]))
        return " | ".join(parts)

    def ensure_mikrotik_rules(self):
        if self.mikrotik_ready:
            return
        out, _ = self.run_remote('/ip firewall filter print count-only where comment="monitor-blacklist"')
        if out.strip() in ("", "0"):
            self.run_remote('/ip firewall filter add chain=forward action=drop src-address-list=monitor-blacklist comment="monitor-blacklist" place-before=0')
            self.run_remote('/ip firewall filter add chain=forward action=drop dst-address-list=monitor-blacklist comment="monitor-blacklist" place-before=0')
        self.mikrotik_ready = True

    def block_target(self, target):
        if self.profile == "mikrotik":
            self.ensure_mikrotik_rules()
            cmds = [f'/ip firewall address-list add list=monitor-blacklist address={target} comment="monitor"']
        else:
            s = self.sudo
            cmds = []
            for chain, flag in (("FORWARD", "-s"), ("FORWARD", "-d"), ("INPUT", "-s"), ("OUTPUT", "-d")):
                cmds.append(f"{s}iptables -C {chain} {flag} {target} -j DROP 2>/dev/null || {s}iptables -I {chain} {flag} {target} -j DROP")
            cmds.append(f"{s}conntrack -D -s {target}")
            cmds.append(f"{s}conntrack -D -d {target}")
        for c in cmds:
            try:
                out, err = self.run_remote(c)
            except Exception as e:
                self.log(f"  {c} -> {e}", "warn")
                continue
            if err.strip() and "flow entries" not in err and "already have" not in err:
                self.log(f"  {c} -> {err.strip()}", "warn")

    def unblock_target(self, target):
        if self.profile == "mikrotik":
            cmds = [f"/ip firewall address-list remove [find list=monitor-blacklist address={target}]"]
        else:
            cmds = [f"{self.sudo}iptables -D {chain} {flag} {target} -j DROP 2>/dev/null" for chain, flag in (("FORWARD", "-s"), ("FORWARD", "-d"), ("INPUT", "-s"), ("OUTPUT", "-d"))]
        for c in cmds:
            try:
                self.run_remote(c)
            except Exception as e:
                self.log(f"  {c} -> {e}", "warn")

    def forget(self, value):
        net = ipaddress.ip_network(value, strict=False)
        for ip in list(self.checked):
            if ipaddress.ip_address(ip) in net:
                self.checked.pop(ip, None)
        for ip in list(self.pending):
            if ipaddress.ip_address(ip) in net:
                self.pending.pop(ip, None)

    def notify_lists(self):
        self.emit("lists")
        self.emit("pending")

    def add_whitelist(self, value, note=""):
        self.blacklist.remove(value)
        self.unblock_target(value)
        self.whitelist.add(value, note)
        self.forget(value)
        self.notify_lists()

    def add_blacklist(self, value, note=""):
        self.whitelist.remove(value)
        self.blacklist.add(value, note)
        self.block_target(value)
        self.forget(value)
        self.notify_lists()

    def remove_whitelist(self, value):
        ok = self.whitelist.remove(value)
        self.notify_lists()
        return ok

    def remove_blacklist(self, value):
        ok = self.blacklist.remove(value)
        if ok:
            self.unblock_target(value)
        self.notify_lists()
        return ok

    def apply_blacklist(self):
        count = 0
        for net, _ in self.blacklist.snapshot():
            self.block_target(net_text(net))
            count += 1
        self.log(f"Blacklist applied to the device: {count} entries.", "danger" if count else "ok")

    def auto_allowed(self):
        cutoff = time.time() - AUTO_BLOCK_WINDOW
        while self.auto_block_times and self.auto_block_times[0] < cutoff:
            self.auto_block_times.popleft()
        return len(self.auto_block_times) < self.auto_block_limit

    def resolve(self, ip, res, action, source):
        self.pending.pop(ip, None)
        if action == "block":
            self.add_blacklist(ip, f"{source} {now()} score {res['score']}")
            self.checked[ip] = "blocked"
            self.log(f"[BLOCKED] {ip} blocked and added to the blacklist.", "danger")
        elif action == "allow":
            self.add_whitelist(ip, f"{source} {now()} score {res['score']}")
            self.checked[ip] = "whitelist"
            self.log(f"[WHITELIST] {ip} added to the whitelist.", "ok")
        else:
            self.pending[ip] = res
            self.checked[ip] = "pending"
            self.log(f"[REVIEW] {ip} queued for later.", "warn")
        self.notify_lists()

    def handle_ip(self, ip, future=None):
        if ip in self.protected_ips:
            self.checked[ip] = "protected"
            return

        if self.whitelist.contains(ip):
            self.log(f"[WHITELIST] {ip} {self.whitelist.note_for(ip)}", "ok")
            self.checked[ip] = "whitelist"
            return

        if self.blacklist.contains(ip):
            self.log(f"[BLACKLIST] {ip} {self.blacklist.note_for(ip)} -> blocking", "danger")
            self.block_target(ip)
            self.checked[ip] = "blocked"
            return

        res = future.result() if future else self.analyze(ip)
        verdict = self.verdict_of(res["score"])
        level = VERDICT_LEVEL[verdict]
        self.log(f"{VERDICT_TAGS[verdict]} [{res['label']}] {self.describe(ip, res)}", level)

        if verdict == "ok":
            self.checked[ip] = "ok"
            return

        if self.mode == "auto":
            if verdict == "danger" or self.auto_suspicious_action == "block":
                if self.auto_allowed():
                    self.auto_block_times.append(time.time())
                    self.add_blacklist(ip, f"auto {now()} score {res['score']}")
                    self.log(f"[BLOCKED] {ip} blocked automatically and added to the blacklist.", "danger")
                    self.checked[ip] = "blocked"
                    return
                self.mode = "manual"
                self.emit("mode")
                self.log("Automatic block limit reached, switching to manual mode.", "danger")
            elif self.auto_suspicious_action == "allow":
                self.checked[ip] = "allowed"
                self.log(f"[AUTO-ALLOW] {ip} allowed for this session (not added to the whitelist).", "warn")
                return
            else:
                self.pending[ip] = res
                self.checked[ip] = "pending"
                self.log(f"[REVIEW] {ip} queued, monitoring continues. Check the Pending tab.", "warn")
                self.emit("pending")
                return

        self.checked[ip] = "asking"
        self.emit("ask", ip, res)

    def run(self):
        try:
            self.profile = self.detect_profile()
            self.log(f"Remote profile detected: {self.profile}", "ok")
            if self.apply_blacklist_on_start:
                self.apply_blacklist()
            self.refresh_intel()
        except Exception as e:
            self.log(f"Startup error: {e}", "danger")
        self.log("Monitoring started.", "ok")
        while not self.stop_flag.is_set():
            try:
                if self.paused:
                    self.stop_flag.wait(0.3)
                    continue
                if time.time() - self.intel_last > INTEL_REFRESH:
                    self.refresh_intel()
                ips = self.get_remote_ips()
                if ips is None:
                    self.log("Could not retrieve connections. Retrying...", "warn")
                    self.stop_flag.wait(2)
                    continue
                active = [ip for ip in ips if ip not in self.checked]
                futures = {}
                for ip in active:
                    if ip in self.protected_ips or self.whitelist.contains(ip) or self.blacklist.contains(ip):
                        continue
                    futures[ip] = self.analysis_pool.submit(self.analyze, ip)
                for ip in active:
                    if self.stop_flag.is_set():
                        break
                    try:
                        self.handle_ip(ip, futures.get(ip))
                    except Exception as e:
                        self.log(f"Error handling {ip}: {e}", "danger")
                self.emit("stats", len(ips))
            except Exception as e:
                if self.stop_flag.is_set():
                    break
                self.log(f"Monitoring loop error: {e}. Retrying in 5s...", "danger")
                self.stop_flag.wait(5)
            self.stop_flag.wait(self.interval)

    def start(self):
        self.stop_flag.clear()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_flag.set()
        try:
            if self.ssh:
                self.ssh.close()
        except Exception:
            pass
        self.executor.shutdown(wait=False)
        self.analysis_pool.shutdown(wait=False)


def setup_style(root):
    root.configure(bg=BG)
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL, bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL)
    s.configure("TFrame", background=BG)
    s.configure("TLabel", background=BG, foreground=FG)
    s.configure("Title.TLabel", font=(UI_FONT, 16, "bold"))
    s.configure("Stat.TLabel", background=PANEL, padding=(10, 6))
    s.configure("TCheckbutton", background=BG, foreground=FG)
    s.configure("TRadiobutton", background=BG, foreground=FG)
    s.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG)
    s.configure("TCombobox", fieldbackground=PANEL, background=PANEL, foreground=FG, arrowcolor=FG)
    s.configure("TSpinbox", fieldbackground=PANEL, foreground=FG, arrowcolor=FG)
    s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=24, borderwidth=0)
    s.configure("Treeview.Heading", background="#334155", foreground=FG, relief="flat")
    s.map("Treeview", background=[("selected", ACCENT)])
    s.configure("TNotebook", background=BG, borderwidth=0)
    s.configure("TNotebook.Tab", background=PANEL, foreground=FG, padding=(14, 6))
    s.map("TNotebook.Tab", background=[("selected", ACCENT)])
    s.configure("TButton", background="#334155", foreground=FG, padding=(10, 5), borderwidth=0)
    s.map("TButton", background=[("active", "#475569")])
    s.configure("Accent.TButton", background=ACCENT)
    s.map("Accent.TButton", background=[("active", "#1d4ed8")])
    s.configure("Danger.TButton", background="#dc2626")
    s.map("Danger.TButton", background=[("active", "#b91c1c")])
    s.configure("Good.TButton", background="#16a34a")
    s.map("Good.TButton", background=[("active", "#15803d")])
    root.option_add("*TCombobox*Listbox.background", PANEL)
    root.option_add("*TCombobox*Listbox.foreground", FG)


class AskDialog(tk.Toplevel):
    def __init__(self, app, ip, res, from_queue, source):
        super().__init__(app)
        self.app = app
        self.ip = ip
        self.res = res
        self.from_queue = from_queue
        self.source = source
        self.done = False
        self.title("Unknown connection")
        self.configure(bg=BG, padx=18, pady=16)
        self.resizable(False, False)
        self.transient(app)
        self.attributes("-topmost", True)
        verdict = app.core.verdict_of(res["score"])
        color = LEVEL_COLORS[VERDICT_LEVEL[verdict]]
        tk.Label(self, text=f"{VERDICT_TAGS[verdict]}  {ip}", bg=BG, fg=color, font=(MONO_FONT, 16, "bold")).pack(anchor="w")
        tk.Label(self, text=f"Score {res['score']} / 100   |   {res['label']}", bg=BG, fg=FG, font=(UI_FONT, 11)).pack(anchor="w", pady=(2, 8))
        canvas = tk.Canvas(self, width=380, height=14, bg=PANEL, highlightthickness=0)
        canvas.pack(anchor="w", pady=(0, 10))
        canvas.create_rectangle(0, 0, int(380 * res["score"] / 100), 14, fill=color, width=0)
        rows = [
            ("Owner", res["desc"] or "no whois data"),
            ("ASN", f"AS{res['asn']} {res['cc']}".strip() if res["asn"] else "-"),
            ("Reverse DNS", res["host"] or "-"),
            ("Reasons", "; ".join(res["reasons"]) or "-"),
        ]
        grid = tk.Frame(self, bg=BG)
        grid.pack(anchor="w", fill="x")
        for i, (k, v) in enumerate(rows):
            tk.Label(grid, text=k, bg=BG, fg=LEVEL_COLORS["dim"], font=(UI_FONT, 10)).grid(row=i, column=0, sticky="nw", padx=(0, 12), pady=2)
            tk.Label(grid, text=v, bg=BG, fg=FG, font=(UI_FONT, 10), wraplength=300, justify="left").grid(row=i, column=1, sticky="w", pady=2)
        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(16, 0))
        ttk.Button(bar, text="Block + blacklist", style="Danger.TButton", command=lambda: self.choose("block")).pack(side="left")
        ttk.Button(bar, text="Allow + whitelist", style="Good.TButton", command=lambda: self.choose("allow")).pack(side="left", padx=8)
        ttk.Button(bar, text="Decide later", command=lambda: self.choose("later")).pack(side="left")
        self.protocol("WM_DELETE_WINDOW", lambda: self.choose("later"))
        self.update_idletasks()
        x = app.winfo_rootx() + (app.winfo_width() - self.winfo_width()) // 2
        y = app.winfo_rooty() + (app.winfo_height() - self.winfo_height()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        try:
            self.bell()
        except Exception:
            pass

    def choose(self, action):
        if self.done:
            return
        self.done = True
        self.destroy()
        self.app.decide(self.ip, self.res, action, self.source, self.from_queue)


class ListTab(ttk.Frame):
    def __init__(self, parent, app, store, kind):
        super().__init__(parent)
        self.app = app
        self.store = store
        self.kind = kind
        self.tree = ttk.Treeview(self, columns=("net", "note"), show="headings", selectmode="extended")
        self.tree.heading("net", text="IP / Network")
        self.tree.heading("note", text="Note")
        self.tree.column("net", width=200, anchor="w")
        self.tree.column("note", width=500, anchor="w")
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=8)
        scroll.grid(row=0, column=1, sticky="ns", pady=8)
        bar = ttk.Frame(self)
        bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=8, pady=(0, 8))
        self.value = tk.StringVar()
        self.note = tk.StringVar()
        ttk.Label(bar, text="IP/network").pack(side="left")
        ttk.Entry(bar, textvariable=self.value, width=22).pack(side="left", padx=(6, 10))
        ttk.Label(bar, text="Note").pack(side="left")
        ttk.Entry(bar, textvariable=self.note, width=30).pack(side="left", padx=(6, 10))
        ttk.Button(bar, text="Add", style="Accent.TButton", command=self.add).pack(side="left")
        ttk.Button(bar, text="Remove selected", command=self.remove).pack(side="right")
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for net, note in self.store.snapshot():
            self.tree.insert("", "end", values=(net_text(net), note))

    def add(self):
        value = self.value.get().strip()
        if not value:
            return
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            messagebox.showerror("Invalid value", "Enter a valid IP or network (for example 8.8.8.8 or 10.0.0.0/24).", parent=self)
            return
        note = self.note.get().strip()
        fn = self.app.core.add_whitelist if self.kind == "white" else self.app.core.add_blacklist
        self.app.core.bg(fn, value, note)
        self.value.set("")
        self.note.set("")

    def remove(self):
        fn = self.app.core.remove_whitelist if self.kind == "white" else self.app.core.remove_blacklist
        for item in self.tree.selection():
            self.app.core.bg(fn, self.tree.item(item, "values")[0])


class PendingTab(ttk.Frame):
    cols = ("ip", "label", "score", "asn", "cc", "owner", "reasons")

    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        self.tree = ttk.Treeview(self, columns=self.cols, show="headings", selectmode="extended")
        for col, text, width in (("ip", "IP", 130), ("label", "Type", 80), ("score", "Score", 60), ("asn", "ASN", 80), ("cc", "CC", 40), ("owner", "Owner", 260), ("reasons", "Reasons", 320)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w")
        self.tree.tag_configure("danger", foreground=LEVEL_COLORS["danger"])
        self.tree.tag_configure("suspicious", foreground=LEVEL_COLORS["warn"])
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=8)
        scroll.grid(row=0, column=1, sticky="ns", pady=8)
        bar = ttk.Frame(self)
        bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=8, pady=(0, 8))
        ttk.Button(bar, text="Block selected", style="Danger.TButton", command=lambda: self.act("block")).pack(side="left")
        ttk.Button(bar, text="Allow selected", style="Good.TButton", command=lambda: self.act("allow")).pack(side="left", padx=8)
        ttk.Label(bar, text="Double click a row for details").pack(side="right")
        self.tree.bind("<Double-1>", self.details)
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for ip, res in list(self.app.core.pending.items()):
            verdict = self.app.core.verdict_of(res["score"])
            self.tree.insert("", "end", iid=ip, tags=(verdict,), values=(ip, res["label"], res["score"], f"AS{res['asn']}" if res["asn"] else "", res["cc"], res["desc"], "; ".join(res["reasons"])))

    def act(self, action):
        for ip in self.tree.selection():
            res = self.app.core.pending.get(ip)
            if res:
                self.app.core.bg(self.app.core.resolve, ip, res, action, "review")

    def details(self, event):
        item = self.tree.identify_row(event.y)
        res = self.app.core.pending.get(item) if item else None
        if res:
            AskDialog(self.app, item, res, False, "review")


class SettingsTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent)
        self.app = app
        core = app.core
        self.suspicious = tk.IntVar(value=core.suspicious_at)
        self.danger = tk.IntVar(value=core.danger_at)
        self.limit = tk.IntVar(value=core.auto_block_limit)
        self.interval = tk.DoubleVar(value=core.interval)
        self.allow_hosting = tk.BooleanVar(value=core.allow_hosting)
        self.internetdb = tk.BooleanVar(value=core.use_internetdb)
        self.action = tk.StringVar(value=core.auto_suspicious_action)
        self.abuse = tk.StringVar(value=core.abuse_key)
        self.popup = app.popup_var
        box = ttk.Frame(self)
        box.pack(anchor="nw", padx=20, pady=20)
        rows = [
            ("Suspicious from score", ttk.Spinbox(box, from_=1, to=100, textvariable=self.suspicious, width=8)),
            ("Danger from score", ttk.Spinbox(box, from_=1, to=100, textvariable=self.danger, width=8)),
            ("Max automatic blocks per hour", ttk.Spinbox(box, from_=1, to=1000, textvariable=self.limit, width=8)),
            ("Check interval (seconds)", ttk.Spinbox(box, from_=0.2, to=60, increment=0.1, textvariable=self.interval, width=8)),
            ("Automatic action for suspicious", ttk.Combobox(box, textvariable=self.action, values=("queue", "allow", "block"), state="readonly", width=8)),
            ("AbuseIPDB key", ttk.Entry(box, textvariable=self.abuse, width=40, show="*")),
        ]
        for i, (text, widget) in enumerate(rows):
            ttk.Label(box, text=text).grid(row=i, column=0, sticky="w", pady=5, padx=(0, 20))
            widget.grid(row=i, column=1, sticky="w", pady=5)
        ttk.Checkbutton(box, text="Treat hosting providers as trusted", variable=self.allow_hosting).grid(row=len(rows), column=0, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(box, text="Use Shodan InternetDB", variable=self.internetdb).grid(row=len(rows) + 1, column=0, columnspan=2, sticky="w", pady=4)
        ttk.Checkbutton(box, text="Pop-up window for decisions in manual mode", variable=self.popup).grid(row=len(rows) + 2, column=0, columnspan=2, sticky="w", pady=4)
        ttk.Button(box, text="Apply", style="Accent.TButton", command=self.apply).grid(row=len(rows) + 3, column=0, sticky="w", pady=14)

    def apply(self):
        try:
            core = self.app.core
            core.suspicious_at = int(self.suspicious.get())
            core.danger_at = int(self.danger.get())
            core.auto_block_limit = int(self.limit.get())
            core.interval = float(self.interval.get())
            core.auto_suspicious_action = self.action.get()
            core.allow_hosting = self.allow_hosting.get()
            core.use_internetdb = self.internetdb.get()
            core.abuse_key = self.abuse.get().strip()
            core.log("Settings applied.", "info")
        except (tk.TclError, ValueError):
            messagebox.showerror("Invalid value", "Check the numeric fields.", parent=self)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("NetDefender")
        self.geometry("1100x680")
        self.minsize(900, 560)
        setup_style(self)
        self.ui_queue = queue.Queue()
        self.core = Core(self.ui_queue)
        self.popup_var = tk.BooleanVar(value=True)
        self.ask_queue = deque()
        self.ask_open = False
        self.root_frame = None
        self.protocol("WM_DELETE_WINDOW", self.quit_app)
        self.after(100, self.poll)
        self.show_login()

    def clear(self):
        if self.root_frame:
            self.root_frame.destroy()
        self.root_frame = ttk.Frame(self)
        self.root_frame.pack(fill="both", expand=True)

    def show_login(self):
        self.clear()
        outer = ttk.Frame(self.root_frame)
        outer.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(outer, text="NetDefender", style="Title.TLabel").grid(row=0, column=0, columnspan=2, pady=(0, 4))
        ttk.Label(outer, text="Connect to your router / gateway via SSH", foreground=LEVEL_COLORS["dim"]).grid(row=1, column=0, columnspan=2, pady=(0, 18))
        self.host_var = tk.StringVar()
        self.port_var = tk.StringVar(value="22")
        self.user_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="manual")
        fields = [("Host", self.host_var, None), ("Port", self.port_var, None), ("Username", self.user_var, None), ("Password", self.pass_var, "*")]
        for i, (label, var, show) in enumerate(fields):
            ttk.Label(outer, text=label).grid(row=i + 2, column=0, sticky="w", pady=5, padx=(0, 14))
            entry = ttk.Entry(outer, textvariable=var, width=32, show=show or "")
            entry.grid(row=i + 2, column=1, pady=5)
            if i == 0:
                entry.focus_set()
        ttk.Label(outer, text="Mode").grid(row=6, column=0, sticky="w", pady=5)
        modes = ttk.Frame(outer)
        modes.grid(row=6, column=1, sticky="w")
        ttk.Radiobutton(modes, text="Manual (asks you)", variable=self.mode_var, value="manual").pack(side="left")
        ttk.Radiobutton(modes, text="Automatic", variable=self.mode_var, value="auto").pack(side="left", padx=10)
        self.login_status = ttk.Label(outer, text="", foreground=LEVEL_COLORS["warn"], wraplength=360)
        self.login_status.grid(row=7, column=0, columnspan=2, pady=(10, 0))
        self.connect_btn = ttk.Button(outer, text="Connect and start", style="Accent.TButton", command=self.do_connect)
        self.connect_btn.grid(row=8, column=0, columnspan=2, pady=16, sticky="ew")
        self.bind("<Return>", lambda e: self.do_connect() if self.connect_btn.winfo_exists() and str(self.connect_btn["state"]) != "disabled" else None)

    def do_connect(self):
        host = self.host_var.get().strip()
        if not host:
            self.login_status.config(text="Enter the SSH host.")
            return
        try:
            int(self.port_var.get().strip() or "22")
        except ValueError:
            self.login_status.config(text="The port must be a number.")
            return
        core = self.core
        core.host = host
        core.port = self.port_var.get().strip() or "22"
        core.user = self.user_var.get().strip()
        core.password = self.pass_var.get()
        core.mode = self.mode_var.get()
        self.connect_btn.config(state="disabled")
        self.login_status.config(text="Connecting...", foreground=LEVEL_COLORS["info"])

        def work():
            try:
                core.connect_ssh()
                self.ui_queue.put(("connected",))
            except Exception as e:
                self.ui_queue.put(("connect_failed", str(e)))

        threading.Thread(target=work, daemon=True).start()

    def show_main(self):
        self.unbind("<Return>")
        self.clear()
        top = ttk.Frame(self.root_frame)
        top.pack(fill="x", padx=10, pady=(10, 4))
        self.status_dot = tk.Canvas(top, width=14, height=14, bg=BG, highlightthickness=0)
        self.status_dot.pack(side="left", padx=(0, 6))
        self.dot = self.status_dot.create_oval(2, 2, 12, 12, fill=LEVEL_COLORS["ok"], outline="")
        self.status_label = ttk.Label(top, text=f"Connected to {self.core.host}:{self.core.port}", font=(UI_FONT, 11, "bold"))
        self.status_label.pack(side="left")
        ttk.Button(top, text="Quit", command=self.quit_app).pack(side="right")
        ttk.Button(top, text="Refresh feeds", command=lambda: self.core.bg(self.core.refresh_intel)).pack(side="right", padx=6)
        self.pause_btn = ttk.Button(top, text="Pause", command=self.toggle_pause)
        self.pause_btn.pack(side="right")
        self.mode_btn = ttk.Button(top, text="", style="Accent.TButton", command=self.toggle_mode)
        self.mode_btn.pack(side="right", padx=6)

        stats = ttk.Frame(self.root_frame)
        stats.pack(fill="x", padx=10, pady=4)
        self.stat_conn = ttk.Label(stats, text="Connections: 0", style="Stat.TLabel")
        self.stat_seen = ttk.Label(stats, text="Seen: 0", style="Stat.TLabel")
        self.stat_pending = ttk.Label(stats, text="Pending: 0", style="Stat.TLabel")
        self.stat_blocked = ttk.Label(stats, text="Blocked: 0", style="Stat.TLabel")
        self.stat_intel = ttk.Label(stats, text="Feeds: loading", style="Stat.TLabel")
        for w in (self.stat_conn, self.stat_seen, self.stat_pending, self.stat_blocked, self.stat_intel):
            w.pack(side="left", padx=(0, 6))

        self.nb = ttk.Notebook(self.root_frame)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(4, 10))

        log_frame = ttk.Frame(self.nb)
        self.log_text = tk.Text(log_frame, bg=PANEL, fg=FG, insertbackground=FG, font=(MONO_FONT, 10), wrap="word", borderwidth=0, state="disabled")
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=8)
        log_scroll.grid(row=0, column=1, sticky="ns", pady=8)
        log_bar = ttk.Frame(log_frame)
        log_bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=8, pady=(0, 8))
        self.autoscroll = tk.BooleanVar(value=True)
        ttk.Checkbutton(log_bar, text="Auto-scroll", variable=self.autoscroll).pack(side="left")
        ttk.Button(log_bar, text="Clear", command=self.clear_log).pack(side="right")
        log_frame.grid_rowconfigure(0, weight=1)
        log_frame.grid_columnconfigure(0, weight=1)
        for level, color in LEVEL_COLORS.items():
            self.log_text.tag_configure(level, foreground=color)

        self.pending_tab = PendingTab(self.nb, self)
        self.white_tab = ListTab(self.nb, self, self.core.whitelist, "white")
        self.black_tab = ListTab(self.nb, self, self.core.blacklist, "black")
        self.settings_tab = SettingsTab(self.nb, self)
        self.nb.add(log_frame, text="Live log")
        self.nb.add(self.pending_tab, text="Pending (0)")
        self.nb.add(self.white_tab, text="Whitelist")
        self.nb.add(self.black_tab, text="Blacklist")
        self.nb.add(self.settings_tab, text="Settings")
        self.update_mode()
        self.update_stats()
        self.core.start()

    def toggle_pause(self):
        self.core.paused = not self.core.paused
        self.pause_btn.config(text="Resume" if self.core.paused else "Pause")
        color = LEVEL_COLORS["warn"] if self.core.paused else LEVEL_COLORS["ok"]
        self.status_dot.itemconfig(self.dot, fill=color)
        self.core.log("Monitoring paused." if self.core.paused else "Monitoring resumed.", "info")

    def toggle_mode(self):
        self.core.mode = "auto" if self.core.mode == "manual" else "manual"
        self.update_mode()
        self.core.log(f"Mode changed to {self.core.mode}.", "info")

    def update_mode(self):
        text = "Mode: AUTOMATIC" if self.core.mode == "auto" else "Mode: MANUAL"
        self.mode_btn.config(text=text + "  (click to switch)")

    def update_stats(self, conn=None):
        if conn is not None:
            self.stat_conn.config(text=f"Connections: {conn}")
        core = self.core
        blocked = sum(1 for v in list(core.checked.values()) if v == "blocked")
        self.stat_seen.config(text=f"Seen: {len(core.checked)}")
        self.stat_pending.config(text=f"Pending: {len(core.pending)}")
        self.stat_blocked.config(text=f"Blocked: {blocked}")
        self.nb.tab(self.pending_tab, text=f"Pending ({len(core.pending)})")

    def write_log(self, ts, text, level):
        self.log_text.config(state="normal")
        self.log_text.insert("end", f"[{ts}] {text}\n", level)
        lines = int(self.log_text.index("end-1c").split(".")[0])
        if lines > 3000:
            self.log_text.delete("1.0", "500.0")
        self.log_text.config(state="disabled")
        if self.autoscroll.get():
            self.log_text.see("end")

    def clear_log(self):
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.config(state="disabled")

    def enqueue_ask(self, ip, res):
        if not self.popup_var.get():
            self.core.bg(self.core.resolve, ip, res, "later", "manual")
            return
        self.ask_queue.append((ip, res))
        self.show_next_ask()

    def show_next_ask(self):
        if self.ask_open or not self.ask_queue:
            return
        ip, res = self.ask_queue.popleft()
        self.ask_open = True
        AskDialog(self, ip, res, True, "manual")

    def decide(self, ip, res, action, source, from_queue):
        self.core.bg(self.core.resolve, ip, res, action, source)
        if from_queue:
            self.ask_open = False
            self.after(150, self.show_next_ask)

    def poll(self):
        try:
            while True:
                item = self.ui_queue.get_nowait()
                kind = item[0]
                if kind == "connected":
                    self.show_main()
                elif kind == "connect_failed":
                    self.connect_btn.config(state="normal")
                    self.login_status.config(text=f"Failed to connect via SSH: {item[1]}", foreground=LEVEL_COLORS["danger"])
                elif kind == "log":
                    if hasattr(self, "log_text"):
                        self.write_log(item[1], item[2], item[3])
                elif kind == "stats":
                    self.update_stats(item[1])
                elif kind == "mode":
                    self.update_mode()
                elif kind == "lists":
                    self.white_tab.refresh()
                    self.black_tab.refresh()
                    self.update_stats()
                elif kind == "pending":
                    self.pending_tab.refresh()
                    self.update_stats()
                elif kind == "ask":
                    self.enqueue_ask(item[1], item[2])
                elif kind == "intel":
                    self.stat_intel.config(text=f"Feeds: {item[1]}")
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def quit_app(self):
        self.core.stop()
        self.destroy()
        sys.exit(0)


if __name__ == "__main__":
    App().mainloop()
