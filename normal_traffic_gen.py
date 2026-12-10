#!/usr/bin/env python3
"""
normal_traffic_gen.py v6 - Байгууллагын ажилтны ХЭВИЙН сүлжээний урсгал үүсгэгч (бүрэн хувилбар)
Бакалаврын судалгааны ажил: IDS dataset (Normal class)

Үйлдлүүд:  web (дотоод web.bak) | ext_web (гадаад интернэт) | dns | download | mail (SMTP/IMAP)
           ssh/sftp (Linux сервер) | netdev (ASA, Switch руу SSH, зөвхөн show команд)
           rdp (бусад PC руу) | grafana (Analyzer) | ping (ICMP) | ntp
Хүн шиг: ажилтан бүр өөр зан чанар, burst + завсарлага, цайны цаг, өдөр бүрийн ирэх/тарах цаг өөр.

Ажиллуулах (3 PC дээр ИЖИЛ нэг команд, профайлыг PC-ийн IP-ээс өөрөө таньна):
            python normal_traffic_gen.py --days 4
10 минутын тест (цагийн хуваарьгүй):
            python normal_traffic_gen.py --force --minutes 10
Тохиргоо бүгд CFG доторх default-д бөглөгдсөн. Өөрчлөх бол --config x.json (зөвхөн өөрчлөх түлхүүрүүдийг).
Шаардлага:  Python 3.9+, SSH/SFTP/ASA/Switch-д:  pip install paramiko
"""
import argparse, collections, csv, datetime as dt, http.client, imaplib, json, logging, math, os
import random, shutil, smtplib, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from email.message import EmailMessage
from urllib.parse import urlparse

# ===================== ТОХИРГОО: config.json-д ижил түлхүүрээр дарж бичнэ =====================
CFG = {
    # --- Дотоод вэб ба DNS (DMZ) ---
    "web_host": "web.bak", "web_ip": "192.168.50.2", "web_port": 443,
    "dns_server": "192.168.50.3", "dns_port": 53,
    "dns_names": ["web.bak"],                                  # 192.168.50.3 дээр БАЙГАА нэрс (байхгүй нэр NXDOMAIN өгнө)
    "dns_external": ["google.com", "microsoft.com", "wikipedia.org", "github.com"],   # PC-ийн өөрийн DNS-ээр (системийн resolver) асууна
    "juice_user": "", "juice_pass": "CHANGE_ME",                    # хоосон бол <profile>1@juice-sh.op
    # --- Гадаад вэб (ASA-аар интернэт рүү). "host" эсвэл "host:port" ---
    "external_sites": ["www.wikipedia.org", "www.microsoft.com", "github.com", "www.python.org",
                       "stackoverflow.com", "www.cloudflare.com", "www.mozilla.org", "ubuntu.com",
                       "www.kernel.org", "archive.org", "www.bbc.com", "www.cisco.com",
                       "www.num.edu.mn", "www.ikon.mn", "www.gogo.mn", "news.mn"],
    # --- Mail (Docker). Бэлэн болмогц mail_enabled=true, host-оо бич ---
    "mail_enabled": False, "mail_host": "192.168.50.4", "smtp_port": 587, "imap_port": 993,
    "smtp_starttls": True, "imap_ssl": True,
    "mail_user": "CHANGE_ME", "mail_pass": "CHANGE_ME", "mail_to": "CHANGE_ME",
    # профайл бүрийн хаяг (admin-ийн хаяг байхгүй тул admin дээр mail унтарна; байгаа бол нэмнэ)
    "mail_accounts": {"user":   {"user": "user1@bak",   "pass": "CHANGE_ME", "to": "victim1@bak"},
                      "victim": {"user": "victim1@bak", "pass": "CHANGE_ME", "to": "user1@bak"}},
    # --- SSH/SFTP: Linux сервер(үүд) ---
    "linux_targets": [{"name": "ubuntu-dmz", "host": "192.168.50.10", "port": 22,
                       "user": "dmz", "pass": "CHANGE_ME"}],
    # --- ASA / Switch (зөвхөн ADMIN профайл, зөвхөн show командууд). type: "asa" | "ios" ---
    "net_devices": [
        {"name": "asa", "type": "asa", "host": "192.168.10.1", "port": 22, "user": "admin", "pass": "CHANGE_ME", "enable": "CHANGE_ME"},
        {"name": "switch", "type": "ios", "host": "192.168.10.2", "port": 22, "user": "admin", "pass": "CHANGE_ME", "enable": "CHANGE_ME"}],
    # --- RDP (ADMIN -> бусад PC). mode: "handshake" (Python, X.224+TLS) | "client" (rdp_cmd гаднын програм) ---
    "rdp_targets": [{"name": "user-pc", "host": "192.168.20.102", "port": 3389},
                    {"name": "victim-pc", "host": "192.168.30.101", "port": 3389},
                    {"name": "analyzer", "host": "192.168.10.101", "port": 3389}],
    "rdp_mode": "handshake",
    "rdp_cmd": [],      # жишээ Linux: ["xfreerdp","/v:{host}:{port}","/u:{user}","/p:{pw}","/cert:ignore"]
    "rdp_user": "", "rdp_pass": "",
    # --- Analyzer (Grafana), ping, NTP ---
    "grafana_host": "192.168.10.101", "grafana_port": 3000, "grafana_https": False,
    "ping_enabled": False,   # ASA ICMP reply-г дотогш оруулахгүй (inspect icmp байхгүй) тул default унтраасан
    "ping_targets": ["192.168.50.2", "192.168.50.3", "192.168.50.10"],
    "ntp_server": "",   # жишээ: "pool.ntp.org" эсвэл дотоод NTP; хоосон бол унтраана
}
# --profile auto-д хэрэглэнэ: PC-ийн IP -> профайл (PCAP-аар баталгаажсан: 10.10=Admin, 20.102=User, 30.101=Victim)
CFG["profile_by_subnet"] = {"192.168.10.10": "admin", "192.168.20.102": "user", "192.168.30.101": "victim"}
SEEDS = {"user": 41, "admin": 42, "victim": 43}      # --seed өгөөгүй бол профайл бүр тогтмол, өөр seed авна
INTENSITY = [(0, 10, 1.0), (10, 12, 0.9), (12, 15, 0.8), (15, 24, 0.6)]   # (цагаас, цаг хүртэл, эрчим)
PROFILES = {   # үйлдлийн суурь жин; ажилтан бүр хувийн хэмжигдэхүүнээр үржүүлнэ
    "user":   {"web": 24, "ext_web": 38, "dns": 12, "download": 6, "mail": 12, "ssh": 2, "sftp": 2, "ping": 3, "ntp": 1},
    "admin":  {"web": 8, "ext_web": 18, "dns": 8, "download": 3, "mail": 8, "ssh": 15, "sftp": 8,
               "netdev": 15, "rdp": 10, "grafana": 6, "ping": 5, "ntp": 1},
    "victim": {"web": 22, "ext_web": 34, "dns": 12, "download": 8, "mail": 10, "ssh": 2, "sftp": 3, "ping": 3, "ntp": 1},
}
PROFILE_META = {  # workers | burst=(мин,макс үйлдэл) | think=медиан сек | brk=медиан завсарлага сек | long_p/long=уулзалт
    "user":   dict(workers=3, burst=(4, 9), think=12, brk=90,  long_p=0.06, long=(15, 40)),
    "admin":  dict(workers=2, burst=(2, 5), think=20, brk=150, long_p=0.05, long=(20, 50)),
    "victim": dict(workers=2, burst=(3, 7), think=15, brk=120, long_p=0.06, long=(15, 40)),
}
FOLLOW = {"web": ["web", "download", "dns"], "download": ["web"], "dns": ["web", "ext_web"],
          "ext_web": ["ext_web", "web", "dns"], "ssh": ["ssh", "sftp"], "sftp": ["ssh", "web"],
          "mail": ["web", "mail", "ext_web"], "netdev": ["netdev", "ssh"], "rdp": ["rdp", "web", "grafana"],
          "grafana": ["grafana", "web", "ssh"], "ping": ["ssh", "web", "rdp"], "ntp": ["web"]}
NET_CMDS = {
    "asa": ["show version", "show interface ip brief", "show nameif", "show xlate count",
            "show conn count", "show clock", "show route"],
    "ios": ["show version", "show ip interface brief", "show vlan brief", "show interfaces status",
            "show mac address-table", "show clock", "show cdp neighbors"]}
NET_PAGER = {"asa": "terminal pager 0", "ios": "terminal length 0"}
# ==============================================================================================

SRC_IP, PROFILE, SPEED = "unknown", "user", 1.0
LINUX, NETDEV, RDP, PING = [], [], [], []
stop = threading.Event()
csv_lock = threading.Lock()
stats = collections.Counter()
CURRENT = {}                       # ажилтан -> одоо хийж буй үйлдэл (зогсоход гацсан эсэхийг харахад)
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
UA = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0 Safari/537.36",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/124.0 Chrome/124.0 Safari/537.36"]
ASSETS = ["/assets/i18n/en.json", "/rest/admin/application-configuration", "/rest/languages",
          "/api/Quantitys/", "/assets/public/images/products/apple_juice.jpg",
          "/assets/public/images/products/banana_juice.jpg", "/assets/public/images/products/orange_juice.jpg"]
BROWSER_HDR = {"Accept-Language": "en-US,en;q=0.9", "Accept-Encoding": "gzip, deflate",
               "Upgrade-Insecure-Requests": "1", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
               "Sec-Fetch-Site": "none", "Sec-Fetch-User": "?1"}
PRODUCT_IDS = [i for i in range(1, 36) if i != 10]
WORDS = ["apple", "juice", "banana", "lemon", "orange", "carrot", "melon", "eggfruit"]
_juice_registered = threading.Event()


def nap(sec):
    stop.wait(max(sec, 0) / SPEED)


def lognorm(r, median, sigma, lo, hi):
    return min(max(r.lognormvariate(math.log(median), sigma), lo), hi)


def my_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((CFG["dns_server"], CFG["dns_port"])); return s.getsockname()[0]
    except Exception:
        return "unknown"
    finally:
        s.close()


def intensity(now):
    h = now.hour + now.minute / 60
    for a, b, w in INTENSITY:
        if a <= h < b: return w
    return 0.6


def write_row(path, row):
    with csv_lock, open(path, "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(row)


def hostport(site, default):
    h, _, pt = site.partition(":")
    return h, int(pt) if pt else default


# ----------------------------- Ажилтны зан чанар -----------------------------
class Persona:
    def __init__(self, wid, profile_name, rnd, avail):
        self.wid, self.rnd, self.profile = wid, rnd, profile_name
        self.m = PROFILE_META[profile_name]
        self.speed = rnd.lognormvariate(0, 0.25)
        self.burst_mean = rnd.uniform(*self.m["burst"])
        self.brk_scale = rnd.uniform(0.7, 1.5)
        self.pref = {a: rnd.uniform(0.6, 1.6) for a in avail}
        self.ua = rnd.choice(UA)
        self.dns_until = 0.0
        self.plan_date, self.plan, self.greeted, self.burst_no = None, None, None, 0

    def plan_for(self, date):
        if self.plan_date != date:
            r = self.rnd
            arrive = 9 * 60 + r.uniform(-5, 25)
            lunch_s = 12 * 60 + r.uniform(-8, 30)
            lunch_e = min(lunch_s + r.uniform(35, 65), 13 * 60 + 25)
            leave = 17 * 60 + r.uniform(-25, 10)
            self.plan, self.plan_date, self.burst_no = (arrive, lunch_s, lunch_e, leave), date, 0
        return self.plan

    def state(self, now):
        a, ls, le, lv = self.plan_for(now.date())
        m = now.hour * 60 + now.minute + now.second / 60
        if m < a or m >= lv: return "off"
        if ls <= m < le: return "lunch"
        return "work"

    def think(self):
        return lognorm(self.rnd, self.m["think"] * self.speed, 0.8, 2, 180)

    def read_time(self):
        return lognorm(self.rnd, 8 * self.speed, 0.9, 1, 90)

    def break_len(self, w):
        if self.rnd.random() < self.m["long_p"]:
            return self.rnd.uniform(*self.m["long"]) * 60
        return lognorm(self.rnd, self.m["brk"] * self.brk_scale, 0.9, 15, 1200) / w

    def next_act(self, last, avail):
        r = self.rnd
        if last and r.random() < 0.5:
            opts = [a for a in FOLLOW[last] if a in avail]
            if opts: return r.choice(opts)
        names = list(avail)
        return r.choices(names, [avail[a] * self.pref.get(a, 1) for a in names])[0]


# ----------------------------- Үйлдлүүд: ev(dst, port, proto, status, nbytes) -----------------------------
def https_conn():
    return http.client.HTTPSConnection(CFG["web_ip"], CFG["web_port"], context=CTX, timeout=15)


def http_get(conn, path, headers):
    for attempt in (1, 2):
        try:
            conn.request("GET", path, headers=headers)
            r = conn.getresponse(); body = r.read()
            return r.status, len(body)
        except (http.client.RemoteDisconnected, http.client.CannotSendRequest, BrokenPipeError, ConnectionResetError):
            conn.close()                      # хөтөч шиг: тасарсан keep-alive-г шинээр нээгээд дахин оролдоно
            if attempt == 2: raise


def juice_login(conn, h):
    hj = {**h, "Content-Type": "application/json"}
    body = json.dumps({"email": CFG["juice_user"], "password": CFG["juice_pass"]})
    conn.request("POST", "/rest/user/login", body, hj)
    r = conn.getresponse(); data = r.read()
    if r.status == 401 and not _juice_registered.is_set():
        _juice_registered.set()
        reg = json.dumps({"email": CFG["juice_user"], "password": CFG["juice_pass"],
                          "passwordRepeat": CFG["juice_pass"],
                          "securityQuestion": {"id": 1}, "securityAnswer": "normal"})
        conn.request("POST", "/api/Users", reg, hj)
        r2 = conn.getresponse(); r2.read()
        conn.request("POST", "/rest/user/login", body, hj)
        r = conn.getresponse(); data = r.read()
    return r.status, len(data)


def dns_query(name, qtype=1):
    q = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (CFG["dns_server"], CFG["dns_port"])); data, _ = s.recvfrom(512)
        return data[3] & 0x0F, len(data)
    finally:
        s.close()


def do_dns(ev, name, qtype=1):
    try:
        rc, nb = dns_query(name, qtype); st = "rcode=%d" % rc
    except Exception:
        nb, st = 0, "timeout"
    ev(CFG["dns_server"], CFG["dns_port"], "UDP/DNS", st, nb, name)


def do_sysdns(ev, name):
    """Гадаад нэрийг PC-ийн өөрийн DNS-ээр (системийн resolver) асууна: бодит хэрэглэгч шиг."""
    try:
        socket.getaddrinfo(name, 443); st = "ok"
    except socket.gaierror:
        st = "nxdomain"
    ev("system-dns", 53, "UDP/DNS-sys", st, 0, name)


def ensure_dns(ev, p):
    if time.time() > p.dns_until:
        do_dns(ev, CFG["web_host"])
        p.dns_until = time.time() + p.rnd.uniform(60, 300) / SPEED


def act_web(ev, p):
    r = p.rnd; h = {**BROWSER_HDR, "User-Agent": p.ua, "Accept": "*/*", "Host": CFG["web_host"]}
    ensure_dns(ev, p)
    conn = https_conn()
    try:
        for _ in range(r.randint(2, 6)):
            path = r.choice(["/", "/rest/products/search?q=" + r.choice(WORDS),
                             "/api/Products/%d" % r.choice(PRODUCT_IDS), "/rest/products/%d/reviews" % r.choice(PRODUCT_IDS)])
            st, total = http_get(conn, path, h)
            for a in r.sample(ASSETS, r.randint(1, 4)):
                nap(r.uniform(0.03, 0.4)); _, n2 = http_get(conn, a, h); total += n2
            ev(CFG["web_ip"], CFG["web_port"], "TCP/HTTPS", st, total, path)
            nap(p.read_time())
        if CFG["juice_pass"] not in ("", "CHANGE_ME") and r.random() < 0.12:
            st, n = juice_login(conn, h)
            ev(CFG["web_ip"], CFG["web_port"], "TCP/HTTPS", st, n, "login")
    finally:
        conn.close()


def act_download(ev, p):
    ensure_dns(ev, p)
    conn = https_conn()
    try:
        path = p.rnd.choice(["/ftp/legal.md", "/ftp/acquisitions.md"])
        st, n = http_get(conn, path, {**BROWSER_HDR, "User-Agent": p.ua, "Host": CFG["web_host"]})
    finally:
        conn.close()
    ev(CFG["web_ip"], CFG["web_port"], "TCP/HTTPS-download", st, n, path)


def fetch_site(site, ua, r):
    """Гадаад сайт руу HTTPS GET (системийн DNS resolver ашиглана, redirect дагана). -> (peer_ip, status, bytes)"""
    host, path, total, status, peer, redirects = site, "/", 0, 0, "-", 0
    while True:
        h, port = hostport(host, 443)
        conn = http.client.HTTPSConnection(h, port, context=CTX, timeout=12)
        loc = None
        try:
            conn.request("GET", path, headers={**BROWSER_HDR, "User-Agent": ua,
                                               "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
            resp = conn.getresponse(); data = resp.read(500000); total += len(data)
            status, loc = resp.status, resp.getheader("Location")
            try: peer = conn.sock.getpeername()[0]
            except Exception: pass
            if status == 200 and resp.isclosed() and r.random() < 0.6:
                conn.request("GET", "/favicon.ico", headers={"User-Agent": ua})
                total += len(conn.getresponse().read(100000))
        finally:
            conn.close()
        if status in (301, 302, 303, 307, 308) and loc and redirects < 2:
            u = urlparse(loc)
            if u.scheme in ("https", "") and (u.netloc or loc.startswith("/")):
                host = u.netloc or host
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                redirects += 1; continue
        return peer, status, total


def act_ext_web(ev, p):
    r = p.rnd
    for _ in range(r.randint(1, 3)):
        site = r.choice(CFG["external_sites"])
        try:
            peer, st, n = fetch_site(site, p.ua, r)
            ev(peer if peer != "-" else site, hostport(site, 443)[1], "TCP/HTTPS-ext", st, n, site)
        except Exception as e:
            ev(site, hostport(site, 443)[1], "TCP/HTTPS-ext", "err:" + type(e).__name__, 0, site)
        nap(p.read_time())


def act_dns(ev, p):
    for _ in range(p.rnd.randint(1, 3)):
        if CFG["dns_external"] and (not CFG["dns_names"] or p.rnd.random() < 0.5):
            do_sysdns(ev, p.rnd.choice(CFG["dns_external"]))
        else:
            do_dns(ev, p.rnd.choice(CFG["dns_names"]), p.rnd.choice([1, 1, 1, 28]))
        nap(p.rnd.uniform(0.2, 3))


_LEGACY = {"done": False}


def enable_legacy_kex():
    """Хуучин Cisco (ASA, IOS) зөвхөн diffie-hellman-group1-sha1 + ssh-rsa + CBC санал болгодог. Орчин үеийн paramiko
    үүнийг default-аар унтрааж ("no acceptable kex algorithm") тул нэг удаа class түвшинд буцааж нэмнэ."""
    if _LEGACY["done"]: return
    _LEGACY["done"] = True
    try:
        import paramiko
        T = paramiko.Transport
        name = "diffie-hellman-group1-sha1"
        if name not in T._kex_info:
            from paramiko.kex_group1 import KexGroup1
            T._kex_info[name] = KexGroup1
        if name not in T._preferred_kex: T._preferred_kex = tuple(T._preferred_kex) + (name,)
        if "ssh-rsa" not in T._preferred_keys and "ssh-rsa" in getattr(T, "_key_info", {"ssh-rsa": 1}):
            T._preferred_keys = tuple(T._preferred_keys) + ("ssh-rsa",)
        for c in ("aes128-cbc", "aes256-cbc", "3des-cbc"):
            if c in T._cipher_info and c not in T._preferred_ciphers: T._preferred_ciphers = tuple(T._preferred_ciphers) + (c,)
        logging.info("хуучин Cisco SSH алгоритм (dh-group1-sha1, ssh-rsa, CBC) идэвхжлээ")
    except Exception as e:
        logging.warning("хуучин SSH алгоритмыг нэмж чадсангүй (%s: %s). ASA/Switch дээр dh-group14 идэвхжүүлнэ үү", type(e).__name__, e)


def open_transport(host, port, user, pw):
    """Нэвтэрнэ: эхлээд password, амжилтгүй бол keyboard-interactive (Ubuntu/PAM-д ихэвчлэн энэ)."""
    import paramiko
    enable_legacy_kex()
    t = paramiko.Transport((host, port))
    t.start_client(timeout=10)
    try:
        t.auth_password(user, pw)
    except paramiko.BadAuthenticationType as e:
        if "keyboard-interactive" in e.allowed_types:
            t.auth_interactive(user, lambda title, ins, prompts: [pw] * len(prompts))
        else:
            raise
    except paramiko.AuthenticationException as e:
        try:                               # зарим сервер password-ийг татгалзаад interactive-ээр хүлээн авдаг
            t.auth_interactive(user, lambda title, ins, prompts: [pw] * len(prompts))
        except Exception:
            t.close()
            raise paramiko.AuthenticationException("нэвтрэлт амжилтгүй %s@%s (нэр/нууц үг буруу эсвэл серверт хориотой)" % (user, host))
    if not t.is_authenticated():
        t.close(); raise paramiko.AuthenticationException("нэвтрэлт амжилтгүй %s@%s" % (user, host))
    return t


def chan_exec(t, cmd):
    ch = t.open_session(timeout=10); ch.settimeout(15); ch.exec_command(cmd)
    out = b""
    while True:
        d = ch.recv(65535)
        if not d: break
        out += d
    ch.close(); return len(out)


def act_ssh(ev, p):
    r = p.rnd; t = r.choice(LINUX)
    cmds = ["uptime", "df -h", "free -m", "ls -la ~", "whoami", "date", "ps aux | head", "ls /var/log", "docker ps"]
    n = r.randint(3, 8) if p.profile == "admin" else r.randint(1, 3)
    seq = r.sample(cmds, min(n, len(cmds)))
    if r.random() < 0.3:
        seq.insert(r.randrange(len(seq) + 1), r.choice(["ls /var/lgo", "dokcer ps", "df -hh"]))
    try:
        tr = open_transport(t["host"], t.get("port", 22), t["user"], t["pass"])
    except Exception as e:
        raise RuntimeError("%s %s -> %s: %s" % (t.get("name", "linux"), t["host"], type(e).__name__, e))
    total = 0
    try:
        for cmd in seq:
            nap(lognorm(r, 6 * p.speed, 0.9, 1, 60))
            total += chan_exec(tr, cmd)
    finally:
        tr.close()
    ev(t["host"], t.get("port", 22), "TCP/SSH", "ok", total, "; ".join(seq))


def act_sftp(ev, p):
    import paramiko
    r = p.rnd; t = r.choice(LINUX)
    size = r.choice([10, 50, 200, 1000]) * 1024
    name = "normal_%d_%d.bin" % (int(time.time()), r.randint(100, 999))
    tmp = tempfile.mkdtemp(prefix="ntg_"); local = os.path.join(tmp, name)
    with open(local, "wb") as f: f.write(os.urandom(size))
    tr = open_transport(t["host"], t.get("port", 22), t["user"], t["pass"])
    try:
        sf = paramiko.SFTPClient.from_transport(tr)
        sf.put(local, name); nap(r.uniform(1, 6))
        if r.random() < 0.7: sf.get(name, local + ".dl")
        sf.remove(name)
    finally:
        tr.close()
        for x in (local, local + ".dl"):
            if os.path.exists(x): os.remove(x)
        os.rmdir(tmp)
    ev(t["host"], t.get("port", 22), "TCP/SFTP", "ok", size, "%s %dKB" % (name, size // 1024))


def shell_read(sh, wait=1.0):
    nap(wait); out = b""
    for _ in range(200):                  # хэзээ ч мөнхөд гацахгүй
        if not sh.recv_ready(): break
        d = sh.recv(65535)
        if not d: break
        out += d
    return out


def act_netdev(ev, p):
    """ASA / Switch руу SSH: зөвхөн унших (show) командууд."""
    r = p.rnd; d = r.choice(NETDEV); typ = d.get("type", "ios")
    try:
        tr = open_transport(d["host"], d.get("port", 22), d["user"], d["pass"])
    except Exception as e:
        raise RuntimeError("%s %s:%s -> %s: %s" % (d.get("name", typ), d["host"], d.get("port", 22), type(e).__name__, e))
    total = 0; used = []
    try:
        sh = tr.open_session(timeout=10); sh.get_pty(); sh.invoke_shell(); total += len(shell_read(sh, 1.0))
        if d.get("enable"):
            sh.send("enable\n"); total += len(shell_read(sh, 0.5))
            sh.send(d["enable"] + "\n"); total += len(shell_read(sh, 0.5))
        sh.send(NET_PAGER[typ] + "\n"); total += len(shell_read(sh, 0.5))
        for cmd in r.sample(NET_CMDS[typ], r.randint(2, 5)):
            nap(lognorm(r, 8 * p.speed, 0.8, 2, 60))
            sh.send(cmd + "\n"); used.append(cmd); total += len(shell_read(sh, 1.0))
        sh.send("exit\n")
    finally:
        tr.close()
    ev(d["host"], d.get("port", 22), "TCP/SSH-netdev", "ok", total, "%s: %s" % (d.get("name", typ), "; ".join(used)))


def ssh_diag():
    """Нэг командаар SSH холболт бүрийг (Ubuntu, ASA, Switch) дэлгэрэнгүй шалгана: python normal_traffic_gen.py --ssh-test"""
    import traceback
    logging.getLogger("paramiko").setLevel(logging.DEBUG)       # kex/cipher зөвшилцлийн мөрүүдийг харуулна
    for kind, lst in (("linux", LINUX), ("netdev", NETDEV)):
        for d in lst:
            print("\n==== %s %s %s:%s ====" % (kind, d.get("name"), d["host"], d.get("port", 22)))
            try:
                t = open_transport(d["host"], d.get("port", 22), d["user"], d["pass"])
                print(">>> НЭВТРЭЛТ АМЖИЛТТАЙ. Сервер:", getattr(t, "remote_version", "?")); t.close()
            except Exception:
                print(">>> АЛДАА:"); traceback.print_exc()
    if not (LINUX or NETDEV): print("шалгах SSH төхөөрөмж алга (paramiko суулгаагүй эсвэл host/user/pass тохируулаагүй)")


def rdp_handshake(host, port):
    """Жинхэнэ RDP эхлэл: X.224 Connection Request (TLS/NLA хүссэн) -> хариу -> TLS handshake."""
    req = bytes.fromhex("03000013" "0ee0" "00000000" "00" "0100080003000000")   # TPKT + X.224 CR + RDP_NEG_REQ(TLS|NLA)
    s = socket.create_connection((host, port), timeout=8)
    try:
        s.sendall(req); resp = s.recv(64)
        if len(resp) < 11 or resp[0] != 3: raise ConnectionError("RDP хариу буруу")
        tls = CTX.wrap_socket(s, server_hostname=None)
        tls.close(); return len(req) + len(resp)
    except Exception:
        s.close(); raise


def act_rdp(ev, p):
    r = p.rnd; t = r.choice(RDP); port = t.get("port", 3389)
    if CFG["rdp_mode"] == "client" and CFG["rdp_cmd"]:
        cmd = [x.format(host=t["host"], port=port, user=CFG["rdp_user"], pw=CFG["rdp_pass"]) for x in CFG["rdp_cmd"]]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            nap(lognorm(r, 240, 0.8, 30, 1800))                 # RDP session ~4 минут (медиан)
        finally:
            proc.terminate()
        ev(t["host"], port, "TCP/RDP", "ok", 0, t.get("name", ""))
    else:
        n = rdp_handshake(t["host"], port); nap(r.uniform(0.5, 3))
        ev(t["host"], port, "TCP/RDP-handshake", "ok", n, t.get("name", ""))


def act_grafana(ev, p):
    r = p.rnd
    cls = http.client.HTTPSConnection if CFG["grafana_https"] else http.client.HTTPConnection
    kw = {"context": CTX} if CFG["grafana_https"] else {}
    conn = cls(CFG["grafana_host"], CFG["grafana_port"], timeout=10, **kw)
    total, st = 0, 0
    try:
        for path in ["/login"] + r.sample(["/api/health", "/api/frontend/settings", "/api/search?query=", "/api/user"], r.randint(1, 3)):
            st, n = http_get(conn, path, {"User-Agent": p.ua}); total += n; nap(r.uniform(0.5, 4))
    finally:
        conn.close()
    ev(CFG["grafana_host"], CFG["grafana_port"], "TCP/HTTP-grafana", st, total, "grafana")


def act_ping(ev, p):
    tgt = p.rnd.choice(PING)
    cmd = ["ping", "-n", "3", "-w", "1000", tgt] if sys.platform.startswith("win") else ["ping", "-c", "3", "-W", "1", tgt]
    rc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode
    ev(tgt, 0, "ICMP", "ok" if rc == 0 else "loss", 0, "ping")


def act_ntp(ev, p):
    h, port = hostport(CFG["ntp_server"], 123)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(b"\x1b" + 47 * b"\0", (h, port))
        try: data, addr = s.recvfrom(256); st, n = "ok", len(data)
        except socket.timeout: st, n = "timeout", 0
    finally:
        s.close()
    ev(h, port, "UDP/NTP", st, n, "ntp")


def act_mail(ev, p):
    r = p.rnd
    if r.random() < 0.5:
        m = EmailMessage(); m["From"] = CFG["mail_user"]; m["To"] = CFG["mail_to"]
        m["Subject"] = r.choice(["Хурлын товлол", "Тайлан", "Асуулт", "Мэдээлэл"]) + " #%d" % r.randint(1, 999)
        m.set_content("Сайн байна уу. " + "Энэ бол хэвийн мэдээ. " * r.randint(2, 30))
        with smtplib.SMTP(CFG["mail_host"], CFG["smtp_port"], timeout=15) as s:
            if CFG["smtp_starttls"]: s.starttls(context=CTX)
            if CFG["mail_pass"] not in ("", "CHANGE_ME") and CFG["smtp_starttls"]:
                s.login(CFG["mail_user"], CFG["mail_pass"])
            s.send_message(m)
        ev(CFG["mail_host"], CFG["smtp_port"], "TCP/SMTP", "sent", len(m.as_bytes()), m["Subject"])
    else:
        i = (imaplib.IMAP4_SSL(CFG["mail_host"], CFG["imap_port"], ssl_context=CTX, timeout=15) if CFG["imap_ssl"]
             else imaplib.IMAP4(CFG["mail_host"], CFG["imap_port"], timeout=15))
        try:
            i.login(CFG["mail_user"], CFG["mail_pass"]); i.select("INBOX")
            _, d = i.search(None, "ALL"); ids = d[0].split()
            if ids: i.fetch(ids[-1], "(RFC822)")
        finally:
            try: i.logout()
            except Exception: pass
        ev(CFG["mail_host"], CFG["imap_port"], "TCP/IMAP", "ok", 0, "imap fetch")


ACTS = {"web": act_web, "ext_web": act_ext_web, "dns": act_dns, "download": act_download, "mail": act_mail,
        "ssh": act_ssh, "sftp": act_sftp, "netdev": act_netdev, "rdp": act_rdp,
        "grafana": act_grafana, "ping": act_ping, "ntp": act_ntp}


def run_action(p, act, events_path):
    last = [dt.datetime.now()]
    CURRENT[p.wid] = act

    def ev(dst, port, proto, status, nbytes, detail=""):
        end = dt.datetime.now()
        write_row(events_path, [last[0].isoformat(timespec="milliseconds"), end.isoformat(timespec="milliseconds"),
                                SRC_IP, PROFILE, "w%d" % p.wid, p.burst_no, act, dst, port, proto, status, nbytes, str(detail)[:200], "normal"])
        stats[act + (":fail" if str(status).startswith(("err", "timeout", "loss")) else ":ok")] += 1
        last[0] = end
    try:
        ACTS[act](ev, p)
    except Exception as e:
        ev("-", 0, "-", "err:" + type(e).__name__, 0, "%s: %s" % (type(e).__name__, e))
        logging.warning("w%d %s: %s: %s", p.wid, act, type(e).__name__, e)


# ----------------------------- Ажилтан (worker) -----------------------------
def worker(wid, args, events_path, avail):
    seed = (args.seed if args.seed is not None else int(time.time())) * 100 + wid
    p = Persona(wid, args.profile, random.Random(seed), avail)
    logging.info("w%d persona: speed=%.2f burst_mean=%.1f break_scale=%.2f дуртай=%s", wid, p.speed,
                 p.burst_mean, p.brk_scale, max(p.pref, key=lambda a: p.pref[a] * avail[a]))
    nap(p.rnd.uniform(0, 30))
    while not stop.is_set():
        now = dt.datetime.now()
        if args.force: st = "work"
        elif args.weekdays_only and now.weekday() >= 5: stop.wait(300); continue
        else: st = p.state(now)
        if st == "off":
            stop.wait(30); continue
        if st == "lunch":
            nap(p.rnd.uniform(120, 360))
            quick = [a for a in ("ext_web", "web", "dns") if a in avail]
            if quick and p.rnd.random() < 0.12 and not stop.is_set():
                p.burst_no += 1; run_action(p, p.rnd.choice(quick), events_path)
            continue
        w = 1.0 if args.force else intensity(now)
        if p.greeted != now.date():
            p.greeted = now.date(); p.burst_no += 1
            for a in ("mail", "web"):
                if a in avail and not stop.is_set():
                    run_action(p, a, events_path); nap(p.think())
        p.burst_no += 1
        last = None
        for _ in range(1 + int(p.rnd.expovariate(1 / p.burst_mean))):
            if stop.is_set() or (not args.force and p.state(dt.datetime.now()) != "work"): break
            act = p.next_act(last, avail)
            run_action(p, act, events_path)
            last = act
            nap(p.think())
        nap(p.break_len(w))


def setup_targets(profile):
    """Тохируулаагүй/боломжгүй үйлдлийг унтрааж, шалтгааныг нь хэлнэ."""
    global LINUX, NETDEV, RDP, PING
    avail, off = dict(PROFILES[profile]), {}
    ok = lambda t, keys: all(t.get(k) and "CHANGE_ME" not in str(t[k]) for k in keys)
    try:
        import paramiko  # noqa
        ssh_ok = True
    except ImportError:
        ssh_ok = False
    LINUX = [t for t in CFG["linux_targets"] if ok(t, ("host", "user", "pass"))]
    NETDEV = [t for t in CFG["net_devices"] if ok(t, ("host", "user", "pass")) and t.get("type", "ios") in NET_CMDS]
    RDP = [t for t in CFG["rdp_targets"] if ok(t, ("host",)) and t["host"] != SRC_IP]
    PING = [h for h in CFG["ping_targets"] if h and h != SRC_IP]
    if not ssh_ok:
        for a in ("ssh", "sftp", "netdev"): off[a] = "paramiko суулгаагүй (pip install paramiko)"
    if not LINUX:
        for a in ("ssh", "sftp"): off.setdefault(a, "linux_targets тохируулаагүй (host/user/pass)")
    if not NETDEV: off.setdefault("netdev", "net_devices тохируулаагүй (ASA/Switch host/user/pass)")
    if not RDP: off["rdp"] = "rdp_targets хоосон"
    elif CFG["rdp_mode"] == "client" and not CFG["rdp_cmd"]: off["rdp"] = "rdp_mode=client боловч rdp_cmd хоосон"
    if not (CFG["mail_enabled"] and ok(CFG, ("mail_host", "mail_user", "mail_pass", "mail_to"))):
        off["mail"] = "mail_enabled=false эсвэл mail_* тохируулаагүй"
    if not CFG["ntp_server"]: off["ntp"] = "ntp_server хоосон"
    if not CFG["ping_enabled"]: off["ping"] = "ping_enabled=false (ASA дээр inspect icmp тохируулсны дараа true болго)"
    elif not PING or shutil.which("ping") is None: off["ping"] = "ping_targets хоосон эсвэл ping команд байхгүй"
    if not CFG["grafana_host"] or CFG["grafana_host"] == SRC_IP: off["grafana"] = "grafana_host хоосон"
    if not CFG["external_sites"]: off["ext_web"] = "external_sites хоосон"
    for a, why in off.items():
        if a in avail:
            logging.warning("'%s' үйлдэл унтарсан: %s", a, why); avail.pop(a)
    return avail


def main():
    global SRC_IP, PROFILE, SPEED
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=list(PROFILES) + ["auto"], default="auto",
                    help="auto: PC-ийн IP-ийн дэд сүлжээгээр сонгоно (10.x=admin, 20.x=user, 30.x=victim)")
    ap.add_argument("--days", type=float, default=4, help="нийт календарь хоног (шөнө, амралт оролцоно)")
    ap.add_argument("--minutes", type=float, help="тест: хэдэн минут ажиллах")
    ap.add_argument("--force", action="store_true", help="цагийн хуваарийг үл хамаарна (тест)")
    ap.add_argument("--weekdays-only", action="store_true")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--workers", type=int, default=None, help="default: профайлаас")
    ap.add_argument("--config", help="CFG-ийг дарж бичих JSON файл")
    ap.add_argument("--speed", type=float, default=1.0, help="тест: бүх хүлээлтийг N дахин хурдасгана")
    ap.add_argument("--ssh-test", action="store_true", help="оношлогоо: Ubuntu, ASA, Switch руу SSH-ийг дэлгэрэнгүй шалгаад гарна")
    ap.add_argument("--only", help="тест: зөвхөн заасан үйлдлүүд (таслалаар), ж: --only netdev,grafana,rdp")
    ap.add_argument("--write-config", action="store_true", help="config.json загвар үүсгээд гарна")
    args = ap.parse_args()
    if args.write_config:
        if os.path.exists("config.json"): sys.exit("config.json аль хэдийн байна, дарж бичихгүй.")
        with open("config.json", "w", encoding="utf-8") as f: json.dump(CFG, f, ensure_ascii=False, indent=2)
        sys.exit("config.json үүслээ. CHANGE_ME гэсэн талбаруудыг бөглөнө үү.")
    cfg_over = {}
    if args.config:
        with open(args.config, encoding="utf-8") as f: cfg_over = json.load(f)
        CFG.update(cfg_over)
    SPEED = max(args.speed, 0.01)
    SRC_IP = my_ip()
    by_net = next((v for k, v in CFG["profile_by_subnet"].items() if SRC_IP.startswith(k)), None)
    explicit = args.profile != "auto"
    if not explicit:
        if not by_net: sys.exit("IP %s-ийн профайлыг таньсангүй: --profile user|admin|victim өг" % SRC_IP)
        args.profile = by_net
    PROFILE = args.profile
    if args.workers is None: args.workers = PROFILE_META[args.profile]["workers"]
    if args.seed is None: args.seed = SEEDS[args.profile]
    acct = CFG["mail_accounts"].get(args.profile)
    if acct and "mail_user" not in cfg_over:
        CFG.update(mail_user=acct["user"], mail_pass=acct["pass"], mail_to=acct["to"], mail_enabled=True)
    if not CFG["juice_user"]: CFG["juice_user"] = "%s1@juice-sh.op" % args.profile
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        handlers=[logging.FileHandler("gen_%s.log" % args.profile, encoding="utf-8"),
                                  logging.StreamHandler()])
    logging.getLogger("paramiko").setLevel(logging.WARNING)
    if explicit and by_net and by_net != args.profile:
        logging.warning("АНХААР: энэ PC (%s) нь '%s' дэд сүлжээнд боловч --profile %s сонгосон байна",
                        SRC_IP, by_net, args.profile)
    avail = setup_targets(args.profile)
    if args.ssh_test:
        ssh_diag(); return
    if args.only:
        keep = {x.strip() for x in args.only.split(",")}
        avail = {k: v for k, v in avail.items() if k in keep}
        if not avail: sys.exit("--only %s: идэвхтэй үйлдэл олдсонгүй (дээрх 'унтарсан' мөрийг хар)" % args.only)
    events = "events_%s.csv" % args.profile
    if os.path.exists(events):
        with open(events, encoding="utf-8") as f: head = f.readline()
        if "detail" not in head:           # хуучин хувилбарын файл: баганы бүтэц өөр тул хадгалаад шинээр эхэлнэ
            os.rename(events, events + ".old_%d" % int(time.time()))
            logging.warning("хуучин %s-ийг нөөцөлж шинэ файл үүсгэв", events)
    if not os.path.exists(events):
        write_row(events, ["start", "end", "src_ip", "profile", "worker", "burst", "activity", "dst",
                           "dst_port", "proto", "status", "bytes", "detail", "label"])
    ths = [threading.Thread(target=worker, args=(i, args, events, avail), daemon=True) for i in range(args.workers)]
    [t.start() for t in ths]
    logging.info("START profile=%s src_ip=%s workers=%d force=%s speed=%s идэвхтэй=%s",
                 args.profile, SRC_IP, args.workers, args.force, SPEED, sorted(avail))
    deadline = time.time() + ((args.minutes * 60) if args.minutes else args.days * 86400)
    try:
        while time.time() < deadline:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    stop.set()
    t_stop = time.time()
    for t in ths: t.join(timeout=max(1, 25 - (time.time() - t_stop)))
    for i, t in enumerate(ths):
        if t.is_alive(): logging.warning("w%d зогсоход дуусаагүй (сүүлийн үйлдэл: %s)", i, CURRENT.get(i))
    logging.info("STOP. Нийт үйлдэл: %s", dict(sorted(stats.items())))


if __name__ == "__main__":
    main()
