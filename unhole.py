#!/usr/bin/env python3
"""unhole - en lille DNS-blokering oven på Unbound.

Ét program, som tager imod DNS fra netværket, blokerer ud fra lister og regler, sender resten til en
Unbound, det selv starter og holder i live, og viser statistik på en webside.

  unhole.py                      kør serveren
  unhole.py --import-pihole URL  hent lister, regler, grupper, klienter og lokale navne fra en Pi-hole v6
  unhole.py --setup-opnsense URL DOMÆNE
                                 hent lokale navne fra Kea DHCP på OPNsense hvert 5. minut
  unhole.py --follow URL         følg en anden unhole, så de to har samme regler
  unhole.py --setup-cert NAVN    hent og forny et certifikat fra Let's Encrypt, så websiden får https
  unhole.py --update             hent listerne igen og byg blokeringsfilen

Kræver kun Python 3.10+ og Unbound, og openssl til certifikatet.
"""
import argparse
import array
import asyncio
import base64
import bisect
import collections
import datetime
import functools
import getpass
import hashlib
import hmac
import io
import http.client
import ipaddress
import json
import logging
import mmap
import platform
import os
import queue
import re
import secrets
import select
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("unhole")
HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {
    "dns_port": 53,
    "web_port": 8080,
    "upstream_port": 5335,
    "update_hour": 4,
    "retention_days": 7,
    "allow_from": [],
    "groups": ["Default"],
    "lists": [{"url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"}],
    "domains": [],
    "clients": {},
    "names": {},
    "hosts": [],
    "cnames": [],
    "notify": "",
    "notify_lang": "en",
    "follow": "",
    "https_port": 443,
    "cert": {"names": [], "directory": "https://acme-v02.api.letsencrypt.org/directory"},
    "opnsense": {"url": "", "domain": "", "leases": True, "ca_cert": ""},
}

A, CNAME, PTR, AAAA, OPT = 1, 5, 12, 28, 41
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP = 0, 1, 2, 3, 4
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
         43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
BLOCK_TTL = 2
LOCAL_TTL = 60

# Navne, som browsere og iPhones bruger til at afgøre, om de må gå uden om netværkets DNS
BYPASS_NXDOMAIN = {"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}
BYPASS_NODATA = "resolver.arpa"


# --- DNS-pakker -------------------------------------------------------------

class DNSError(Exception):
    pass


def read_name(buf, pos):
    """Læser et navn (også komprimeret). Returnerer (navn med små bogstaver, næste position)."""
    labels, end, total = [], None, 0
    for _ in range(128):
        if pos >= len(buf):
            raise DNSError("name runs past the packet")
        n = buf[pos]
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(buf):
                raise DNSError("truncated pointer")
            if end is None:
                end = pos + 2
            pos = (n & 0x3F) << 8 | buf[pos + 1]
            continue
        if n & 0xC0:
            raise DNSError("unknown label type")
        pos += 1
        if n == 0:
            return ".".join(labels), pos if end is None else end
        total += n + 1
        if pos + n > len(buf) or total > 254:
            raise DNSError("invalid name")
        labels.append(buf[pos:pos + n].decode("latin-1").lower())
        pos += n
    raise DNSError("too many labels or a pointer loop")


def write_name(name):
    out = b""
    for label in name.split(".") if name else []:
        raw = label.encode("latin-1")
        if not 0 < len(raw) < 64:
            raise DNSError("invalid label")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


Query = collections.namedtuple("Query", "id flags name qtype qclass qend edns")


def parse_query(buf):
    if len(buf) < 12:
        raise DNSError("too short")
    qid, flags, qd, _an, _ns, ar = struct.unpack_from("!6H", buf)
    if qd != 1:
        raise DNSError("must have exactly one question")
    name, pos = read_name(buf, 12)
    if pos + 4 > len(buf):
        raise DNSError("truncated question")
    qtype, qclass = struct.unpack_from("!2H", buf, pos)
    pos += 4
    edns = ar > 0 and buf[pos:pos + 3] == b"\0\0\x29"
    return Query(qid, flags, name, qtype, qclass, pos, edns)


def make_reply(buf, q, rcode=NOERROR, answers=()):
    """Bygger et svar på forespørgslen. answers er (navn, type, ttl, rdata)."""
    flags = 0x8080 | (q.flags & 0x7900) | rcode
    body = b"".join(
        (b"\xc0\x0c" if name == q.name else write_name(name))
        + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
        for name, rtype, ttl, rdata in answers)
    opt = b"\0" + struct.pack("!HHIH", OPT, 1232, 0, 0) if q.edns else b""
    return (struct.pack("!6H", q.id, flags, 1, len(answers), 0, 1 if opt else 0)
            + bytes(buf[12:q.qend]) + body + opt)


def error_reply(buf, rcode):
    qid, flags = struct.unpack_from("!2H", buf)
    return struct.pack("!6H", qid, 0x8080 | (flags & 0x7900) | rcode, 0, 0, 0, 0)


def records(buf, wanted):
    """Alle svar af én type: navnet for CNAME, ellers de rå data."""
    out = []
    try:
        qd, an = struct.unpack_from("!2H", buf, 4)
        pos = 12
        for _ in range(qd):
            pos = read_name(buf, pos)[1] + 4
        for _ in range(an):
            pos = read_name(buf, pos)[1]
            rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", buf, pos)
            pos += 10
            if rtype == wanted:
                out.append(read_name(buf, pos)[0] if rtype == CNAME else bytes(buf[pos:pos + rdlen]))
            pos += rdlen
    except (DNSError, struct.error):
        pass
    return out


def cname_targets(buf):
    """Alle CNAME-mål i et svar, så sporing skjult bag et alias også bliver fundet."""
    return records(buf, CNAME)


def reverse_ip(name):
    """IP-adressen i et PTR-navn, eller None."""
    try:
        if name.endswith(".in-addr.arpa"):
            parts = name[:-13].split(".")
            return str(ipaddress.IPv4Address(".".join(reversed(parts)))) if len(parts) == 4 else None
        if name.endswith(".ip6.arpa"):
            nibbles = name[:-9].split(".")
            if len(nibbles) == 32:
                return str(ipaddress.IPv6Address(bytes.fromhex("".join(reversed(nibbles)))))
    except ValueError:
        pass
    return None


def clean_ip(ip):
    ip = ip.split("%")[0]
    return ip[7:] if ip.startswith("::ffff:") and "." in ip else ip


# --- Konfiguration ----------------------------------------------------------

class Config:
    def __init__(self, data_dir):
        self.dir = data_dir
        self.path = os.path.join(data_dir, "config.json")
        self.lock = threading.RLock()
        os.makedirs(data_dir, exist_ok=True)
        self.data = json.loads(json.dumps(DEFAULTS))
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.data.update(json.load(f))
        else:
            self.save()

    def __getitem__(self, key):
        return self.data[key]

    def save(self):
        with self.lock:
            write_atomic(self.path, json.dumps(self.data, indent=2, ensure_ascii=False).encode("utf-8"))


def write_atomic(path, data, mode=0o666):
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)      # en gammel kunne have andre rettigheder
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def group_mask(groups, names):
    """Grupper som bit-maske. Ingen angivelse betyder den første gruppe."""
    if groups is None:
        return 1
    return sum(1 << i for i, name in enumerate(names) if name in groups)


# --- Lister -----------------------------------------------------------------

DOMAIN_RE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
# "domæne##.reklame", "domæne#@#..." o.l. skjuler dele af en side i browseren og siger intet om DNS
COSMETIC_RE = re.compile(r"#[@?$%]*#")
LOCAL_NAMES = {"localhost.localdomain", "ip6-localhost", "local"}
EXACT, TREE, ALLOW = "=", "*", "@"


def parse_list(text):
    """Giver (slags, domæne) for hosts-filer, rene domænelister, ||domæne^-lister og lister med webadresser."""
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line[0] in "#![":
            continue
        if line.startswith(("||", "@@||")):
            kind = ALLOW if line[0] == "@" else TREE
            domain, sep, rest = line.lstrip("@|").partition("^")
            # Regler med betingelser ($third-party o.l.) kan ikke afgøres i DNS
            if sep and rest in ("", "$important") and DOMAIN_RE.match(domain):
                yield kind, domain
            continue
        if line.startswith(("http://", "https://")):
            # DNS kan kun blokere hele webstedet. Er det forsiden, der er på listen, er det også meningen. Er det en
            # underside, kan resten være i orden, fx et delt dokument hos Google eller en hacket butik
            try:
                url = urllib.parse.urlsplit(line.split()[0])
                host = (url.hostname or "").rstrip(".")
            except ValueError:
                continue
            if url.path in ("", "/") and not url.query and DOMAIN_RE.match(host):
                yield EXACT, host
            continue
        if COSMETIC_RE.search(line.split()[0]):
            continue
        words = line.split("#", 1)[0].split()
        if len(words) > 1:
            try:
                ipaddress.ip_address(words[0])
            except ValueError:
                continue
            words = words[1:]
        for word in words:
            kind = EXACT
            if word.startswith("*."):
                kind, word = TREE, word[2:]
            word = word.rstrip(".")
            if word not in LOCAL_NAMES and DOMAIN_RE.match(word):
                yield kind, word


def key(kind, domain):
    return int.from_bytes(hashlib.blake2b((kind + domain).encode("latin-1", "replace"), digest_size=8).digest(), "big")


def download(url, cache_base, timeout=60, limit=300 << 20):
    """Henter en liste. Ved fejl bruges den sidst hentede udgave. Returnerer (tekst, status)."""
    if not url.startswith(("http://", "https://")):
        return None, "only http and https are allowed"
    body, meta = cache_base + ".txt", cache_base + ".json"
    old = None
    headers = {"User-Agent": "unhole"}
    if os.path.exists(body):
        with open(body, encoding="utf-8", errors="replace") as f:
            old = f.read()
        try:
            with open(meta, encoding="utf-8") as f:
                headers.update(json.load(f))
        except (OSError, ValueError):
            pass
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
            raw = r.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("the list is too big")
            if r.length:    # Python melder ikke selv, at forbindelsen blev afbrudt, når man læser med en grænse
                raise ValueError("the download was cut off")
            text = raw.decode("utf-8", "replace")
            # En tom side eller en fejlside må ikke slette en god liste
            if old and next(parse_list(text), None) is None and next(parse_list(old), None) is not None:
                return old, "new version was empty, using the old one"
            tags = {"If-None-Match": r.headers.get("ETag"), "If-Modified-Since": r.headers.get("Last-Modified")}
        write_atomic(body, text.encode("utf-8"))
        write_atomic(meta, json.dumps({k: v for k, v in tags.items() if v}).encode())
        return text, "downloaded"
    except urllib.error.HTTPError as e:
        if e.code == 304 and old is not None:
            return old, "unchanged"
        error = "HTTP %d" % e.code
    except (OSError, ValueError, http.client.HTTPException) as e:
        error = str(e) or type(e).__name__
    return old, error + (", using the old one" if old is not None else "")


def lists_id(cfg):
    """Ændres, når der kommer andre lister, så blokeringsfilen skal bygges igen. Grupperne betyder intet her.
    Teksten skal ændres, når parse_list får mere ud af de samme lister."""
    wanted = sorted({list_key(item) for item in cfg["lists"] if item.get("enabled", True)})
    return hashlib.sha256(json.dumps(["per list, web addresses", wanted]).encode()).hexdigest()


def list_key(item):
    return item["url"], item.get("type", "block")


def build_gravity(cfg):
    """Henter alle lister og skriver gravity.bin: sorterede 8-byte-nøgler plus et indeks pr. nøgle til de lister,
    den står på (en bit pr. liste). Grupperne slås op ved brug, så de kan ændres uden at bygge filen igen.

    Køres i sin egen proces, så hukommelsen fra opbygningen forsvinder igen.
    """
    cache = os.path.join(cfg.dir, "lists")
    os.makedirs(cache, exist_ok=True)
    masks, mask_index, found, report = [], {}, {}, []
    for item in cfg["lists"]:
        if not item.get("enabled", True):
            continue
        url = item["url"]
        mask = 1 << len(report)
        text, status = download(url, os.path.join(cache, hashlib.sha256(url.encode()).hexdigest()[:20]))
        count = 0
        for kind, domain in parse_list(text or ""):
            count += 1
            if item.get("type") == "allow":
                kind = ALLOW
            k = key(kind, domain)
            new = found[k] | mask if k in found else mask
            # Genbrug samme int-objekt for samme maske
            found[k] = mask_index.setdefault(new, new)
        report.append({"url": url, "type": item.get("type", "block"), "domains": count, "status": status})
        log.info("%8d  %s  (%s)", count, url, status)
    # Filer fra lister, du har fjernet. En liste, der er slået fra, beholder sin
    known = {hashlib.sha256(item["url"].encode()).hexdigest()[:20] for item in cfg["lists"]}
    for name in os.listdir(cache):
        if name.partition(".")[0] not in known:
            os.remove(os.path.join(cache, name))
    if report and not found:
        log.error("No domains found - keeping the old block file")
        return False
    keys = array.array("Q", sorted(found))
    masks = sorted(set(found.values()))
    index = {m: i for i, m in enumerate(masks)}
    refs = array.array("H" if len(masks) < 65536 else "I", (index[found[k]] for k in keys))
    head = json.dumps({"n": len(keys), "masks": masks, "time": int(time.time()), "lists": report, "id": lists_id(cfg), "by_list": True,
                       "order": sys.byteorder}).encode()
    head += b" " * (-(len(head) + 8) % 8)
    write_atomic(os.path.join(cfg.dir, "gravity.bin"),
                 b"UNHOLE01" + struct.pack("<Q", len(head) + 8)[:8] + head + b"\0" * 8 + keys.tobytes() + refs.tobytes())
    log.info("%d domains in the block file", len(keys))
    return True


class Gravity:
    """Læser gravity.bin via mmap, så listerne næsten ikke bruger RAM i Python."""

    def __init__(self, path):
        self.n, self.info, self.keys, self.refs, self.masks = 0, {"lists": [], "time": 0}, [], [], []
        if not os.path.exists(path):
            return
        # Læses ind i en anonym mmap: filen kan så udskiftes frit, også på Windows
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            self.map = mmap.mmap(-1, size)
            while True:
                block = f.read(1 << 20)
                if not block:
                    break
                self.map.write(block)
        if self.map[:8] != b"UNHOLE01":
            raise ValueError("unknown format in %s" % path)
        size = struct.unpack("<Q", self.map[8:16])[0]
        self.info = json.loads(self.map[16:16 + size - 8])
        self.n, self.masks = self.info["n"], self.info["masks"]
        start = 16 + size
        view = memoryview(self.map)
        self.keys = view[start:start + 8 * self.n].cast("Q")
        width = "H" if len(self.masks) < 65536 else "I"
        self.refs = view[start + 8 * self.n:start + (8 + struct.calcsize(width)) * self.n].cast(width)

    def mask(self, kind, domain):
        k = key(kind, domain)
        i = bisect.bisect_left(self.keys, k)
        return self.masks[self.refs[i]] if i < self.n and self.keys[i] == k else 0


# --- Regler -----------------------------------------------------------------

SIMPLE_REGEX = re.compile(r"^(?:\((?:\^\|\\\.|\\\.\|\^)\)|\^\(\.[+*]\\\.\)\?\??)((?:[a-z0-9_-]|\\[.-])+)\$$", re.I)
POSIX = {"[:alnum:]": "a-zA-Z0-9", "[:alpha:]": "a-zA-Z", "[:digit:]": "0-9", "[:xdigit:]": "0-9a-fA-F",
         "[:lower:]": "a-z", "[:upper:]": "A-Z", "[:punct:]": r"!-/:-@\[-`{-~", "[:space:]": r"\s"}


def suffixes(name):
    while name:
        yield name
        name = name.partition(".")[2]


class Policy:
    """Alle regler i én uforanderlig pakke. Ved ændringer bygges en ny, og den skiftes ind på én gang."""

    def __init__(self, cfg, gravity, dhcp_hosts=()):
        self.gravity = gravity
        names = cfg["groups"]
        self.exact = {"allow": {}, "deny": {}}
        self.tree = {"allow": {}, "deny": {}}
        self.regex = {"allow": [], "deny": []}
        self.bad = []
        for d in cfg["domains"]:
            if not d.get("enabled", True):
                continue
            action, text, mask = d["action"], d["domain"], group_mask(d.get("groups"), names)
            if d.get("kind", "exact") == "exact":
                target, text = self.exact[action], text.lower().rstrip(".")
            else:
                simple = SIMPLE_REGEX.match(text)
                if simple:
                    # "(^|\.)eksempel\.dk$" er bare domænet og alt under det: et opslag i stedet for en regex
                    target, text = self.tree[action], simple.group(1).replace("\\", "").lower()
                else:
                    pattern = text
                    for posix, py in POSIX.items():
                        pattern = pattern.replace(posix, py)
                    try:
                        self.regex[action].append((re.compile(pattern, re.I), text, mask))
                    except re.error as e:
                        self.bad.append("%s: %s" % (text, e))
                    continue
            target[text] = target.get(text, 0) | mask
        self.list_groups = None
        if gravity.info.get("by_list"):
            groups = {}
            for item in cfg["lists"]:
                if item.get("enabled", True):
                    groups[list_key(item)] = groups.get(list_key(item), 0) | group_mask(item.get("groups"), names)
            self.list_groups = [groups.get(list_key(item), 0) for item in gravity.info["lists"]]
        self.by_mac, self.by_net = {}, []
        for who, groups in cfg["clients"].items():
            mask = group_mask(groups, names)
            try:
                self.by_net.append((ipaddress.ip_network(who, strict=False), mask))
            except ValueError:
                self.by_mac[who.lower().replace("-", ":")] = mask
        self.by_net.sort(key=lambda x: -x[0].prefixlen)
        self.decide = functools.lru_cache(maxsize=20000)(self._decide)

        self.names = {who.lower().replace("-", ":"): name for who, name in cfg["names"].items()}
        self.forward, self.reverse, self.alias = {}, {}, {}
        self.mac_names = dict(line.split()[1:] for line in dhcp_hosts if line.startswith("#"))
        dhcp_hosts = [line for line in dhcp_hosts if not line.startswith("#")]
        # Dine egne navne vinder over navne fra DHCP, hver for sig for IPv4 og IPv6
        own = {(":" in words[0], h.lower()) for words in map(str.split, cfg["hosts"]) for h in words[1:]}
        dhcp = [line for line in dhcp_hosts
                if not any((":" in line.split()[0], h) in own for h in line.split()[1:])]
        for line in [*cfg["hosts"], *dhcp]:
            ip, *hosts = line.split()
            addr = ipaddress.ip_address(ip)
            for host in hosts:
                self.forward.setdefault(host.lower().rstrip("."), []).append(addr)
            if hosts:
                self.reverse.setdefault(str(addr), hosts[0].lower().rstrip("."))
        for line in cfg["cnames"]:
            parts = [p.strip().lower().rstrip(".") for p in line.split(",")]
            for source in parts[:-1] if not parts[-1].isdigit() else parts[:-2]:
                self.alias[source] = parts[-1] if not parts[-1].isdigit() else parts[-2]

    def client_mask(self, ip, mac):
        if mac in self.by_mac:
            return self.by_mac[mac]
        if self.by_net:
            addr = ipaddress.ip_address(ip)
            for net, mask in self.by_net:
                if addr.version == net.version and addr in net:
                    return mask
        return 1

    def _decide(self, name, mask):
        """None = tilladt, ellers grunden til, at navnet er blokeret. "" = udtrykkeligt tilladt."""
        for action in ("allow", "deny"):
            hit = None
            if self.exact[action].get(name, 0) & mask:
                hit = "domain"
            if hit is None and self.tree[action]:
                hit = next(("rule: " + s for s in suffixes(name) if self.tree[action].get(s, 0) & mask), None)
            if hit is None:
                hit = next(("regex: " + text for rx, text, m in self.regex[action] if m & mask and rx.search(name)), None)
            if hit is not None:
                return hit if action == "deny" else ""
        g = self.gravity
        if self.list_groups is not None:    # fra grupper til de lister, de bruger
            mask = sum(1 << i for i, groups in enumerate(self.list_groups) if groups & mask)
        if g.n and mask:
            parents = list(suffixes(name))
            if any(g.mask(ALLOW, p) & mask for p in parents):
                return ""
            if g.mask(EXACT, name) & mask or any(g.mask(TREE, p) & mask for p in parents):
                return "list"
        return None

    def local(self, q, neighbours):
        """Svar på lokale navne som (rcode, answers), eller None."""
        name = q.name
        if name in BYPASS_NXDOMAIN:
            return NXDOMAIN, []
        if name == BYPASS_NODATA or name.endswith("." + BYPASS_NODATA):
            return NOERROR, []
        if q.qtype == PTR:
            ip = reverse_ip(name)
            if ip:
                host = self.reverse.get(ip) or neighbours.name(ip, self.reverse)
                if host:
                    return NOERROR, [(name, PTR, LOCAL_TTL, write_name(host))]
                # Enheder på eget net kender kun vi: spørg ikke ude i byen
                if neighbours.mac(ip):
                    return NXDOMAIN, []
            return None
        answers = []
        for _ in range(8):
            target = self.alias.get(name)
            if not target:
                break
            answers.append((name, CNAME, LOCAL_TTL, write_name(target)))
            name = target
        if name not in self.forward:
            # Et alias til et navn, vi ikke kender, kan ikke besvares lokalt
            return None
        if q.qtype in (A, AAAA):
            version = 4 if q.qtype == A else 6
            answers += [(name, q.qtype, LOCAL_TTL, ip.packed) for ip in self.forward[name] if ip.version == version]
        return NOERROR, answers


# --- Navne fra OPNsense ------------------------------------------------------

MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.I)


class Kea:
    """Henter navne fra Kea DHCP på OPNsense: reservationer og leases, IPv4 og IPv6."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.key_file = os.path.join(cfg.dir, "opnsense.key")
        self.cache = os.path.join(cfg.dir, "opnsense.hosts")
        self.hosts, self.error, self.last = [], "", -1e9
        if (self.active or cfg["follow"]) and os.path.exists(self.cache):
            with open(self.cache, encoding="utf-8") as f:
                self.hosts = f.read().splitlines()
        # Har vi navne fra sidst, er en fejl først værd at melde, når den varer ved
        self.last_ok = time.monotonic() if self.hosts else -1e9

    def due(self):
        """Hvert 5. minut, men allerede efter et halvt minut, hvis det gik galt."""
        return self.active and time.monotonic() - self.last > (25 if self.error else 290)

    def lasting_error(self):
        return self.error if time.monotonic() - self.last_ok > 900 else ""

    @property
    def active(self):
        return bool(self.cfg["opnsense"].get("url")) and not self.cfg["follow"]

    def credentials(self):
        """key=... og secret=... på hver sin linje, som i den fil OPNsense selv giver dig."""
        with open(self.key_file, encoding="utf-8") as f:
            found = dict(line.strip().split("=", 1) for line in f if "=" in line)
        return found["key"].strip(), found["secret"].strip()

    def call(self, path):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args):
                return None     # nøglen må ikke følge med til en anden adresse
        options = self.cfg["opnsense"]
        if not options["url"].startswith("https://"):
            raise ValueError("the address must start with https://")
        ca = options.get("ca_cert")
        context = ssl.create_default_context(cafile=os.path.join(self.cfg.dir, ca) if ca else None)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect)
        request = urllib.request.Request(
            options["url"].rstrip("/") + "/api/kea/" + path, data=b'{"current":1,"rowCount":-1,"searchPhrase":""}',
            headers={"Content-Type": "application/json", "User-Agent": "unhole",
                     "Authorization": "Basic " + base64.b64encode(":".join(self.credentials()).encode()).decode()})
        with opener.open(request, timeout=20) as r:
            return json.loads(r.read())["rows"]

    def fetch(self):
        """Linjer som "10.0.0.5 pc.lan pc", og "# <MAC> pc.lan" til enheder, der ikke har været her endnu."""
        leases, domain = self.cfg["opnsense"].get("leases", True), self.cfg["opnsense"]["domain"].lower().strip(".")
        found = []
        for version in (4, 6):
            rows = [(r.get("ip_address"), r.get("hostname"), r.get("hw_address"))
                    for r in self.call("dhcpv%d/search_reservation" % version)]
            if leases:
                active = [r for r in self.call("leases%d/search" % version)
                          if str(r.get("state") or "0") in ("0", "default")]
                # Nyeste først, så en enhed med flere leases får den adresse, den sidst fornyede
                active.sort(key=lambda r: -float(r.get("expire") or 0))
                rows += [(r.get("address"), r.get("hostname"), r.get("hwaddr")) for r in active]
            found.append(rows)
        # Mange telefoner og tv sender intet navn over DHCPv6: lån det fra samme enheds IPv4 via MAC-adressen
        by_mac = {}
        for _ip, host, mac in found[0]:
            if host and mac:
                by_mac.setdefault(mac.lower(), host)
        out, macs = [], {}
        for rows in found:
            seen = set()
            for ip, host, mac in rows:
                host = re.sub(r"[^a-z0-9-]", "", (host or by_mac.get((mac or "").lower(), "")).split(".")[0].lower())
                full = host + "." + domain if domain else host
                if host and mac and MAC_RE.match(mac):
                    macs.setdefault(mac.lower(), full)
                if ip and host and host not in seen:
                    seen.add(host)
                    out.append("%s %s %s" % (ipaddress.ip_address(ip), full, host))
        return out + ["# %s %s" % pair for pair in sorted(macs.items())]

    def refresh(self):
        """Henter navnene. Returnerer True, hvis noget er ændret. Ved fejl beholdes de gamle."""
        self.last = time.monotonic()
        try:
            hosts = self.fetch()
            if not hosts:
                raise ValueError("no names in the answer")
        except urllib.error.HTTPError as e:
            error = "HTTP %d%s" % (e.code, " - check the API key and its privileges" if e.code in (302, 401, 403) else "")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            error = "%s: %s" % (type(e).__name__, e)
        else:
            error = ""
        if error:
            if error != self.error:
                log.warning("Could not get names from OPNsense: %s", error)
            self.error = error
            return False
        if self.error:
            log.info("The connection to OPNsense works again")
        self.error, self.last_ok = "", time.monotonic()
        changed = hosts != self.hosts
        if changed:
            self.hosts = hosts
            write_atomic(self.cache, "\n".join(hosts).encode("utf-8"))
            log.info("%d names downloaded from OPNsense", sum(not line.startswith("#") for line in hosts))
        # Linjer fra importen, som DHCP også kender, skal følge DHCP fremover og ikke stå fast
        with self.cfg.lock:
            keep = [line for line in self.cfg["hosts"] if line.lower() not in hosts]
            if len(keep) != len(self.cfg["hosts"]):
                log.info("%d local names now follow DHCP", len(self.cfg["hosts"]) - len(keep))
                self.cfg.data["hosts"] = keep
                self.cfg.save()
                changed = True
        return changed


def setup_opnsense(cfg, url, domain):
    """Spørger efter API-nøglen, prøver den og gemmer den."""
    key = getpass.getpass("API key (hidden): ").strip()
    secret = getpass.getpass("API secret (hidden): ").strip()
    old = dict(cfg["opnsense"])
    cfg.data["opnsense"] = dict(old, url=url.rstrip("/"), domain=domain)
    kea = Kea(cfg)
    kea.credentials = lambda: (key, secret)
    kea.refresh()
    if kea.error:
        raise SystemExit("It did not work, and nothing was saved: " + kea.error)
    cfg.save()
    if os.path.exists(kea.key_file):
        os.remove(kea.key_file)
    with os.fdopen(os.open(kea.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write("key=%s\nsecret=%s\n" % (key, secret))
    print("It works: %d names. Restart unhole to start using it." % len(kea.hosts))


# --- Certifikat -------------------------------------------------------------

class Cloudflare:
    """Laver og fjerner de TXT-navne, som beviser, at domænet er dit."""

    def __init__(self, token, api=None):
        self.token, self.api = token, api or "https://api.cloudflare.com/client/v4"

    def call(self, method, path, body=None):
        request = urllib.request.Request(self.api + path, method=method, data=json.dumps(body).encode() if body else None, headers={
            "User-Agent": "unhole", "Content-Type": "application/json", "Authorization": "Bearer " + self.token})
        try:
            with urllib.request.urlopen(request, timeout=30) as r:
                return json.loads(r.read())["result"]
        except urllib.error.HTTPError as e:
            try:
                why = "; ".join(x["message"] for x in json.loads(e.read())["errors"])
            except (ValueError, KeyError, TypeError):
                why = ""
            raise ValueError("Cloudflare: %s" % (why or "HTTP %d" % e.code)) from None

    def add(self, name, value):
        parts = name.split(".")
        for i in range(1, len(parts) - 1):
            zones = self.call("GET", "/zones?name=" + urllib.parse.quote(".".join(parts[i:])))
            if zones:
                path = "/zones/%s/dns_records" % zones[0]["id"]
                return path + "/" + self.call("POST", path, {"type": "TXT", "name": name, "content": value, "ttl": 60})["id"]
        raise ValueError("Cloudflare: the token has no access to %s" % ".".join(parts[1:]))

    def remove(self, path):
        self.call("DELETE", path)


def openssl(*args, data=None):
    done = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=60, check=False)
    if done.returncode:
        raise ValueError("openssl: " + (done.stderr.decode("utf-8", "replace").strip().splitlines() or ["error"])[-1])
    return done.stdout


def new_key():
    return openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Acme:
    """Det af ACME (RFC 8555), der skal til for at få et certifikat fra Let's Encrypt med et TXT-navn som bevis."""

    WAIT = 15       # så længe får DNS-udbyderen til at vise det nye navn

    def __init__(self, directory, key_file):
        self.key_file, self.kid, self.nonce = key_file, None, None
        if not os.path.exists(key_file):
            write_atomic(key_file, new_key(), 0o600)
        raw = openssl("pkey", "-in", key_file, "-pubout", "-outform", "DER")
        self.jwk = {"crv": "P-256", "kty": "EC", "x": b64(raw[-64:-32]), "y": b64(raw[-32:])}
        with self.open(directory) as r:
            self.urls = json.loads(r.read())
        self.kid = self.post(self.urls["newAccount"], {"termsOfServiceAgreed": True})[0]["Location"]

    @staticmethod
    def open(url, data=None, method=None):
        return urllib.request.urlopen(urllib.request.Request(url, data=data, method=method, headers={
            "User-Agent": "unhole", "Content-Type": "application/jose+json"}), timeout=30)

    def sign(self, data):
        der = openssl("dgst", "-sha256", "-sign", self.key_file, data=data)
        # SEQUENCE af to heltal, som ACME vil have som 32 byte hver
        end = 4 + der[3]
        return b"".join(int.from_bytes(n, "big").to_bytes(32, "big") for n in (der[4:end], der[end + 2:]))

    def post(self, url, payload=None):
        """Signeret kald. Uden payload er det ACME's måde at hente noget på. Giver (headere, svar)."""
        for _ in range(4):
            if not self.nonce:
                with self.open(self.urls["newNonce"], method="HEAD") as r:
                    self.nonce = r.headers["Replay-Nonce"]
            head = {"alg": "ES256", "nonce": self.nonce, "url": url, **({"kid": self.kid} if self.kid else {"jwk": self.jwk})}
            head, body = b64(json.dumps(head).encode()), b64(json.dumps(payload).encode()) if payload is not None else ""
            data = {"protected": head, "payload": body, "signature": b64(self.sign(("%s.%s" % (head, body)).encode()))}
            try:
                with self.open(url, json.dumps(data).encode()) as r:
                    self.nonce = r.headers.get("Replay-Nonce")
                    raw = r.read()
                    return r.headers, json.loads(raw) if "json" in r.headers.get("Content-Type", "") else raw
            except urllib.error.HTTPError as e:
                self.nonce = e.headers.get("Replay-Nonce")
                try:
                    problem = json.loads(e.read())
                except ValueError:
                    problem = {}
                if not str(problem.get("type")).endswith(":badNonce"):
                    raise ValueError("Let's Encrypt: %s" % problem.get("detail", "HTTP %d" % e.code)) from None
        raise ValueError("Let's Encrypt: bad nonce")

    def wait(self, url, *busy):
        for _ in range(60):
            answer = self.post(url)[1]
            if answer["status"] not in busy:
                return answer
            time.sleep(2)
        raise ValueError("Let's Encrypt: no result in time")

    def obtain(self, names, csr, dns):
        """Certifikatet med hele kæden som PEM."""
        headers, order = self.post(self.urls["newOrder"], {"identifiers": [{"type": "dns", "value": n} for n in names]})
        thumb = b64(hashlib.sha256(json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()).digest())
        made, proofs = [], []
        try:
            for url in order["authorizations"]:
                authz = self.post(url)[1]
                if authz["status"] != "valid":
                    proof = next(c for c in authz["challenges"] if c["type"] == "dns-01")
                    value = b64(hashlib.sha256(("%s.%s" % (proof["token"], thumb)).encode()).digest())
                    made.append(dns.add("_acme-challenge." + authz["identifier"]["value"], value))
                    proofs.append((url, proof["url"]))
            if proofs:
                time.sleep(self.WAIT)
            for url, proof in proofs:
                self.post(proof, {})
                authz = self.wait(url, "pending")
                if authz["status"] != "valid":
                    why = [c["error"]["detail"] for c in authz["challenges"] if c.get("error")]
                    raise ValueError("Let's Encrypt: %s" % "; ".join(why or [authz["status"]]))
            self.post(order["finalize"], {"csr": b64(csr)})
            order = self.wait(headers["Location"], "pending", "ready", "processing")
            if order["status"] != "valid":
                raise ValueError("Let's Encrypt: %s" % order.get("error", {}).get("detail", order["status"]))
            return self.post(order["certificate"])[1]
        finally:
            for path in made:
                try:
                    dns.remove(path)
                except (OSError, ValueError) as e:
                    log.warning("Could not remove the DNS record used for the certificate: %s", e)


class Certificate:
    """Henter og fornyer certifikatet til websiden. Nøgle og certifikat ligger i én fil, så de altid passer sammen."""

    def __init__(self, cfg):
        self.cfg, self.error, self.tried = cfg, "", -1e9
        self.file, self.token_file = os.path.join(cfg.dir, "cert.pem"), os.path.join(cfg.dir, "cloudflare.token")
        self.context = None
        self.valid = self.read()

    @property
    def names(self):
        return self.cfg["cert"].get("names") or []

    def read(self):
        """(gyldigt fra, gyldigt til) i sekunder, eller None."""
        if not self.names or not os.path.exists(self.file):
            return None
        try:
            found = dict(line.split("=", 1) for line in
                         openssl("x509", "-in", self.file, "-noout", "-startdate", "-enddate").decode().splitlines())
            return ssl.cert_time_to_seconds(found["notBefore"]), ssl.cert_time_to_seconds(found["notAfter"])
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
            log.warning("Could not read the certificate: %s", e)
            return None

    def aging(self):
        """Den sidste tredjedel af levetiden bruges til at forny, uanset hvor længe certifikater holder."""
        return not self.valid or self.valid[1] - time.time() < (self.valid[1] - self.valid[0]) / 3

    def due(self):
        # Let's Encrypt lukker for et navn, der prøves for tit
        return bool(self.names) and self.aging() and time.monotonic() - self.tried > 6 * 3600

    def renew(self, token=None):
        self.tried = time.monotonic()
        new = self.file + ".new"
        try:
            if token is None:
                with open(self.token_file, encoding="utf-8") as f:
                    token = f.read().strip()
            options = self.cfg["cert"]
            acme = Acme(options["directory"], os.path.join(self.cfg.dir, "acme.key"))
            key_pem = new_key()
            write_atomic(new, key_pem, 0o600)
            csr = openssl("req", "-new", "-key", new, "-subj", "/", "-outform", "DER",
                          "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in self.names))
            chain = acme.obtain(self.names, csr, Cloudflare(token, options.get("cloudflare_api")))
            write_atomic(new, key_pem + chain, 0o600)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(new)    # fejler, hvis de to ikke passer sammen
            os.replace(new, self.file)
            self.valid, self.error = self.read(), ""
            if self.context:
                self.context.load_cert_chain(self.file)
            log.info("New certificate for %s", ", ".join(self.names))
        except (OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as e:
            self.error = str(getattr(e, "reason", "") or e) or type(e).__name__
            log.warning("Could not get a certificate: %s", self.error)
            if os.path.exists(new):
                os.remove(new)
        return not self.error

    def listen(self, handler):
        """Start https, når der er et certifikat. Siden på den almindelige port bliver ved med at virke."""
        if self.context or not self.valid:
            return None
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

        class Web(ThreadingHTTPServer):
            daemon_threads = True

            def finish_request(self, request, client_address):
                # Her er vi i forbindelsens egen tråd, så en langsom klient ikke holder de andre oppe
                request.settimeout(30)
                try:
                    with context.wrap_socket(request, server_side=True) as secure:
                        self.RequestHandlerClass(secure, client_address, self)
                except OSError:
                    pass
        try:
            context.load_cert_chain(self.file)
            web = Web(("", self.cfg["https_port"]), handler)
        except OSError as e:
            self.error = "port %d: %s" % (self.cfg["https_port"], e.strerror or e)
            log.warning("Could not start https on %s", self.error)
            return None
        self.context = context
        threading.Thread(target=web.serve_forever, daemon=True).start()
        log.info("Web page on https://%s", self.names[0])
        return web

    async def run(self, handler):
        loop, web = asyncio.get_running_loop(), self.listen(handler)
        try:
            while True:
                if self.due():
                    await loop.run_in_executor(None, self.renew)
                    web = web or self.listen(handler)
                await asyncio.sleep(60)
        finally:
            if web:
                web.shutdown()
                web.server_close()


def setup_cert(cfg, names):
    """Spørger efter Cloudflare-nøglen, henter certifikatet og gemmer det hele, hvis det lykkes."""
    names = ["*." + local_name(n[2:]) if n.startswith("*.") else local_name(n) for n in names]
    if any(n.count(".") < (2 if n.startswith("*.") else 1) for n in names):
        raise SystemExit("The name must be in a domain you own, e.g. unhole.example.com")
    print("Let's Encrypt issues the certificate. By continuing you accept its terms: https://letsencrypt.org/repository/")
    print("The name becomes visible in public certificate logs.")
    token = getpass.getpass("Cloudflare API token (hidden): ").strip()
    cfg.data["cert"] = dict(cfg["cert"], names=names)
    cert = Certificate(cfg)
    print("This takes about a minute ...")
    if not cert.renew(token):
        raise SystemExit("It did not work, and nothing was changed: " + cert.error)
    write_atomic(cert.token_file, token.encode(), 0o600)
    cfg.save()
    print("It works: the certificate is valid until %s. Restart unhole to start using it."
          % time.strftime("%Y-%m-%d", time.gmtime(cert.valid[1])))
    for name in names:
        if not name.startswith("*.") and not own_addresses(cfg, name):
            print("Remember to add %s on the Names page, pointing to the IP address of this machine." % name)


# --- Flere servere ----------------------------------------------------------

SYNC_FIELDS = ("groups", "lists", "domains", "clients", "names", "hosts", "cnames", "notify", "notify_lang")
# Felter, en ældre hovedserver ikke sender. Felter, den kender, og vi ikke gør, springes over
OPTIONAL = {"notify_lang"}


def signature(key, *parts):
    mac = hmac.new(key.encode(), digestmod="sha256")
    for part in parts:
        part = part if isinstance(part, bytes) else str(part).encode()
        mac.update(struct.pack("!Q", len(part)) + part)
    return mac.hexdigest()


class Sync:
    """To unhole-servere med samme regler.

    Den ene er hovedserver, den anden henter alt derfra. Alle kald og svar er signeret med en fælles nøgle, som aldrig
    selv sendes, så ingen på netværket kan rette i dem eller sende dem igen.
    """

    def __init__(self, cfg):
        self.cfg = cfg
        self.key_file = os.path.join(cfg.dir, "sync.key")
        self.error, self.last_ok = "", 0.0
        self.followers, self.nonces = {}, {}
        self.lock = threading.Lock()

    @property
    def url(self):
        return self.cfg["follow"]

    def key(self):
        if not self.url:
            return load_secret(self.key_file)
        with open(self.key_file, encoding="utf-8") as f:
            return f.read().strip()

    def call(self, path, body=None):
        """Til hovedserveren. Giver svaret som JSON eller en ValueError/OSError."""
        data = json.dumps(body).encode() if body is not None else b""
        method, now, nonce, key = "POST" if data else "GET", str(int(time.time())), secrets.token_hex(16), self.key()
        request = urllib.request.Request(self.url + path, data=data or None, method=method, headers={
            "User-Agent": "unhole", "Content-Type": "application/json",
            "X-Unhole-Sync": ":".join((now, nonce, signature(key, method, path, now, nonce, data)))})
        # Aldrig via en proxy: serveren er på samme netværk
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            reply = opener.open(request, timeout=10)
        except urllib.error.HTTPError as e:
            reply = e
        with reply:
            raw, status, signed = reply.read(50 << 20), reply.status, reply.headers.get("X-Unhole-Signature", "")
        if not hmac.compare_digest(signed, signature(key, nonce, status, raw)):
            raise ValueError("wrong key, or the clocks of the two servers disagree")
        answer = json.loads(raw)
        if status != 200:
            raise ValueError(answer.get("error", "HTTP %d" % status))
        return answer

    def verify(self, header, method, path, body, ip):
        """Nonce fra et gyldigt kald, ellers None."""
        try:
            stamp, nonce, signed = header.split(":")
            fresh = abs(time.time() - int(stamp)) <= 120
        except ValueError:
            return None
        if not fresh or not hmac.compare_digest(signed.encode(), signature(self.key(), method, path, stamp, nonce, body).encode()):
            return None
        with self.lock:
            now = time.time()
            self.nonces = {n: t for n, t in self.nonces.items() if now - t < 300}
            if nonce in self.nonces:
                return None
            self.nonces[nonce] = now
            self.followers[ip] = now
        return nonce

    def export(self, server):
        devices = server.stats.first_seen(time.time() - NEW_DAYS * 86400)
        with self.cfg.lock:
            out = {k: self.cfg[k] for k in SYNC_FIELDS}
            return {"config": json.loads(json.dumps(out)), "dhcp": list(server.kea.hosts), "devices": devices,
                    "paused": max(0.0, server.paused_until - time.time())}

    def check(self, new):
        """Sig nej til noget, der ville ødelægge denne server."""
        config = new["config"]
        if set(SYNC_FIELDS) - OPTIONAL - set(config) or not config["groups"]:
            raise ValueError("unknown answer - run the same version on both servers")
        if (self.cfg["domains"] and not config["domains"]) or (self.cfg["lists"] and not config["lists"]):
            raise ValueError("the main server is empty - keeping the old rules")
        Policy(config, Gravity(""), new["dhcp"])

    def pull(self, server):
        """Henter alt fra hovedserveren. Ved fejl kører denne videre med det, den har."""
        try:
            new = self.call("/api/sync")
            self.check(new)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            error = str(getattr(e, "reason", "") or e) or type(e).__name__
            if error != self.error:
                log.warning("Could not sync from %s: %s", self.url, error)
            self.error = error
            return False
        if self.error:
            log.info("The connection to %s works again", self.url)
        self.error, self.last_ok = "", time.time()
        server.paused_until = time.time() + new["paused"] if new["paused"] > 0 else 0.0
        config = {k: v for k, v in new["config"].items() if k in SYNC_FIELDS}
        with self.cfg.lock:
            changed = any(self.cfg[k] != v for k, v in config.items())
            if changed:
                self.cfg.data.update(config)
                self.cfg.save()
            if server.kea.hosts != new["dhcp"]:
                server.kea.hosts, changed = new["dhcp"], True
                write_atomic(server.kea.cache, "\n".join(new["dhcp"]).encode("utf-8"))
        if changed:
            log.info("New rules or names synced from %s", self.url)
            server.reload()
        self.share_devices(server, new)
        return True

    def share_devices(self, server, new):
        """Hver server ser kun de enheder, der spørger den. Hovedserveren får resten af vide, så den kan give besked
        én gang, og svarer med, hvornår den selv så dem første gang."""
        try:
            waiting = list(server.stats.untold().items())
            server.stats.note((client, first, first, 1) for client, first in new["devices"].items())
            for i in range(0, len(waiting), 50):
                answer = self.call("/api/devices", {"devices": dict(waiting[i:i + 50])})
                server.stats.note((client, first, first, 1) for client, first in answer["devices"].items())
        except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error) as e:
            log.debug("Could not share new devices: %s", e)     # prøves igen om 10 sekunder

    def status(self):
        now = time.time()
        return {"follow": self.url, "error": self.error,
                "followers": [{"ip": ip, "age": round(now - t)} for ip, t in list(self.followers.items())]}


def setup_follow(cfg, url):
    """Spørger efter hovedserverens nøgle, prøver den og gemmer den."""
    url = url.rstrip("/")
    if not url.startswith(("http://", "https://")):
        raise SystemExit("The address must start with http://")
    key = getpass.getpass("Key from data/sync.key on the main server (hidden): ").strip()
    cfg.data["follow"] = url
    sync = Sync(cfg)
    sync.key = lambda: key
    try:
        new = sync.call("/api/sync")
        Policy(new["config"], Gravity(""), new["dhcp"])
    except (OSError, ValueError, KeyError) as e:
        raise SystemExit("It did not work, and nothing was saved: %s" % e)
    if os.path.exists(sync.key_file):
        os.remove(sync.key_file)
    load_secret(sync.key_file, key)
    cfg.data.update(new["config"])
    cfg.save()
    print("It works: %d lists and %d rules. Start unhole to start using it."
          % (len(new["config"]["lists"]), len(new["config"]["domains"])))


# --- Klienter ---------------------------------------------------------------

class Neighbours:
    """Kobler IP-adresser til MAC-adresser, så en enhed med mange IPv6-adresser er én klient."""

    def __init__(self):
        self.table = {}         # set af Linux, siden vi startede
        self.known = {}         # fra før genstarten, til vi har set adressen igen
        self.networks, self.own = [], set()
        self.last = -1e9
        self.job = None
        self.learning, self.tried = {}, {}

    @staticmethod
    def parse(text):
        out = {}
        for line in text.splitlines():
            m = re.match(r"(\S+) .*\blladdr ([0-9a-f:]{17})\b", line, re.I)
            if m:
                out[clean_ip(m.group(1))] = m.group(2).lower()
        return out

    @staticmethod
    def parse_networks(text):
        """De net, maskinen selv er på, ud fra "ip -o addr show"."""
        nets = set()
        for word in re.findall(r"\binet6? (\S+)", text):
            try:
                net = ipaddress.ip_interface(word).network
            except ValueError:
                continue
            if not net.is_loopback:
                nets.add(net)
        return list(nets)

    def run(self, *args):
        try:
            return subprocess.run(["ip", *args], capture_output=True, text=True, timeout=3).stdout
        except (OSError, subprocess.SubprocessError):
            return ""

    def read(self):
        return self.run("neigh", "show")

    def read_networks(self):
        return self.run("-o", "addr", "show")

    def on_link(self, ip):
        addr = ipaddress.ip_address(ip)
        return addr.is_link_local or any(addr.version == n.version and addr in n for n in self.networks)

    async def refresh(self, min_age):
        # Kommer flere forespørgsler fra en ny enhed på én gang, venter de alle på samme opslag
        if self.job is None and time.monotonic() - self.last >= min_age:
            self.job = asyncio.ensure_future(self._refresh())
        if self.job is not None:
            await asyncio.shield(self.job)

    async def _refresh(self):
        try:
            loop = asyncio.get_running_loop()
            text = await loop.run_in_executor(None, self.read_networks)
            networks, own = self.parse_networks(text), {clean_ip(ip) for ip in re.findall(r"\binet6? ([^\s/]+)", text)}
            self.networks, self.own = networks or self.networks, own or self.own
            self.table.update(self.parse(await loop.run_in_executor(None, self.read)))
            while len(self.table) > 20000:
                self.table.pop(next(iter(self.table)))
        finally:
            self.last, self.job = time.monotonic(), None

    async def learn(self, ip, scope=0):
        """Find MAC-adressen på en ny adresse, før den første forespørgsel besvares.

        Linux kender den først, når vi selv har sendt noget til adressen. Uden det ville en enhed, der lige har
        skiftet IPv6-adresse, ligne en ny klient og få de forkerte grupper.
        """
        if ip in self.table or ip in self.own:
            return
        if time.monotonic() - self.tried.get(ip, -1e9) < 60:
            # Lykkedes det ikke før, kender Linux den ofte et øjeblik efter, når svaret er sendt
            if self.on_link(ip):
                await self.refresh(1)
            return
        job = self.learning.get(ip)
        if job is None:
            if len(self.learning) >= 50:
                return
            job = self.learning[ip] = asyncio.ensure_future(self._learn(ip, scope))
        await asyncio.shield(job)

    async def _learn(self, ip, scope):
        try:
            await self.refresh(1)
            if ip in self.table or ip in self.own or not self.on_link(ip):
                return
            self.probe(ip, scope)
            for delay in (0.01, 0.05, 0.2):
                await asyncio.sleep(delay)
                await self.refresh(0)
                if ip in self.table:
                    return
        finally:
            if len(self.tried) > 5000:
                self.tried.clear()
            self.tried[ip] = time.monotonic()
            del self.learning[ip]

    @staticmethod
    def probe(ip, scope):
        """En tom pakke til discard-porten får Linux til at spørge efter MAC-adressen."""
        v6 = ":" in ip
        try:
            with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setblocking(False)
                s.sendto(b"", (ip, 9, 0, scope) if v6 else (ip, 9))
        except OSError:
            pass

    def mac(self, ip):
        return self.table.get(ip) or self.known.get(ip)

    def name(self, ip, reverse):
        """Navnet på enheden, også når navnet kun er kendt for en af dens andre adresser."""
        mac = self.mac(ip)
        if not mac:
            return None
        return next((reverse[other] for other, m in list(self.table.items()) if m == mac and other in reverse), None)


# --- Statistik --------------------------------------------------------------

NEW_DAYS = 30       # så længe står en enhed på siden over nye


class Stats:
    def __init__(self, path, retention_days):
        self.path, self.days = path, retention_days
        self.queue = queue.Queue(maxsize=50000)
        # Det seneste til live-loggen. Numrene begynder ved klokken, så de også stiger efter en genstart
        self.latest, self.number, self.lock = collections.deque(maxlen=1000), int(time.time() * 1000), threading.Lock()
        db = self.connect()
        upgrade = not db.execute("SELECT 1 FROM sqlite_master WHERE name='devices'").fetchone()
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS queries(
                ts REAL, client TEXT, ip TEXT, name TEXT, type INTEGER, status TEXT, reason TEXT, ms REAL);
            CREATE INDEX IF NOT EXISTS queries_ts ON queries(ts);
            CREATE TABLE IF NOT EXISTS seen(client TEXT, ip TEXT, ts REAL, PRIMARY KEY(client, ip));
            CREATE TABLE IF NOT EXISTS devices(client TEXT PRIMARY KEY, first REAL, last REAL, told INTEGER);
        """)
        if upgrade:     # dem, der var her i forvejen, er ikke nye
            with db:
                db.execute("INSERT INTO devices SELECT client, 0, max(ts), 1 FROM seen WHERE client<>ip GROUP BY client")
        db.close()
        self.stopping = False
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("PRAGMA synchronous=NORMAL")
        return db

    def add(self, *row):
        with self.lock:
            self.number += 1
            self.latest.append((self.number, row))
        try:
            self.queue.put_nowait(row)
        except queue.Full:
            pass    # DNS er vigtigere end statistik

    def live(self, name_of, after):
        """Opslag siden nummer "after", ældste først. Uden et nummer de seneste 100."""
        with self.lock:
            last, rows = self.number, list(self.latest)
        rows = [row for number, row in rows if number > after] if after else [row for _, row in rows[-100:]]
        names = {(client, ip): name_of(client, [ip]) for client, ip in {row[1:3] for row in rows}}
        return {"last": last, "rows": [
            {"ts": ts, "client": names[client, ip], "ip": ip, "name": name, "type": TYPES.get(qtype, str(qtype)),
             "status": status, "reason": reason, "ms": ms} for ts, client, ip, name, qtype, status, reason, ms in rows]}

    def flush(self, db):
        rows = []
        while not self.queue.empty():
            rows.append(self.queue.get_nowait())
        if rows:
            with db:
                db.executemany("INSERT INTO queries VALUES(?,?,?,?,?,?,?,?)", rows)
                db.executemany("INSERT OR REPLACE INTO seen VALUES(?,?,?)",
                               {(r[1], r[2]): (r[1], r[2], r[0]) for r in rows}.values())
                self.note(((client, ts, ts, 0) for client, ts in
                           {r[1]: r[0] for r in reversed(rows) if r[1] != r[2]}.items()), db)

    def note(self, rows, db=None):
        """Husk enheder som (MAC-adresse, først set, sidst set, er der givet besked). Det tidligste "først" vinder."""
        own = db or self.connect()
        try:
            own.executemany(
                "INSERT INTO devices VALUES(?,?,?,?) ON CONFLICT(client) DO UPDATE SET first=min(first, excluded.first), "
                "last=max(last, excluded.last), told=max(told, excluded.told) "
                "WHERE excluded.first<first OR excluded.last>last+3600 OR excluded.told>told", rows)
            if not db:
                own.commit()
        finally:
            if not db:
                own.close()

    def first_seen(self, since=0.0):
        """{MAC-adresse: først set}. 0 er en enhed, der var her, før vi begyndte at holde øje."""
        db = self.connect()
        try:
            return dict(db.execute("SELECT client, first FROM devices WHERE first>=? ORDER BY first DESC", (since,)))
        finally:
            db.close()

    def untold(self):
        db = self.connect()
        try:
            return dict(db.execute("SELECT client, first FROM devices WHERE NOT told ORDER BY first"))
        finally:
            db.close()

    def run(self):
        db, cleaned = self.connect(), 0
        while not self.stopping:
            time.sleep(2)
            try:
                self.flush(db)
                if time.time() - cleaned > 3600:
                    cleaned = time.time()
                    with db:
                        db.execute("DELETE FROM queries WHERE ts < ?", (cleaned - self.days * 86400,))
                        db.execute("DELETE FROM seen WHERE ts < ?", (cleaned - self.days * 86400,))
                        db.execute("DELETE FROM devices WHERE last < ?", (cleaned - 365 * 86400,))
            except sqlite3.Error as e:
                log.error("Statistics: %s", e)
        self.flush(db)
        db.close()

    def stop(self):
        self.stopping = True
        self.thread.join(5)

    def summary(self, hours, name_of):
        since = time.time() - hours * 3600
        db = self.connect()
        try:
            total, blocked, errors, ms = db.execute(
                "SELECT count(*), sum(status='blocked'), sum(status='error'), avg(CASE WHEN status='ok' THEN ms END) "
                "FROM queries WHERE ts>=?", (since,)).fetchone()
            step = 3600 if hours <= 48 else 86400 // 4
            buckets = {b: (n, bl) for b, n, bl in db.execute(
                "SELECT CAST(ts/? AS INTEGER), count(*), sum(status='blocked') FROM queries WHERE ts>=? GROUP BY 1",
                (step, since))}
            now = int(time.time() // step)
            series = [{"ts": b * step, "total": buckets.get(b, (0, 0))[0], "blocked": buckets.get(b, (0, 0))[1]}
                      for b in range(now - hours * 3600 // step + 1, now + 1)]
            ips = collections.defaultdict(list)
            for client, ip in db.execute("SELECT client, ip FROM seen WHERE ts>=? ORDER BY ts DESC", (since,)):
                ips[client].append(ip)
            clients = [{"client": c, "name": name_of(c, ips[c]), "ips": ips[c], "total": n, "blocked": bl}
                       for c, n, bl in db.execute(
                           "SELECT client, count(*), sum(status='blocked') FROM queries WHERE ts>=? "
                           "GROUP BY client ORDER BY 2 DESC LIMIT 100", (since,))]
            top = {s: [{"name": n, "total": c} for n, c in db.execute(
                "SELECT name, count(*) FROM queries WHERE ts>=? AND status=? AND name<>'' GROUP BY name ORDER BY 2 DESC LIMIT 15",
                (since, s))] for s in ("ok", "blocked")}
        finally:
            db.close()
        return {"total": total, "blocked": blocked or 0, "errors": errors or 0, "ms": ms, "step": step,
                "series": series, "clients": clients, "top": top["ok"], "top_blocked": top["blocked"]}

    def known(self):
        """IPv6-adresser og den MAC-adresse, de sidst hørte til. IPv4-adresser kan være givet videre til en anden."""
        db = self.connect()
        try:
            return dict(db.execute("SELECT ip, client FROM seen WHERE client<>ip AND ip LIKE '%:%' ORDER BY ts"))
        finally:
            db.close()

    def merge(self, macs):
        """Adresser, der stod som deres egen klient, flyttes til enheden, når vi finder ud af, hvem de hører til."""
        db = self.connect()
        try:
            for (ip,) in db.execute("SELECT client FROM seen WHERE client=ip").fetchall():
                if ip in macs:
                    with db:
                        first, last = db.execute("SELECT min(ts), max(ts) FROM queries WHERE client=?", (ip,)).fetchone()
                        if first:
                            self.note([(macs[ip], first, last, 0)], db)
                        db.execute("UPDATE queries SET client=? WHERE client=?", (macs[ip], ip))
                        db.execute("INSERT INTO seen SELECT ?, ip, ts FROM seen WHERE client=? "
                                   "ON CONFLICT(client, ip) DO UPDATE SET ts=max(ts, excluded.ts)", (macs[ip], ip))
                        db.execute("DELETE FROM seen WHERE client=?", (ip,))
        except sqlite3.Error as e:
            log.error("Statistics: %s", e)
        finally:
            db.close()

    def devices(self):
        """Enheder set for nylig, og deres adresser med den nyeste først."""
        db, out = self.connect(), {}
        try:
            for client, ip in db.execute("SELECT client, ip FROM seen ORDER BY ts DESC"):
                out.setdefault(client, []).append(ip)
        finally:
            db.close()
        return out

    def recent(self, name_of, search="", status="", limit=100):
        """De seneste forespørgsler. Den samme enheds gentagelser med højst fem minutter imellem er én linje."""
        where, args = ["1"], []
        if search:
            where.append("(name LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')")
            args += ["%" + re.sub(r"([\\%_])", r"\\\1", search) + "%"] * 2
        if status:
            where.append("status=?")
            args.append(status)
        db = self.connect()
        try:
            rows = db.execute("SELECT ts,client,ip,name,type,status,reason,ms FROM queries WHERE %s "
                              "ORDER BY ts DESC LIMIT ?" % " AND ".join(where), args + [5000]).fetchall()
        finally:
            db.close()
        out, newest = [], {}
        for ts, client, ip, name, qtype, state, reason, ms in rows:
            same, qtype = (client, name, state), TYPES.get(qtype, str(qtype))
            item = newest.get(same)
            if item is None or item["first"] - ts > 300:
                if len(out) >= limit:
                    newest.pop(same, None)
                    continue
                item = newest[same] = {"ts": ts, "client": client, "ip": ip, "name": name, "types": [], "status": state,
                                       "reason": reason, "ms": ms, "count": 0}
                out.append(item)
            item["first"], item["count"] = ts, item["count"] + 1
            if qtype not in item["types"]:
                item["types"].append(qtype)
        for item in out:
            item["types"].sort()
            item["client"] = name_of(item["client"], [item["ip"]])
        return out


# --- Unbound ----------------------------------------------------------------

class Upstream(asyncio.DatagramProtocol):
    """Sender forespørgsler til Unbound og parrer svarene. Prøver igen, hvis Unbound er ved at starte."""

    def __init__(self, host, port, timeout=8.0):
        self.host, self.port, self.timeout = host, port, timeout
        self.pending, self.transport = {}, None

    async def start(self):
        await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, remote_addr=(self.host, self.port))

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) < 12:
            return
        entry = self.pending.get(data[0] << 8 | data[1])
        # Et ugyldigt opslag afviser Unbound med kun en header, altså uden spørgsmålet
        refused = len(data) == 12 and data[3] & 15
        if entry and not entry[0].done() and (refused or data[12:len(entry[1]) + 12].lower() == entry[1]):
            entry[0].set_result(data)

    def error_received(self, exc):
        # "Connection refused": Unbound kører ikke lige nu. Lad alle ventende prøve igen
        for future, _question in list(self.pending.values()):
            if not future.done():
                future.set_exception(ConnectionError(str(exc)))

    async def _udp(self, buf, q, timeout):
        for _ in range(20):
            qid = secrets.randbelow(65536)
            if qid not in self.pending:
                break
        else:
            raise ConnectionError("too many queries at once")
        future = asyncio.get_running_loop().create_future()
        self.pending[qid] = (future, bytes(buf[12:q.qend]).lower())
        try:
            self.transport.sendto(struct.pack("!H", qid) + bytes(buf[2:]))
            return await asyncio.wait_for(future, timeout)
        finally:
            self.pending.pop(qid, None)

    async def _tcp(self, buf):
        # Ny forbindelse hver gang: en genbrugt kan være lukket af Unbound i mellemtiden
        reader, writer = await asyncio.open_connection(self.host, self.port)
        try:
            writer.write(struct.pack("!H", len(buf)) + bytes(buf))
            await writer.drain()
            size = struct.unpack("!H", await reader.readexactly(2))[0]
            return await reader.readexactly(size)
        finally:
            writer.close()

    async def ask(self, buf, q, tcp):
        deadline = time.monotonic() + self.timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise asyncio.TimeoutError()
            try:
                if tcp:
                    reply = await asyncio.wait_for(self._tcp(buf), left)
                else:
                    reply = await self._udp(buf, q, left)
                if len(reply) == 12:
                    return make_reply(buf, q, reply[3] & 15)
                return bytes(buf[:2]) + reply[2:]
            except (OSError, asyncio.IncompleteReadError):
                await asyncio.sleep(min(0.25, max(0.0, left)))


class Unbound:
    """Starter Unbound og genstarter den, hvis den stopper."""

    SOCKET = "/run/unhole-unbound.sock"     # den samme som i unbound.conf
    STEPS = (16, 33, 66, 131, 262, 524, 1049)   # ms. Unbound tæller i potenser af 2

    def __init__(self, conf):
        self.conf, self.restarts, self.proc, self.since = conf, 0, None, 0
        self.planned = False

    async def run(self):
        delay = 0.1
        while True:
            started = time.monotonic()
            try:
                self.proc = await asyncio.create_subprocess_exec("unbound", "-d", "-p", "-c", self.conf)
                self.since = time.time()
                log.info("Unbound started (pid %d)", self.proc.pid)
                code = await self.proc.wait()
                if self.planned:
                    self.planned = False
                    continue
                log.error("Unbound stopped with code %s", code)
            except OSError as e:
                log.error("Could not start Unbound: %s", e)
            self.proc = None
            self.restarts += 1
            # Med det samme første gang, men længere pauser, hvis den bliver ved med at stoppe
            if time.monotonic() - started > 60:
                delay = 0.1
            await asyncio.sleep(delay)
            delay = min(delay * 4, 30)

    def control(self, command):
        """Spørg Unbound på samme måde som unbound-control."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect(self.SOCKET)
            s.sendall(b"UBCT1 %s\n" % command.encode())
            with s.makefile(encoding="utf-8", errors="replace") as f:
                text = f.read()
        if not text or text.startswith("error"):
            raise OSError(text.strip() or "empty answer")
        return text

    def overview(self):
        """Tal siden Unbound sidst startede. stats_noreset læser dem uden at nulstille."""
        out = {"running": bool(self.proc), "restarts": self.restarts, "error": ""}
        try:
            version = re.search(r"^version: (\S+)", self.control("status"), re.M)
            raw = dict(line.split("=", 1) for line in self.control("stats_noreset").splitlines() if "=" in line)
            n = {k: float(v) for k, v in raw.items()}
        except (OSError, ValueError) as e:
            log.warning("Could not get statistics from Unbound: %s", e)
            out["error"] = "Unbound does not give its statistics right now"
            return out
        get = lambda key: round(n.get(key, 0))
        times = [0] * (len(self.STEPS) + 1)
        for key, count in n.items():
            if key.startswith("histogram."):
                seconds, micro = key.split(".to.")[1].split(".")
                upper = int(seconds) * 1000 + int(micro) / 1000
                times[sum(upper > step + 1 for step in self.STEPS)] += round(count)
        nodata = get("num.answer.rcode.nodata")
        out.update(
            version=version[1] if version else "", uptime=get("time.up"), queries=get("total.num.queries"),
            cached=get("total.num.cachehits"), prefetch=get("total.num.prefetch"), expired=get("total.num.expired"),
            waiting=get("total.requestlist.current.all"), average=n.get("total.recursion.time.avg", 0) * 1000,
            median=n.get("total.recursion.time.median", 0) * 1000, steps=self.STEPS, times=times,
            answers={"ok": get("num.answer.rcode.NOERROR") - nodata, "nodata": nodata, "nxdomain": get("num.answer.rcode.NXDOMAIN"),
                     "servfail": get("num.answer.rcode.SERVFAIL"), "secure": get("num.answer.secure"), "bogus": get("num.answer.bogus")},
            names=get("msg.cache.count"), records=get("rrset.cache.count"),
            memory=get("mem.cache.message") + get("mem.cache.rrset"))
        return out

    def restart(self):
        if self.proc:
            self.planned = True
            self.proc.terminate()

    async def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()


class Alarms:
    """Giv besked, når noget har været galt et stykke tid, og igen, når det er i orden."""

    def __init__(self):
        self.since, self.told = {}, {}      # nøgle: hvornår det begyndte / (teksten, der blev sendt, giv besked når løst)

    def check(self, server, now=None):
        now, problems = now or time.time(), server.problems()
        self.since = {key: self.since.get(key, now) for key in problems}
        messages = [(key, "problem", "Problem", text) for key, (text, wait, _fixed) in problems.items()
                    if key not in self.told and now - self.since[key] >= wait]
        messages += [(key, "fixed", "Fixed", text) for key, (text, fixed) in self.told.items() if key not in problems]
        for key, event, title, text in messages:
            if event == "fixed" and not self.told[key][1]:
                del self.told[key]
                continue
            if server.cfg["notify"]:
                try:
                    send_notice(server.cfg["notify"], event, title=notice(server.cfg, title), text=text)
                except ValueError as e:
                    server.notify_error = str(e)
                    return      # prøves igen om lidt
                log.info("Told: %s", text)
            if event == "fixed":
                del self.told[key]
            else:
                self.told[key] = (text, problems[key][2])


class Updates:
    """Har Alpine nyere pakker, fx Unbound og OpenSSL, end dem i billedet, eller er der en nyere Python i samme serie?"""

    def __init__(self, root="/"):
        self.root, self.found, self.error = root, [], ""
        self.last = time.monotonic() - 86400 + 600     # første gang ti minutter efter start

    def file(self, *path):
        return os.path.join(self.root, *path)

    def due(self):
        return os.path.exists(self.file("lib", "apk", "db", "installed")) and time.monotonic() - self.last > 86400

    @staticmethod
    def fetch(url):
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "unhole"}), timeout=30) as r:
            return r.read(50 << 20)

    @staticmethod
    def packages(text):
        """{navn: version} fra Alpines egne lister."""
        out, name = {}, None
        for line in text.splitlines():
            if line.startswith("P:"):
                name = line[2:]
            elif line.startswith("V:") and name:
                out[name] = line[2:]
            elif not line:
                name = None
        return out

    def check(self):
        self.last = time.monotonic()
        try:
            with open(self.file("lib", "apk", "db", "installed"), encoding="utf-8") as f:
                installed = self.packages(f.read())
            with open(self.file("etc", "apk", "arch"), encoding="utf-8") as f:
                arch = f.read().strip()
            with open(self.file("etc", "apk", "repositories"), encoding="utf-8") as f:
                repos = [line.strip().rstrip("/") for line in f if line.strip().startswith(("http://", "https://"))]
            latest = {}
            for repo in repos:
                with tarfile.open(fileobj=io.BytesIO(self.fetch("%s/%s/APKINDEX.tar.gz" % (repo, arch)))) as index:
                    latest.update(self.packages(index.extractfile("APKINDEX").read().decode("utf-8", "replace")))
            # Den nyeste udgave i en gren er altid den, der står i listen, så en anden udgave er nyere
            found = ["%s %s → %s" % (name, version, latest[name]) for name, version in sorted(installed.items())
                     if latest.get(name, version) != version]
            newest = json.loads(self.fetch("https://endoflife.date/api/python/%d.%d.json" % sys.version_info[:2]))["latest"]
            if tuple(map(int, newest.split("."))) > sys.version_info[:3]:
                found.append("Python %s → %s" % (platform.python_version(), newest))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError, http.client.HTTPException) as e:
            self.error = str(e) or type(e).__name__
            log.warning("Could not check for updates: %s", self.error)
            self.last -= 86400 - 3600   # igen om en time
            return
        if found != self.found and found:
            log.info("Updates for the image: %s", ", ".join(found))
        self.found, self.error = found, ""


class RootCheck:
    """Kan vi tale med de rigtige rodservere? Omdirigerer en firewall eller udbyder DNS, svarer en anden i deres sted.
    Så kan Unbound ikke slå noget op, og brugeren ser kun SERVFAIL."""

    ROOTS = [(ip, 53) for ip in ("198.41.0.4", "192.36.148.17", "193.0.14.129", "199.7.83.42",
                                 "2001:503:ba3e::2:30", "2001:7fe::53", "2001:7fd::1", "2001:500:9f::42")]
    REDIRECTED = ("Another DNS server answers instead of the root servers, so names cannot be looked up. A firewall, "
                  "the router or the internet provider redirects DNS. Make an exception for this machine")
    SILENT = ("The root servers do not answer, so names cannot be looked up. The internet is down, or something blocks "
              "DNS on port 53 for this machine")

    def __init__(self):
        self.error, self.last = "", -1e9

    def due(self):
        return time.monotonic() - self.last > (25 if self.error else 600)

    def ask(self, timeout=3):
        """Spørg efter rodzonen uden at bede om hjælp til opslaget. Kun en ægte rodserver svarer selv for den (AA)."""
        query, sockets, answers = os.urandom(2) + struct.pack("!5H", 0, 1, 0, 0, 0) + b"\0" + struct.pack("!2H", 6, 1), [], []
        try:
            for address in self.ROOTS:
                s = socket.socket(socket.AF_INET6 if ":" in address[0] else socket.AF_INET, socket.SOCK_DGRAM)
                sockets.append(s)
                try:
                    s.connect(address)      # så kommer kun svar fra den adresse igennem
                    s.send(query)
                except OSError:
                    sockets.pop().close()
            end, waiting = time.monotonic() + timeout, list(sockets)
            while waiting and time.monotonic() < end:
                for s in select.select(waiting, [], [], max(0, end - time.monotonic()))[0]:
                    waiting.remove(s)
                    try:
                        reply = s.recv(4096)
                    except OSError:
                        continue
                    if len(reply) >= 12 and reply[:2] == query[:2]:
                        answers.append(bool(reply[2] & 4))
        finally:
            for s in sockets:
                s.close()
        return self.SILENT if not answers else "" if all(answers) else self.REDIRECTED

    def refresh(self):
        """Returnerer True, når en omdirigering er væk igen."""
        self.last, old = time.monotonic(), self.error
        try:
            self.error = self.ask()
        except OSError as e:
            log.warning("Could not check the root servers: %s", e)
            return False
        if self.error != old:
            if self.error:
                log.warning(self.error)
            else:
                log.info("The root servers answer again")
        return old == self.REDIRECTED and not self.error


# --- DNS-server -------------------------------------------------------------

IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)


class UDPSocket:
    """UDP-socket, som svarer fra netop den adresse, der blev spurgt.

    En server med flere IPv6-adresser ville ellers kunne svare fra en anden, og så smider klienten svaret væk.
    """

    def __init__(self, family, host, port, handler):
        self.family, self.handler = family, handler
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        if family == socket.AF_INET6:
            self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.pktinfo = hasattr(self.sock, "recvmsg") and sys.platform.startswith("linux")
        if self.pktinfo:
            if family == socket.AF_INET6:
                self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
            else:
                self.sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        self.sock.bind((host, port))
        self.loop = asyncio.get_running_loop()
        self.loop.add_reader(self.sock.fileno(), self.readable)

    def readable(self):
        for _ in range(64):
            try:
                if self.pktinfo:
                    data, anc, _flags, addr = self.sock.recvmsg(4096, 256)
                else:
                    data, addr = self.sock.recvfrom(4096)
                    anc = []
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                continue
            self.handler(data, addr, functools.partial(self.reply, addr, anc))

    def reply(self, addr, anc, data):
        try:
            if not self.pktinfo:
                self.sock.sendto(data, addr)
                return
            out = []
            for level, kind, info in anc:
                if level == socket.IPPROTO_IPV6 and kind == socket.IPV6_PKTINFO:
                    out.append((level, kind, info))
                elif level == socket.IPPROTO_IP and kind == IP_PKTINFO:
                    # ifindex, adressen pakken ramte, (modtager udelades)
                    out.append((level, kind, struct.pack("=I4s4s", 0, info[4:8], b"\0" * 4)))
            self.sock.sendmsg([data], out, 0, addr)
        except OSError as e:
            log.debug("Could not answer %s: %s", addr[0], e)

    def close(self):
        self.loop.remove_reader(self.sock.fileno())
        self.sock.close()


class Server:
    def __init__(self, cfg, stats, upstream, neighbours=None):
        self.cfg, self.stats, self.upstream = cfg, stats, upstream
        self.neighbours = neighbours or Neighbours()
        self.neighbours.known = stats.known()
        self.unbound = None
        self.paused_until = 0.0
        self.updating = False
        self.tried, self.tried_id = -1e9, None
        self.tasks, self.sockets, self.tcp, self.tcp_clients = set(), [], [], 0
        self.loop = None
        self.gravity = Gravity(os.path.join(cfg.dir, "gravity.bin"))
        self.kea = Kea(cfg)
        self.sync = Sync(cfg)
        self.cert = Certificate(cfg)
        self.roots = RootCheck()
        self.notify_error = ""
        self.alarms, self.updates = Alarms(), Updates()
        self.reload()

    def reload(self, gravity=False):
        if gravity:
            self.gravity = Gravity(os.path.join(self.cfg.dir, "gravity.bin"))
        with self.cfg.lock:
            self.policy = Policy(self.cfg, self.gravity, self.kea.hosts)
            self.allow_from = [ipaddress.ip_network(n, strict=False) for n in self.cfg["allow_from"]]
        for bad in self.policy.bad:
            log.warning("Skipped invalid regex: %s", bad)

    def name_of(self, client, ips):
        """Dit eget navn til enheden, ellers det fra netværket."""
        own = next((self.policy.names[who] for who in (client, *ips) if who in self.policy.names), None)
        if own:
            return own
        reverse = self.policy.reverse
        for ip in ips:
            host = reverse.get(ip) or self.neighbours.name(ip, reverse)
            if host:
                return host
        for ip, mac in list(self.neighbours.table.items()):
            if mac == client and ip in reverse:
                return reverse[ip]
        return self.policy.mac_names.get(client) or (ips[0] if ips else client)

    def may_ask(self, ip):
        """Svar kun eget netværk, så serveren ikke kan misbruges udefra."""
        addr = ipaddress.ip_address(ip)
        return ip in self.neighbours.table or addr.is_private or addr.is_loopback or self.neighbours.on_link(ip) or any(
            addr.version == n.version and addr in n for n in self.allow_from)

    async def answer(self, buf, ip, tcp, scope=0):
        """Svaret på én forespørgsel, eller None hvis den skal ignoreres."""
        start = time.perf_counter()
        ip = clean_ip(ip)
        if len(buf) < 12 or buf[2] & 0x80:
            return None
        if ip not in self.neighbours.table and not ipaddress.ip_address(ip).is_loopback:
            await self.neighbours.learn(ip, scope)
        mac = self.neighbours.mac(ip)
        if not self.may_ask(ip):
            return None
        if buf[2] & 0x78:
            return error_reply(buf, NOTIMP)
        try:
            q = parse_query(buf)
        except DNSError:
            return error_reply(buf, FORMERR)

        policy = self.policy
        status, reason, reply = "ok", "", None
        local = policy.local(q, self.neighbours) if q.qclass == 1 else None
        if local:
            status, reply = "local", make_reply(buf, q, *local)
        else:
            mask = policy.client_mask(ip, mac)
            active = time.time() >= self.paused_until
            verdict = policy.decide(q.name, mask) if active else ""
            if not verdict:
                try:
                    reply = await self.upstream.ask(buf, q, tcp)
                except (asyncio.TimeoutError, OSError) as e:
                    status, reason = "error", "no answer from Unbound" if not str(e) else str(e)
                    reply = make_reply(buf, q, SERVFAIL)
                else:
                    if reply[3] & 15 == SERVFAIL:
                        status, reason = "error", "SERVFAIL"
                    if verdict is None:
                        for target in cname_targets(reply):
                            verdict = policy.decide(target, mask)
                            if verdict:
                                verdict = "alias %s (%s)" % (target, verdict)
                                break
            if verdict:
                status, reason = "blocked", verdict
                rdata = {A: b"\0" * 4, AAAA: b"\0" * 16}.get(q.qtype)
                reply = make_reply(buf, q, NOERROR, [(q.name, q.qtype, BLOCK_TTL, rdata)] if rdata else [])
        # Maskinens egne opslag, fx Dockers healthcheck hvert minut, er ikke en klient
        if not ipaddress.ip_address(ip).is_loopback:
            self.stats.add(time.time(), mac or ip, ip, q.name, q.qtype, status, reason,
                           (time.perf_counter() - start) * 1000)
        return reply

    def on_udp(self, data, addr, send):
        if len(self.tasks) >= 2000:
            return
        async def work():
            try:
                reply = await self.answer(data, addr[0], False, addr[3] if len(addr) == 4 else 0)
                if reply:
                    send(reply)
            except Exception:
                log.exception("Error in a query")
        task = self.loop.create_task(work())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def on_tcp(self, reader, writer):
        if self.tcp_clients >= 200:
            writer.close()
            return
        self.tcp_clients += 1
        peer = writer.get_extra_info("peername")
        try:
            while True:
                size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 30))[0]
                data = await asyncio.wait_for(reader.readexactly(size), 10)
                reply = await self.answer(data, peer[0], True, peer[3] if len(peer) == 4 else 0)
                if not reply:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            self.tcp_clients -= 1
            writer.close()

    async def start(self, port, hosts=("0.0.0.0", "::")):
        self.loop = asyncio.get_running_loop()
        await self.upstream.start()
        for host in hosts:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            try:
                self.sockets.append(UDPSocket(family, host, port, self.on_udp))
                self.tcp.append(await asyncio.start_server(self.on_tcp, host, port, family=family))
            except OSError as e:
                if family == socket.AF_INET:
                    raise
                log.warning("IPv6 is not available: %s", e)

    async def update(self):
        """Byg blokeringsfilen i en egen proces og skift den ind."""
        if self.updating:
            return
        self.updating = True
        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, os.path.abspath(__file__), "--data", self.cfg.dir, "--update")
            if await proc.wait() == 0:
                await self.loop.run_in_executor(None, self.reload, True)
        finally:
            self.updating = False

    def update_names(self):
        if self.kea.refresh():
            self.reload()

    def report_devices(self):
        """Giv besked om enheder, der ikke har været på netværket før. Virker det ikke, prøves igen i et døgn."""
        try:
            waiting, now = self.stats.untold(), time.time()
            if not waiting:
                return
            # Det første døgn er alle enheder nye for os, og det er der ingen, der vil høre om
            learning = now - min(self.stats.first_seen().values()) < 86400
            fresh = [client for client, first in waiting.items() if now - first < 86400]
            if self.cfg["notify"] and fresh and not learning:
                ips = self.stats.devices()
                if self.kea.active and any(not self.has_name(client, ips.get(client, [])) for client in fresh):
                    self.update_names()     # navnet kom sammen med adressen, så det er der allerede
                send_notice(self.cfg["notify"], "new_device", title=notice(self.cfg, "New device"), devices=[
                    {"name": self.name_of(client, ips.get(client, [])), "mac": client, "ips": ips.get(client, [])}
                    for client in fresh])
                log.info("Told about %d new device(s)", len(fresh))
            self.notify_error = ""
            self.stats.note((client, first, first, 1) for client, first in waiting.items())
        except ValueError as e:
            if str(e) != self.notify_error:
                log.warning("Could not tell about a new device: %s", e)
            self.notify_error = str(e)
        except sqlite3.Error as e:
            log.error("Statistics: %s", e)

    def problems(self):
        """Det, der er galt lige nu: {nøgle: (tekst, sekunder før der gives besked, giv også besked, når det er løst)}."""
        me, out, now = socket.gethostname(), {}, time.time()
        def add(key, wait, text, *args, fixed=True):
            out[key] = (notice(self.cfg, text, *args), wait, fixed)
        if self.roots.error:
            add("roots", 300, "{0} cannot look up names: the root servers do not answer" if self.roots.error == RootCheck.SILENT
                else "{0} cannot look up names: another DNS server answers instead of the root servers", me)
        if self.cert.error:
            add("cert", 3600, "{0} cannot renew its certificate: {1}", me, self.cert.error)
        if self.unbound and self.unbound.restarts:
            add("unbound %d" % self.unbound.restarts, 0, "Unbound on {0} stopped and was started again", me, fixed=False)
        if self.updates.found:
            add("updates " + " ".join(self.updates.found), 0, "{0} can be updated: {1}. Build unhole again to get it", me,
                ", ".join(self.updates.found), fixed=False)
        if self.sync.url:
            if self.sync.error:
                add("sync", 300, "{0} cannot reach the main server: {1}", me, self.sync.error)
            return out
        failed = sorted({urllib.parse.urlsplit(x["url"]).hostname or x["url"] for x in self.gravity.info["lists"]
                         if x["status"] not in ("downloaded", "unchanged")})
        if failed:
            add("lists", 0, "Lists could not be downloaded: {0}", ", ".join(failed))
        if self.kea.lasting_error():
            add("kea", 0, "{0} cannot get names from OPNsense: {1}", me, self.kea.lasting_error())
        for ip, seen in list(self.sync.followers.items()):
            if now - seen > 300:
                add("follower " + ip, 0, "{0} has stopped syncing from the main server", self.policy.reverse.get(ip, ip))
        return out

    def has_name(self, client, ips):
        return self.name_of(client, ips) not in (client, *ips)

    async def housekeeping(self):
        while True:
            await self.neighbours.refresh(30)
            await self.loop.run_in_executor(None, self.stats.merge, dict(self.neighbours.table))
            now = datetime.datetime.now()
            age = time.time() - self.gravity.info["time"]
            # Missede vi natten, hentes listerne ved først givne lejlighed. Efter en fejl ventes en time
            wanted = lists_id(self.cfg)
            changed = self.gravity.info.get("id") != wanted
            due = changed or age > 36 * 3600 or (now.hour == self.cfg["update_hour"] and age > 7200)
            if due and (self.tried_id != wanted or time.monotonic() - self.tried > 3600) and not self.updating:
                self.tried, self.tried_id = time.monotonic(), wanted
                task = self.loop.create_task(self.update())
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)
            if self.kea.due():
                await self.loop.run_in_executor(None, self.update_names)
            if not self.sync.url:
                await self.loop.run_in_executor(None, self.report_devices)
            if self.updates.due():
                await self.loop.run_in_executor(None, self.updates.check)
            await self.loop.run_in_executor(None, self.alarms.check, self)
            if self.roots.due() and await self.loop.run_in_executor(None, self.roots.refresh) and self.unbound:
                self.unbound.restart()      # den husker ellers de forkerte svar i op til et kvarter
            await asyncio.sleep(30)

    async def follow(self):
        while True:
            if self.sync.url:
                await self.loop.run_in_executor(None, self.sync.pull, self)
            await asyncio.sleep(10)


# --- Webside ----------------------------------------------------------------

def load_secret(path, value=None):
    """Læser en hemmelighed, og laver den første gang."""
    if not os.path.exists(path):
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(value or secrets.token_urlsafe(24))
        except FileExistsError:
            pass
    with open(path, encoding="utf-8") as f:
        secret = f.read().strip()
    if not secret:
        raise SystemExit("%s is empty - delete the file, and a new one will be made" % path)
    return secret


def load_password(cfg):
    path = os.path.join(cfg.dir, "password")
    if not os.environ.get("UNHOLE_PASSWORD"):
        log.info("The password for the web page is in %s", path)
    return os.environ.get("UNHOLE_PASSWORD") or load_secret(path, secrets.token_urlsafe(12))


def rule_name(rule):
    """(navn, gælder også underdomæner). En rigtig regex vises, som den er."""
    if rule.get("kind", "exact") == "exact":
        return rule["domain"].lower().rstrip("."), False
    simple = SIMPLE_REGEX.match(rule["domain"])
    return (simple.group(1).replace("\\", "").lower(), True) if simple else (rule["domain"], False)


def rule_key(rule):
    return rule["domain"], rule["action"], rule.get("kind", "exact")


def client_key(who):
    """MAC-adresser skrives på flere måder. Alt andet skal være en IP-adresse eller et net."""
    who = who.strip().lower().replace("-", ":")
    if MAC_RE.match(who):
        return who
    net = ipaddress.ip_network(who, strict=False)
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def groups_of(item_groups, names):
    """Navnene på de grupper, der gælder. Ingen angivelse betyder den første."""
    return [g for i, g in enumerate(names) if group_mask(item_groups, names) >> i & 1]


def own_name(policy, device):
    return next((policy.names[who] for who in (device["id"], *device["ips"]) if who in policy.names), "")


def device_overview(server):
    """Enheder, der er kommet til for nylig, med den nyeste først."""
    ips, out = server.stats.devices(), []
    for client, first in server.stats.first_seen(time.time() - NEW_DAYS * 86400).items():
        device = {"id": client, "name": server.name_of(client, ips.get(client, [])), "ips": ips.get(client, []), "first": first,
                  "random": bool(int(client[:2], 16) & 2)}      # adressen er fundet på og ikke givet af en fabrik
        out.append(dict(device, label=own_name(server.policy, device)))
    return {"devices": out, "notify": server.cfg["notify"], "error": server.notify_error}


def take_devices(server, devices):
    """Enheder, som en anden server har set. Svaret er, hvornår de første gang var på netværket."""
    if not all(MAC_RE.match(client) for client in devices):
        raise ValueError("Invalid address")
    server.stats.note((client.lower(), float(first), float(first), 0) for client, first in devices.items())
    known = server.stats.first_seen()
    return {"devices": {client: known[client.lower()] for client in devices}}


def is_link(url):
    try:
        parts = urllib.parse.urlsplit(url)
        fine = parts.scheme in ("http", "https") and parts.hostname and parts.port != 0
    except ValueError:
        fine = False
    return bool(fine and len(url) <= 2000 and url.isascii() and url.isprintable() and " " not in url)


# Beskeder til telefonen. Websiden oversætter selv, men en besked skal være på dansk, når den sendes
NOTICE_DA = {
    "New device": "Ny enhed",
    "Problem": "Problem",
    "Fixed": "Løst",
    "Test": "Prøve",
    "This is a test from unhole": "Dette er en prøve fra unhole",
    "{0} cannot look up names: the root servers do not answer": "{0} kan ikke slå navne op: rodserverne svarer ikke",
    "{0} cannot look up names: another DNS server answers instead of the root servers":
        "{0} kan ikke slå navne op: en anden DNS-server svarer i stedet for rodserverne",
    "{0} cannot renew its certificate: {1}": "{0} kan ikke forny sit certifikat: {1}",
    "Unbound on {0} stopped and was started again": "Unbound på {0} stoppede og blev startet igen",
    "{0} can be updated: {1}. Build unhole again to get it": "{0} kan opdateres: {1}. Byg unhole igen for at få det",
    "{0} cannot reach the main server: {1}": "{0} kan ikke nå hovedserveren: {1}",
    "Lists could not be downloaded: {0}": "Lister kunne ikke hentes: {0}",
    "{0} cannot get names from OPNsense: {1}": "{0} kan ikke hente navne fra OPNsense: {1}",
    "{0} has stopped syncing from the main server": "{0} er holdt op med at hente fra hovedserveren",
}


TEST_NOTICE = "This is a test from unhole"


def notice(cfg, text, *args):
    return (NOTICE_DA.get(text, text) if cfg["notify_lang"] == "da" else text).format(*args)


def send_notice(url, event, devices=(), title="", text=""):
    """Sender en besked til en webhook, fx i Home Assistant. Giver en ValueError, hvis den ikke kom frem."""
    def describe(d):
        ip = next((ip for ip in d["ips"] if "." in ip), d["ips"][0] if d["ips"] else "")
        return d["name"] + (" (%s)" % ip if ip not in ("", d["name"]) else "")
    text = text or ", ".join(map(describe, devices))
    body = {"event": event, "title": title or "unhole", "message": text or "unhole", "devices": list(devices)}
    request = urllib.request.Request(url, data=json.dumps(body, ensure_ascii=False).encode("utf-8"), method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "unhole"})
    try:
        # Aldrig via en proxy: modtageren er som regel på samme netværk
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5):
            pass
    except urllib.error.HTTPError as e:
        raise ValueError("The webhook answered HTTP %d" % e.code) from None
    except (OSError, http.client.HTTPException) as e:
        raise ValueError("The webhook does not answer: %s" % (getattr(e, "reason", "") or e or type(e).__name__)) from None


def set_notify(server, url, lang="en"):
    """Gem adressen på en webhook, når en prøve er kommet frem. En tom adresse slår beskeder fra."""
    url, lang = url.strip(), "da" if lang == "da" else "en"
    if url:
        if not is_link(url):
            raise ValueError("The address must be a link that starts with http:// or https://")
        words = {"notify_lang": lang}
        send_notice(url, "test", title=notice(words, "Test"), text=notice(words, TEST_NOTICE))
    with server.cfg.lock:
        server.cfg.data.update(notify=url, notify_lang=lang)
        server.cfg.save()
    server.notify_error = ""
    return True


def group_overview(server):
    """Alt, hvad websiden skal bruge for at vise og ændre grupper."""
    cfg, policy, seen = server.cfg, server.policy, server.stats.devices()
    with cfg.lock:
        names, known = list(cfg["groups"]), {client_key(who): groups for who, groups in cfg["clients"].items()}
        lists = [{"url": x["url"], "type": x.get("type", "block"), "enabled": x.get("enabled", True),
                  "groups": groups_of(x.get("groups"), names)} for x in cfg["lists"]]
    owner = {ip: client for client, ips in seen.items() if client not in known for ip in ips}
    devices, shown = [], set()
    for who, groups in known.items():
        client = owner.get(who, who)
        ips = seen.get(client, [])
        shown.add(client)
        name = policy.names.get(who, who) if "/" in who else server.name_of(client, ips if MAC_RE.match(who) else [who, *ips])
        devices.append({"id": who, "name": name, "ips": ips, "groups": groups_of(groups, names), "own": True})
    for client, ips in seen.items():
        if client not in shown:
            mask = policy.client_mask(ips[0], client)
            devices.append({"id": client, "name": server.name_of(client, ips), "ips": ips, "own": False,
                            "groups": [g for i, g in enumerate(names) if mask >> i & 1]})
    for d in devices:
        d["label"] = own_name(policy, d)
    devices.sort(key=lambda d: (d["name"] == d["id"], d["name"]))
    return {"groups": names, "devices": devices, "lists": lists}


def save_config(server):
    server.cfg.save()
    server.reload()


def change_group(server, action, name, new="", copy=""):
    """Opret, omdøb eller slet en gruppe."""
    cfg = server.cfg
    with cfg.lock:
        names = cfg["groups"]
        if action in ("add", "rename"):
            wanted = " ".join((name if action == "add" else new).split())
            if not 0 < len(wanted) <= 40 or not wanted.isprintable():
                raise ValueError("The name must be 1-40 characters")
            if wanted.lower() in [g.lower() for g in names if action == "add" or g != name]:
                raise ValueError("There is already a group called %s" % wanted)
        if (copy if action == "add" else name) not in [*names, ""]:
            return False
        items = [*cfg["lists"], *cfg["domains"]]
        if action == "add":
            for item in items:
                if copy and copy in groups_of(item.get("groups"), names):
                    item["groups"] = [*groups_of(item.get("groups"), names), wanted]
            names.append(wanted)
        elif action == "rename":
            change = lambda groups: groups and [wanted if g == name else g for g in groups]
            for item in items:
                if "groups" in item:
                    item["groups"] = change(item["groups"])
            cfg.data["clients"] = {who: change(groups) for who, groups in cfg["clients"].items()}
            names[names.index(name)] = wanted
        elif action == "remove":
            if name == names[0]:
                raise ValueError("%s applies to all new devices and cannot be deleted" % name)
            for item in items:
                if item.get("groups"):
                    item["groups"] = [g for g in item["groups"] if g != name]
            for who, groups in cfg["clients"].items():
                if groups and name in groups:
                    # En enhed må ikke miste al blokering, bare fordi dens eneste gruppe forsvinder
                    cfg["clients"][who] = [g for g in groups if g != name] or [names[0]]
            names.remove(name)
        else:
            return False
        save_config(server)
    return True


def change_member(server, kind, item, group, on):
    """Slå én gruppe til eller fra for en enhed, en regel eller en liste."""
    cfg = server.cfg
    with cfg.lock:
        names = cfg["groups"]
        if group not in names:
            return False
        toggle = lambda groups: [g for g in names if (on if g == group else g in groups)]
        if kind == "client":
            who = client_key(item)
            found = [k for k in cfg["clients"] if client_key(k) == who]
            if found:
                now = groups_of(cfg["clients"][found[0]], names)
            else:
                ips = server.stats.devices().get(who, []) if MAC_RE.match(who) else [who.partition("/")[0]]
                mask = server.policy.client_mask(ips[0], who) if ips else 1
                now = [g for i, g in enumerate(names) if mask >> i & 1]
            for k in found:
                del cfg["clients"][k]
            cfg["clients"][who] = toggle(now)
        else:
            rows, key = {"rule": (cfg["domains"], rule_key), "list": (cfg["lists"], list_key)}[kind]
            found = [x for x in rows if key(x) == key(item)]
            for x in found:
                x["groups"] = toggle(groups_of(x.get("groups"), names))
            if not found:
                return False
        save_config(server)
    return True


def forget_client(server, who):
    """Enheden mister sit navn og følger igen den første gruppe eller det net, den er på."""
    who = client_key(who)
    with server.cfg.lock:
        found = False
        for field in ("clients", "names"):
            keep = {k: v for k, v in server.cfg[field].items() if client_key(k) != who}
            found = found or len(keep) < len(server.cfg[field])
            server.cfg.data[field] = keep
        if found:
            save_config(server)
    return found


def name_client(server, who, name):
    """Dit eget navn til en enhed på websiden. Et tomt navn fjerner det igen."""
    who, name = client_key(who), " ".join(name.split())
    if len(name) > 60 or not name.isprintable():
        raise ValueError("The name can be at most 60 characters")
    with server.cfg.lock:
        same = {who, *(server.stats.devices().get(who, []) if MAC_RE.match(who) else [])}
        names = {k: v for k, v in server.cfg["names"].items() if client_key(k) not in same}
        if name:
            names[who] = name
        server.cfg.data["names"] = names
        save_config(server)
    return True


HOST_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*(?!\d+$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def local_name(name):
    name = name.strip().lower().rstrip(".")
    if not HOST_RE.match(name):
        raise ValueError("Invalid name: %s" % (name or "(empty)"))
    return name


def record_overview(server):
    """Lokale navne: dine egne, som kan fjernes, og dem fra OPNsense."""
    cfg, policy = server.cfg, server.policy
    out = []
    with cfg.lock:
        for line in cfg["hosts"]:
            ip, *names = line.split()
            out.append({"names": names, "target": ip, "kind": "host", "line": line})
        for line in cfg["cnames"]:
            parts = [p.strip() for p in line.split(",")]
            end = -2 if parts[-1].isdigit() else -1
            out.append({"names": parts[:end], "target": parts[end], "kind": "alias", "line": line})
    for line in server.kea.hosts:
        if not line.startswith("#"):
            ip, *names = line.split()
            # Et navn, du selv har givet en anden adresse, bliver ikke brugt herfra
            used = [n for n in names if ipaddress.ip_address(ip) in policy.forward.get(n.lower(), [])]
            if used:
                out.append({"names": used, "target": ip, "kind": "dhcp"})
    return sorted(out, key=lambda r: (r["kind"] == "dhcp", r["names"][:1], r["target"]))


def add_record(server, name, target):
    """Et navn med en IP-adresse som mål er en adresse. Med et andet navn som mål er det et alias."""
    name, target, cfg = local_name(name), target.strip(), server.cfg
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        ip = None
    if ip is not None and (getattr(ip, "scope_id", None) or ip.is_unspecified or ip.is_multicast):
        raise ValueError("This address cannot be used: %s" % target)
    with cfg.lock:
        policy = server.policy
        own = {h.lower().rstrip(".") for line in cfg["hosts"] for h in line.split()[1:]}
        if name in policy.alias:
            raise ValueError("%s is already an alias for %s. Remove it first" % (name, policy.alias[name]))
        if ip is not None:
            # DHCP's adresser viger for dine egne, så kun dine egne kan være der i forvejen
            same = [a for a in policy.forward.get(name, []) if name in own and a.version == ip.version]
            if ip in same:
                raise ValueError("%s already points to %s" % (name, ip))
            cfg["hosts"].append("%s %s" % (ip, name))
            save_config(server)
            if same:
                return {"note": "%s now has several addresses: %s" % (name, ", ".join(map(str, [*same, ip])))}
            return True
        target = local_name(target)
        if name in own:
            raise ValueError("%s already has an address. Remove it first" % name)
        end = target
        for _ in range(8):
            if end == name:
                raise ValueError("An alias cannot point to itself")
            end = policy.alias.get(end, end)
        if end not in policy.forward:
            raise ValueError("unhole does not know %s. An alias must point to a name on the list" % target)
        cfg["cnames"].append("%s,%s" % (name, target))
        save_config(server)
    return True


def remove_record(server, kind, line):
    field = {"host": "hosts", "alias": "cnames"}[kind]
    with server.cfg.lock:
        keep = [x for x in server.cfg[field] if x != line]
        if len(keep) == len(server.cfg[field]):
            return False
        before = server.policy
        server.cfg.data[field] = keep
        save_config(server)
        # Aliaser, der nu peger ud i ingenting, bliver spurgt ude i byen som alle andre navne
        gone = sorted(a for a, t in server.policy.alias.items() if t in before.forward and t not in server.policy.forward)
    return {"note": "These aliases no longer work: " + ", ".join(gone)} if gone else True


def change_list(server, action, url, kind):
    """Tilføj, fjern eller slå en liste til og fra. Blokeringsfilen bygges igen bagefter, men det, der er slået fra,
    holder op med at gælde med det samme."""
    url, cfg = url.strip(), server.cfg
    if action not in ("add", "remove", "on", "off") or kind not in ("block", "allow"):
        return False
    with cfg.lock:
        same = [x for x in cfg["lists"] if list_key(x) == (url, kind)]
        if action == "add":
            if not is_link(url):
                raise ValueError("The address must be a link that starts with http:// or https://")
            if same:
                raise ValueError("This list is already there")
            cfg["lists"].append({"url": url, "type": kind, "enabled": True, "groups": [cfg["groups"][0]]})
        elif not same:
            return False
        elif action == "remove":
            # En server helt uden lister ligner en ny og tom, og så ville nummer to holde op med at følge den
            if len(same) == len(cfg["lists"]):
                raise ValueError("The last list cannot be removed. Turn it off instead")
            cfg.data["lists"] = [x for x in cfg["lists"] if list_key(x) != (url, kind)]
        else:
            for x in same:
                x["enabled"] = action == "on"
        save_config(server)
    if server.loop and server.loop.is_running():
        asyncio.run_coroutine_threadsafe(server.update(), server.loop)
    return True


def set_rules(server, rules):
    server.cfg.data["domains"] = rules
    save_config(server)


def change_rule(server, domain, action, tree):
    """Tillad eller blokér et domæne. En tidligere regel for præcis det samme erstattes."""
    domain = domain.strip().lower().rstrip(".")
    if action not in ("allow", "deny") or not DOMAIN_RE.match(domain):
        raise ValueError("Invalid domain")
    rule = {"domain": domain, "action": action, "groups": list(server.cfg["groups"])}
    if tree:
        rule.update(domain=r"(\.|^)%s$" % domain.replace(".", r"\."), kind="regex")
    with server.cfg.lock:
        set_rules(server, [d for d in server.cfg["domains"] if rule_name(d) != (domain, tree)] + [rule])
        if action == "deny" and server.policy.decide(domain, 1) == "":
            return {"note": "The rule is saved, but another rule allows %s, and allowed always wins" % domain}
    return True


def remove_rule(server, domain, action, kind):
    with server.cfg.lock:
        rules = server.cfg["domains"]
        keep = [d for d in rules if rule_key(d) != (domain, action, kind)]
        if len(keep) == len(rules):
            return False
        set_rules(server, keep)
    return True


def make_web(server, password):
    """Uden adgangskode (None) er det Home Assistant, der har logget brugeren ind. Se home_assistant_web()."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 30
        nonce = None

        def log_message(self, *args):
            pass

        def send(self, code, body, ctype="application/json; charset=utf-8", extra=()):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY" if password is not None else "SAMEORIGIN"), *extra):
                self.send_header(k, v)
            if self.nonce:
                self.send_header("X-Unhole-Signature", signature(server.sync.key(), self.nonce, code, body))
            self.end_headers()
            self.wfile.write(body)

        def from_server(self, body=b""):
            """Er kaldet signeret af en anden unhole?"""
            self.nonce = server.sync.verify(self.headers.get("X-Unhole-Sync", ""), self.command, self.path, body,
                                            clean_ip(self.client_address[0]))
            return self.nonce is not None

        def allowed(self):
            if password is None:
                return True
            kind, _, value = self.headers.get("Authorization", "").partition(" ")
            try:
                given = base64.b64decode(value).decode("utf-8").partition(":")[2] if kind.lower() == "basic" else ""
            except ValueError:
                given = ""
            if hmac.compare_digest(given.encode(), password.encode()):
                return True
            if given:
                time.sleep(1)
            self.send(401, {"error": "Log in"}, extra=[("WWW-Authenticate", 'Basic realm="unhole"')])
            return False

        def to_https(self):
            """Kommer du med det navn, certifikatet gælder for, så brug det. Med en IP-adresse virker siden som før."""
            host = self.headers.get("Host", "").partition(":")[0].lower()
            if isinstance(self.connection, ssl.SSLSocket) or not server.cert.context or not (
                    {host, "*." + host.partition(".")[2]} & set(server.cert.names)):
                return False
            port = server.cfg["https_port"]
            self.send(302, b"", extra=[("Location", "https://%s%s/" % (host, "" if port == 443 else ":%d" % port))])
            return True

        def do_GET(self):
            if self.path == "/api/sync":
                if not self.from_server():
                    self.send(401, {"error": "Invalid signature"})
                elif server.sync.url:
                    self.send(409, {"error": "it follows another server itself"})
                else:
                    self.send(200, server.sync.export(server))
                return
            if self.path == "/" and self.to_https():
                return
            if not self.allowed():
                return
            url = urllib.parse.urlsplit(self.path)
            args = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
            if url.path == "/":
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    self.send(200, f.read(), "text/html; charset=utf-8")
            elif url.path == "/api/summary":
                hours = 168 if args.get("hours") == "168" else 24
                data = server.stats.summary(hours, server.name_of)
                u = server.unbound
                data.update(gravity=server.gravity.n, lists=server.gravity.info["lists"],
                            names=len(server.policy.forward), names_error=server.kea.lasting_error(),
                            cert_error=server.cert.error, dns_error=server.roots.error,
                            sync=server.sync.status(), updates=server.updates.found,
                            updated=server.gravity.info["time"], updating=server.updating,
                            paused=max(0, round(server.paused_until - time.time())),
                            unbound={"running": bool(u and u.proc), "restarts": u.restarts if u else 0})
                self.send(200, data)
            elif url.path == "/api/queries":
                self.send(200, server.stats.recent(server.name_of, args.get("search", "")[:100], args.get("status", "")))
            elif url.path == "/api/live":
                after = args.get("after", "")
                self.send(200, server.stats.live(server.name_of, int(after) if re.fullmatch("[0-9]{1,18}", after) else 0))
            elif url.path == "/api/unbound" and server.unbound:
                self.send(200, server.unbound.overview())
            elif url.path == "/api/devices":
                self.send(200, device_overview(server))
            elif url.path == "/api/groups":
                self.send(200, group_overview(server))
            elif url.path == "/api/records":
                self.send(200, record_overview(server))
            elif url.path == "/api/domains":
                self.send(200, [dict(d, kind=d.get("kind", "exact"), shown=rule_name(d)[0], tree=rule_name(d)[1],
                                     groups=groups_of(d.get("groups"), server.cfg["groups"]))
                                for d in server.cfg["domains"]])
            else:
                self.send(404, {"error": "Not found"})

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", 0))
            except ValueError:
                size = -1
            if not 0 <= size < 10000:
                self.send(413, {"error": "Too large"})
                return
            raw = self.rfile.read(size)
            if self.headers.get("X-Unhole-Sync"):
                if not self.from_server(raw):
                    self.send(401, {"error": "Invalid signature"})
                    return
            else:
                if not self.allowed():
                    return
                # Headeren kan ikke sættes af fremmede sider uden CORS, så de kan ikke sende kommandoer i dit navn
                if self.headers.get("X-Unhole") != "1":
                    self.send(403, {"error": "X-Unhole is missing"})
                    return
            try:
                body = json.loads(raw or b"{}")
                result = self.forward(body) if server.sync.url else self.run_command(body)
            except OSError as e:
                self.send(502, {"error": "The main server does not answer: %s" % getattr(e, "reason", e)})
                return
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                self.send(400, {"error": str(e)})
                return
            if not result:
                self.send(404, {"error": "Not found"})
            else:
                self.send(200, {"ok": True, **(result if isinstance(result, dict) else {})})

        def forward(self, body):
            """Ændringer hører til på hovedserveren. Send dem derhen, og hent resultatet med det samme."""
            if self.nonce:
                raise ValueError("this server follows another one itself")
            if self.path == "/api/update":
                return self.run_command(body)
            try:
                answer = server.sync.call(self.path, body)
            except OSError:
                if self.path == "/api/pause":
                    return self.run_command(body)   # pause skal virke, også når hovedserveren er nede
                raise
            server.sync.pull(server)
            return answer

        def run_command(self, body):
            if self.path == "/api/pause":
                seconds = max(0, min(86400, int(body["seconds"])))
                server.paused_until = time.time() + seconds if seconds else 0.0
            elif self.path == "/api/update":
                asyncio.run_coroutine_threadsafe(server.update(), server.loop)
            elif self.path == "/api/domain":
                return change_rule(server, body["domain"], body["action"], bool(body.get("tree")))
            elif self.path == "/api/rule/remove":
                return remove_rule(server, body["domain"], body["action"], body["kind"])
            elif self.path == "/api/group":
                return change_group(server, body["action"], body["name"], body.get("new", ""), body.get("copy", ""))
            elif self.path == "/api/list":
                return change_list(server, body["action"], body["url"], body["type"])
            elif self.path == "/api/member":
                return change_member(server, body["kind"], body["id"], body["group"], bool(body["on"]))
            elif self.path == "/api/client/forget":
                return forget_client(server, body["id"])
            elif self.path == "/api/client/name":
                return name_client(server, body["id"], body["name"])
            elif self.path == "/api/devices":
                return self.nonce is not None and take_devices(server, body["devices"])
            elif self.path == "/api/notify":
                return set_notify(server, body["url"], body.get("lang", "en"))
            elif self.path == "/api/record":
                return add_record(server, body["name"], body["target"])
            elif self.path == "/api/record/remove":
                return remove_record(server, body["kind"], body["line"])
            else:
                return False
            return True

    return Handler


# --- App i Home Assistant ---------------------------------------------------

def home_assistant_options(cfg):
    """Det, der er udfyldt på appens side i Home Assistant, gælder frem for config.json."""
    with open(os.path.join(cfg.dir, "options.json"), encoding="utf-8") as f:
        options = {k: str(v or "").strip() for k, v in json.load(f).items()}
    url, ca = options.get("opnsense_url", "").rstrip("/"), options.get("opnsense_ca", "")
    if ca:
        # Feltet i Home Assistant har kun én linje, så linjeskiftene er væk
        found = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", ca, re.S)
        try:
            pem = ssl.DER_cert_to_PEM_cert(base64.b64decode("".join((found.group(1) if found else ca).split()), validate=True))
            ssl.create_default_context(cadata=pem)
        except (ValueError, ssl.SSLError):
            log.warning("The OPNsense certificate in the configuration cannot be read")
            ca = ""
        else:
            write_atomic(os.path.join(cfg.dir, "opnsense-ca.pem"), pem.encode())
    if url:
        write_atomic(os.path.join(cfg.dir, "opnsense.key"), ("key=%s\nsecret=%s\n" % (
            options.get("opnsense_key", ""), options.get("opnsense_secret", ""))).encode(), 0o600)
    cfg.data["opnsense"] = dict(cfg["opnsense"], url=url, domain=options.get("opnsense_domain", ""),
                                ca_cert="opnsense-ca.pem" if ca else "")
    cfg.save()


def home_assistant_web(server, token, api="http://supervisor", only=None):
    """Websiden i Home Assistants menu. Home Assistant tjekker, hvem du er, og sender kun administratorer videre.
    Derfor må ingen andre end Home Assistant selv kunne komme ind ad denne vej."""
    request = urllib.request.Request(api + "/addons/self/info", headers={"Authorization": "Bearer " + token})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as r:
        info = json.loads(r.read())["data"]
    only = only or socket.gethostbyname("supervisor")

    class Web(ThreadingHTTPServer):
        daemon_threads = True

        def verify_request(self, request, client_address):
            return clean_ip(client_address[0]) == only

    web = Web((info["ip_address"], info["ingress_port"]), make_web(server, None))
    threading.Thread(target=web.serve_forever, daemon=True).start()
    log.info("The web page is ready in Home Assistant")
    return web


async def home_assistant(server, token):
    """Home Assistant kan være optaget, mens den starter. DNS skal virke imens."""
    web = None
    try:
        while True:
            if not web:
                try:
                    web = await server.loop.run_in_executor(None, home_assistant_web, server, token)
                except (OSError, ValueError, KeyError, TypeError) as e:
                    log.warning("Could not open the web page in Home Assistant, trying again: %s", e)
            await asyncio.sleep(5 if not web else 3600)
    finally:
        if web:
            web.shutdown()
            web.server_close()


# --- Import fra Pi-hole -----------------------------------------------------

def import_pihole(cfg, base, password=None):
    """Erstatter lister, regler, grupper, klienter og lokale navne med dem fra en Pi-hole v6."""
    base, headers = base.rstrip("/"), {"User-Agent": "unhole"}
    if base.endswith("/admin"):
        base = base[:-6]

    def call(path, method="GET", body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(base + "/api/" + path, data=data, method=method, headers=headers)
        with urllib.request.urlopen(request, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}

    if password:
        headers["X-FTL-SID"] = call("auth", "POST", {"password": password})["session"]["sid"]
    try:
        groups = [g for g in call("groups")["groups"] if g["enabled"]]
        groups.sort(key=lambda g: g["id"])
        names = {g["id"]: g["name"] for g in groups}
        pick = lambda item: [names[i] for i in item["groups"] if i in names]
        lists = [{"url": x["address"], "type": x["type"], "enabled": x["enabled"], "groups": pick(x)}
                 for x in call("lists")["lists"]]
        domains, skipped = [], []
        for d in call("domains")["domains"]:
            if d["kind"] == "regex" and ";" in d["domain"]:
                skipped.append(d["domain"])     # Pi-holes egne tilføjelser, fx ;querytype=
                continue
            domains.append({"domain": d["domain"], "action": d["type"], "kind": d["kind"],
                            "enabled": d["enabled"], "groups": pick(d)})
        clients = {c["client"]: pick(c) for c in call("clients")["clients"]}
        dns = call("config/dns")["config"]["dns"]
    finally:
        if password:
            call("auth", "DELETE")
    if 0 not in names:
        raise SystemExit("The Default group is disabled in Pi-hole - enable it and try again")
    with cfg.lock:
        cfg.data.update(groups=[g["name"] for g in groups], lists=lists, domains=domains, clients=clients,
                        hosts=dns["hosts"], cnames=dns["cnameRecords"])
        cfg.save()
    log.info("Imported: %d lists, %d rules, %d clients, %d local names, %d aliases",
             len(lists), len(domains), len(clients), len(dns["hosts"]), len(dns["cnameRecords"]))
    for s in skipped:
        log.warning("Not supported, skipped: %s", s)


# --- Opstart ----------------------------------------------------------------

def own_addresses(cfg, host, family=0):
    """Spørg unhole på denne maskine. Er navnet blokeret, spørges Unbound, for det er unhole selv, der skal bruge det."""
    out = []
    for qtype, version in ((A, socket.AF_INET), (AAAA, socket.AF_INET6)):
        for port in (cfg["dns_port"], cfg["upstream_port"]) if family in (0, version) else ():
            try:
                ask = os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + write_name(host.rstrip(".").lower())
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(9)     # lidt længere end unhole selv venter på Unbound
                    s.connect(("127.0.0.1", port))
                    s.send(ask + struct.pack("!2H", qtype, 1))
                    reply = s.recv(4096)
            except (OSError, ValueError, DNSError):
                break
            found = [ipaddress.ip_address(raw) for raw in records(reply, qtype)] if reply[:2] == ask[:2] else []
            if not any(ip.is_unspecified for ip in found):
                out += map(str, found)
                break
    return out


def use_own_dns(cfg, busy=None):
    """Lad unhole slå navne op hos sig selv. Maskinens egen DNS kan være en anden server, der er slukket.
    busy er den tråd, der selv skal svare på opslagene og derfor ikke kan vente på dem."""
    system = socket.getaddrinfo

    def lookup(host, port, family=0, type=0, proto=0, flags=0):     # pylint: disable=redefined-builtin
        ips = []
        if isinstance(host, str) and "." in host and threading.get_ident() != busy:     # uden punktum er det fx localhost
            try:
                ipaddress.ip_address(host.split("%")[0])
            except ValueError:
                ips = own_addresses(cfg, host, family)
        if ips:
            return [found for ip in ips for found in system(ip, port, family, type, proto, flags)]
        return system(host, port, family, type, proto, flags)

    socket.getaddrinfo = lookup


async def serve(cfg, conf):
    token = os.environ.get("SUPERVISOR_TOKEN")
    if token:
        home_assistant_options(cfg)
    stats = Stats(os.path.join(cfg.dir, "stats.db"), cfg["retention_days"])
    server = Server(cfg, stats, Upstream("127.0.0.1", cfg["upstream_port"]))
    server.unbound = Unbound(conf)
    server.sync.key()   # laver nøglen første gang, så den er klar til den næste server
    try:
        await server.start(cfg["dns_port"])
    except OSError as e:
        stats.stop()
        raise SystemExit("Port %d: %s. Is another DNS server, such as AdGuard Home, running on this machine?"
                         % (cfg["dns_port"], e.strerror or e)) from None
    use_own_dns(cfg, threading.get_ident())
    web = None
    if token:
        page = home_assistant(server, token)
        log.info("DNS on port %d, %d domains on the lists", cfg["dns_port"], server.gravity.n)
    else:
        handler = make_web(server, load_password(cfg))
        web = ThreadingHTTPServer(("", cfg["web_port"]), handler)
        web.daemon_threads = True
        threading.Thread(target=web.serve_forever, daemon=True).start()
        page = server.cert.run(handler)
        log.info("DNS on port %d, web page on port %d, %d domains on the lists",
                 cfg["dns_port"], cfg["web_port"], server.gravity.n)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        server.loop.add_signal_handler(sig, stop.set)
    jobs = [asyncio.create_task(server.unbound.run()), asyncio.create_task(server.housekeeping()),
            asyncio.create_task(server.follow()), asyncio.create_task(page),
            asyncio.create_task(stop.wait())]
    # Dør en af opgaverne uventet, stopper vi, så Docker kan starte forfra
    done, _ = await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
    for job in jobs:
        job.cancel()
    await server.unbound.stop()
    if web:
        web.shutdown()
    stats.stop()
    for job in done:
        if job.exception():
            raise job.exception()


def main():
    p = argparse.ArgumentParser(description="DNS blocking on top of Unbound")
    p.add_argument("--data", default=os.environ.get("UNHOLE_DATA", os.path.join(HERE, "data")))
    p.add_argument("--unbound-conf", default=os.path.join(HERE, "unbound.conf"))
    p.add_argument("--import-pihole", metavar="URL", help="password, if there is one, in PIHOLE_PASSWORD")
    p.add_argument("--setup-opnsense", nargs=2, metavar=("URL", "DOMAIN"), help="asks for the API key")
    p.add_argument("--setup-cert", nargs="+", metavar="NAME", help="gets a certificate, asks for a Cloudflare API token")
    p.add_argument("--follow", metavar="URL", help="asks for the key in data/sync.key on the server to follow")
    p.add_argument("--update", action="store_true")
    args = p.parse_args()
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    cfg = Config(args.data)
    if args.import_pihole:
        import_pihole(cfg, args.import_pihole, os.environ.get("PIHOLE_PASSWORD"))
    elif args.setup_opnsense:
        setup_opnsense(cfg, *args.setup_opnsense)
    elif args.setup_cert:
        use_own_dns(cfg)
        setup_cert(cfg, args.setup_cert)
    elif args.follow:
        setup_follow(cfg, args.follow)
    elif args.update:
        use_own_dns(cfg)
        sys.exit(0 if build_gravity(cfg) else 1)
    else:
        asyncio.run(serve(cfg, args.unbound_conf))


if __name__ == "__main__":
    main()
