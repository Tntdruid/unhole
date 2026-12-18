#!/usr/bin/env python3
"""Tests af unhole mod en falsk Unbound. Kræver ikke netværk, Unbound eller root."""
import ast
import asyncio
import base64
import functools
import io
import http.server
import json
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import unhole  # noqa: E402

PC, TV = "f8:e4:3b:00:00:01", "04:b9:e3:00:00:02"


def query(name, qtype=1, qid=0x1234, edns=False, name_bytes=None):
    out = struct.pack("!6H", qid, 0x0100, 1, 0, 0, int(edns)) + (name_bytes or unhole.write_name(name))
    out += struct.pack("!2H", qtype, 1)
    return out + (b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b"")


def parse(reply):
    """(rcode, [(type, rdata)])"""
    _id, flags, qd, an, _ns, _ar = struct.unpack_from("!6H", reply)
    pos, out = 12, []
    for _ in range(qd):
        pos = unhole.read_name(reply, pos)[1] + 4
    for _ in range(an):
        pos = unhole.read_name(reply, pos)[1]
        rtype, _c, _t, n = struct.unpack_from("!HHIH", reply, pos)
        out.append((rtype, reply[pos + 10:pos + 10 + n]))
        pos += 10 + n
    return flags & 15, out


class FakeUnbound(asyncio.DatagramProtocol):
    """Svarer 192.0.2.1 på alt. alias.test er en CNAME til et sporingsdomæne."""

    def __init__(self):
        self.asked = []

    def connection_made(self, transport):
        self.transport = transport

    def build(self, data):
        q = unhole.parse_query(data)
        self.asked.append(q.name)
        if data[2] & 2 or data[6:10] != b"\0" * 4:    # som Unbound: ugyldigt, og så er kun headeren med i svaret
            return data[:2] + b"\x81\x01" + b"\0" * 8
        answers = [(q.name, 1, 60, b"\xc0\0\2\1")]
        if q.name == "alias.test":
            answers.insert(0, (q.name, 5, 60, unhole.write_name("tracker.example")))
        return unhole.make_reply(data, q, 0, answers)

    def datagram_received(self, data, addr):
        self.transport.sendto(self.build(data), addr)

    async def tcp(self, reader, writer):
        n = struct.unpack("!H", await reader.readexactly(2))[0]
        reply = self.build(await reader.readexactly(n))
        writer.write(struct.pack("!H", len(reply)) + reply)
        writer.close()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def aio(fn):
    @functools.wraps(fn)
    def run(self):
        loop = asyncio.SelectorEventLoop()
        try:
            loop.run_until_complete(asyncio.wait_for(fn(self), 20))
        finally:
            loop.close()
    return run


class Base(unittest.TestCase):
    config = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.cfg = unhole.Config(self.tmp.name)
        self.cfg.data.update(lists=[], **self.config)

    def gravity(self, *lists):
        """Byg en rigtig blokeringsfil ud fra (tekst, ekstra felter)."""
        self.cfg.data["lists"] = [dict(extra, url="http://x/%d" % i) for i, (_t, extra) in enumerate(lists)]
        texts = {"http://x/%d" % i: t for i, (t, _e) in enumerate(lists)}
        real, unhole.download = unhole.download, lambda url, base: (texts[url], "downloaded")
        try:
            self.assertTrue(unhole.build_gravity(self.cfg))
        finally:
            unhole.download = real
        return unhole.Gravity(os.path.join(self.tmp.name, "gravity.bin"))


class Packets(unittest.TestCase):
    def test_bad_packets_raise_dnserror(self):
        loop = b"\0\1\1\0\0\1\0\0\0\0\0\0\xc0\x0c\0\1\0\1"
        for bad in (b"", b"\0" * 11, loop, query("a.dk")[:-3], query("", name_bytes=b"\x3fabc")):
            with self.assertRaises(unhole.DNSError):
                unhole.parse_query(bad)

    def test_random_garbage_never_crashes(self):
        for _ in range(3000):
            data = b"\0\1\1\0\0\1\0\1\0\0\0\0" + os.urandom(40)
            try:
                unhole.parse_query(data)
            except unhole.DNSError:
                pass
            unhole.cname_targets(data)

    def test_names_round_trip_in_lower_case(self):
        self.assertEqual(unhole.parse_query(query("WwW.Eksempel.DK")).name, "www.eksempel.dk")

    def test_reverse(self):
        self.assertEqual(unhole.reverse_ip("19.1.10.10.in-addr.arpa"), "10.10.1.19")
        self.assertEqual(unhole.reverse_ip("1." + "0." * 27 + "8.e.f.ip6.arpa"[0:0] + "0.0.0.0.ip6.arpa"), "::1")
        self.assertIsNone(unhole.reverse_ip("1.10.in-addr.arpa"))


class Lists(Base):
    def test_formats(self):
        text = """# kommentar
        ! kommentar
        0.0.0.0 ads.example.com tracker.example.com # bemærkning
        127.0.0.1 localhost
        ::1 ip6-localhost
        Plain.Example.net
        *.wild.example
        ||abp.example^
        ||abp2.example^$important
        ||betinget.example^$third-party
        @@||god.example^
        https://phish.example/sti
        1.2.3.4
        side.example###reklame
        side.example##.banner > div
        side.example#@#.banner
        side.example#?#div:has(.ad)
        0.0.0.0 kommentar.example ## bemærkning
        <html>fejlside</html>"""
        self.assertEqual(list(unhole.parse_list(text)), [
            ("=", "ads.example.com"), ("=", "tracker.example.com"), ("=", "plain.example.net"),
            ("*", "wild.example"), ("*", "abp.example"), ("*", "abp2.example"), ("@", "god.example"),
            ("=", "kommentar.example")])

    def test_gravity_exact_tree_and_groups(self):
        self.cfg.data["groups"] = ["Default", "TV"]
        g = self.gravity(("a.example\nfaelles.example", {}), ("||b.example^\nfaelles.example", {"groups": ["TV"]}))
        p = unhole.Policy(self.cfg, g)
        self.assertEqual(g.n, 3)
        self.assertEqual(p.decide("a.example", 1), "list")
        self.assertIsNone(p.decide("sub.a.example", 1), "hosts-lister gælder kun det præcise navn")
        self.assertIsNone(p.decide("a.example", 2))
        self.assertEqual(p.decide("x.y.b.example", 2), "list")
        self.assertIsNone(p.decide("notb.example", 2))
        self.assertTrue(p.decide("faelles.example", 1) and p.decide("faelles.example", 2))
        # Andre grupper virker med det samme, uden at filen bygges igen
        before = unhole.lists_id(self.cfg)
        self.cfg.data["lists"][0]["groups"] = ["TV"]
        self.cfg.data["lists"][1]["enabled"] = False
        p = unhole.Policy(self.cfg, g)
        self.assertEqual([bool(p.decide("a.example", m)) for m in (0, 1, 2)], [False, False, True])
        self.assertIsNone(p.decide("x.b.example", 2))
        self.cfg.data["lists"][1]["enabled"] = True
        self.assertEqual(unhole.lists_id(self.cfg), before)

    def test_many_lists_in_many_combinations(self):
        texts = ["\n".join("d%d.example" % i for i in range(1, 70000) if i >> bit & 1) for bit in range(17)]
        p = unhole.Policy(self.cfg, self.gravity(*[(t, {}) for t in texts]))
        self.assertTrue(p.decide("d69999.example", 1) and p.decide("d1.example", 1))
        self.assertIsNone(p.decide("d70000.example", 1))

    def test_list_exceptions_and_allow_lists(self):
        g = self.gravity(("||a.example^\n@@||ok.a.example^\nb.example", {}), ("b.example", {"type": "allow"}))
        p = unhole.Policy(self.cfg, g)
        self.assertEqual(p.decide("a.example", 1), "list")
        self.assertEqual(p.decide("x.ok.a.example", 1), "")
        self.assertEqual(p.decide("b.example", 1), "")

    def test_empty_result_keeps_old_file(self):
        self.gravity(("a.example", {}))
        self.cfg.data["lists"] = [{"url": "ftp://nej"}]
        self.assertFalse(unhole.build_gravity(self.cfg))
        self.assertEqual(unhole.Gravity(os.path.join(self.tmp.name, "gravity.bin")).n, 1)

    def test_web_addresses_only_block_whole_sites(self):
        text = """https://svindel.example/
http://login.bank.example.test
HTTPS://Store.Example:8443/ fundet i dag
https://app.example/#/login
https://docs.google.com/forms/d/e/1/viewform
https://docs.google.com/document/d/2
https://butik.example/wp-content/bank.html
https://s.example/?id=7
https://bruger:kode@skjult.example/
http://192.0.2.7/
https://[vrøvl/
https://
plain.example
"""
        self.assertEqual(list(unhole.parse_list(text)), [("=", d) for d in (
            "svindel.example", "login.bank.example.test", "store.example", "app.example", "skjult.example", "plain.example")])

    def test_broken_answer_does_not_stop_the_other_lists(self):
        answers = [b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\na.example\nb.example\n",
                   b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\na.example\n",
                   b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\na.example\n", b"noget sludder\r\n\r\n"]
        with socket.create_server(("127.0.0.1", 0)) as s:
            def serve():
                for answer in answers:
                    c = s.accept()[0]
                    c.recv(4096)
                    c.sendall(answer)
                    c.close()
            threading.Thread(target=serve, daemon=True).start()
            got = [unhole.download("http://127.0.0.1:%d/" % s.getsockname()[1], os.path.join(self.tmp.name, "x")) for _ in answers]
        self.assertEqual([text for text, _ in got], ["a.example\nb.example\n"] * 4, "en halv liste må ikke erstatte en hel")
        self.assertEqual([status for _, status in got[:2]], ["downloaded", "the download was cut off, using the old one"])
        self.assertTrue(all("using the old one" in status for _, status in got[2:]), got)

    def test_files_of_removed_lists_are_deleted(self):
        cache = os.path.join(self.tmp.name, "lists")
        os.makedirs(cache)
        keep = [unhole.hashlib.sha256(u.encode()).hexdigest()[:20] + ".txt" for u in ("http://x/0", "http://x/1")]
        for name in (*keep, "gammel.txt", "gammel.json"):
            with open(os.path.join(cache, name), "w", encoding="utf-8"):
                pass
        self.gravity(("a.example\n", {}), ("b.example\n", {"enabled": False}))
        self.assertEqual(sorted(os.listdir(cache)), sorted(keep))

    def test_download_keeps_old_list_on_error(self):
        state = {"code": 200, "body": b"a.example\n"}

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                code = 304 if state["code"] == 200 and self.headers.get("If-None-Match") == "x" else state["code"]
                self.send_response(code)
                if code == 200:
                    self.send_header("ETag", state.get("etag", "x"))
                self.end_headers()
                if code != 304:
                    self.wfile.write(state["body"])

            def log_message(self, *a):
                pass
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        url, base = "http://127.0.0.1:%d/" % web.server_port, os.path.join(self.tmp.name, "l")
        self.assertEqual(unhole.download(url, base), ("a.example\n", "downloaded"))
        self.assertEqual(unhole.download(url, base), ("a.example\n", "unchanged"))
        state["code"] = 500
        self.assertEqual(unhole.download(url, base), ("a.example\n", "HTTP 500, using the old one"))
        with open(base + ".json", "w") as f:
            f.write("{}")
        state.update(code=200, body=b"<html>vedligeholdelse</html>")
        self.assertEqual(unhole.download(url, base)[0], "a.example\n")


class Rules(Base):
    def policy(self, *domains, **extra):
        self.cfg.data.update(domains=list(domains), **extra)
        return unhole.Policy(self.cfg, unhole.Gravity("findes-ikke"))

    def test_simple_regex_becomes_tree(self):
        for rx in (r"(^|\.)ads\-1\.example\.com$", r"(\.|^)ads\-1\.example\.com$", r"^(.+\.)??ads-1\.example\.com$"):
            p = self.policy({"domain": rx, "action": "deny", "kind": "regex"})
            self.assertEqual(p.regex["deny"], [], rx)
            self.assertTrue(p.decide("ads-1.example.com", 1) and p.decide("x.ads-1.example.com", 1))
            self.assertIsNone(p.decide("xads-1.example.com", 1))

    def test_other_regexes(self):
        p = self.policy({"domain": r"^adse?rv(er?|ice)?s?[0-9]*[-.]", "action": "deny", "kind": "regex"},
                        {"domain": r"^x[[:digit:]]+\.", "action": "deny", "kind": "regex"},
                        {"domain": "(", "action": "deny", "kind": "regex"})
        self.assertTrue(p.decide("adserver3.example", 1) and p.decide("x12.example", 1))
        self.assertIsNone(p.decide("www.adserver.example", 1))
        self.assertEqual(len(p.bad), 1)

    def test_allow_beats_deny(self):
        p = self.policy({"domain": r"(^|\.)example\.com$", "action": "deny", "kind": "regex"},
                        {"domain": "ok.example.com", "action": "allow"})
        self.assertTrue(p.decide("example.com", 1))
        self.assertEqual(p.decide("ok.example.com", 1), "")

    def test_client_groups_by_mac_and_network(self):
        p = self.policy(groups=["Default", "TV"], clients={TV.upper(): ["TV"], "10.0.0.0/24": ["Default", "TV"]})
        self.assertEqual(p.client_mask("10.0.0.9", TV), 2)
        self.assertEqual(p.client_mask("10.0.0.9", None), 3)
        self.assertEqual(p.client_mask("fe80::1", PC), 1)


class NeighbourTests(unittest.TestCase):
    def test_one_device_many_addresses(self):
        n = unhole.Neighbours()
        n.table = n.parse("10.10.1.19 dev ens18 lladdr %s REACHABLE\nfe80::8cbf dev ens18 lladdr %s STALE\n"
                          "fe80::1 dev ens18 lladdr %s router REACHABLE\n10.10.1.50 dev ens18 FAILED\n" % (PC, PC.upper(), TV))
        self.assertEqual(n.table, {"10.10.1.19": PC, "fe80::8cbf": PC, "fe80::1": TV})
        self.assertEqual(n.name("fe80::8cbf", {"10.10.1.19": "pc.lan"}), "pc.lan")
        self.assertIsNone(n.name("fe80::1", {"10.10.1.19": "pc.lan"}))

    def test_networks(self):
        n = unhole.Neighbours()
        n.networks = n.parse_networks("1: lo    inet 127.0.0.1/8 scope host lo\n"
                                      "2: ens18    inet 10.10.1.4/24 brd 10.10.1.255 scope global ens18\n"
                                      "2: ens18    inet6 2001:db8:1::4/64 scope global dynamic\n")
        self.assertTrue(n.on_link("10.10.1.9") and n.on_link("2001:db8:1::beef") and n.on_link("fe80::1"))
        self.assertFalse(n.on_link("2001:db8:2::1") or n.on_link("127.0.0.1") or n.on_link("10.10.2.1"))

    @aio
    async def test_new_address_is_learned_once(self):
        """En ny IPv6-adresse skal kendes allerede ved første opslag, også når der kommer flere på én gang."""
        n, state, probes = unhole.Neighbours(), {"neigh": ""}, []
        n.read = lambda: state["neigh"]
        n.read_networks = lambda: "2: e inet6 2001:db8::4/64 scope global"

        def probe(ip, scope):
            probes.append((ip, scope))
            if ip.endswith("5"):
                state["neigh"] = "2001:db8::5 dev e lladdr %s REACHABLE" % PC
        n.probe = probe
        await asyncio.gather(*(n.learn("2001:db8::5", 2) for _ in range(5)))
        self.assertEqual((n.mac("2001:db8::5"), probes), (PC, [("2001:db8::5", 2)]))
        await n.learn("2001:db8::6")
        await n.learn("2001:db8::6")
        await n.learn("2a00::1")
        self.assertEqual(len(probes), 2, "ukendte prøves højst én gang i minuttet, fremmede net slet ikke")
        # Svarer enheden først bagefter, må der ikke gå et minut, før den kendes
        state["neigh"] = "2001:db8::6 dev e lladdr %s REACHABLE" % TV
        n.last -= 2
        await n.learn("2001:db8::6")
        self.assertEqual((n.mac("2001:db8::6"), len(probes)), (TV, 2))
        await n.learn("2001:db8::4")
        self.assertEqual(len(probes), 2, "egen adresse har ingen nabo at spørge")

    def test_address_is_remembered_after_restart(self):
        n = unhole.Neighbours()
        n.known = {"2001:db8::5": PC, "2001:db8::6": PC}
        n.table = {"2001:db8::6": TV}
        self.assertEqual((n.mac("2001:db8::5"), n.mac("2001:db8::6")), (PC, TV), "det, Linux ser nu, vinder")

    def test_stray_addresses_join_their_device(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        stats, now = unhole.Stats(os.path.join(tmp.name, "stats.db"), 7), time.time()
        for client, ip, ago in ((PC, "fd00::1", 50), ("fd00::1", "fd00::1", 9), ("fd00::2", "fd00::2", 8), ("fd00::3", "fd00::3", 7),
                                (TV, "10.0.0.2", 6)):
            stats.add(now - ago, client, ip, "a.example", 1, "ok", "", 1.0)
        stats.stop()
        stats.merge({"fd00::1": PC, "fd00::2": TV, "10.0.0.2": TV})
        self.assertEqual({k: sorted(v) for k, v in stats.devices().items()},
                         {PC: ["fd00::1"], TV: ["10.0.0.2", "fd00::2"], "fd00::3": ["fd00::3"]})
        self.assertEqual({c["client"]: c["total"] for c in stats.summary(24, lambda client, ips: client)["clients"]},
                         {PC: 2, TV: 2, "fd00::3": 1})
        self.assertEqual(stats.known(), {"fd00::1": PC, "fd00::2": TV})


class ServerTests(Base):
    config = {"domains": [{"domain": "ads.example", "action": "deny"}, {"domain": "tracker.example", "action": "deny"}],
              "hosts": ["10.10.1.19 pc.lan pc", "fd00::19 pc.lan pc"], "cnames": ["web.lan,pc.lan"]}

    async def server(self, unbound=True):
        loop = asyncio.get_running_loop()
        self.up_port, self.port = free_port(), free_port()
        self.fake = FakeUnbound()
        if unbound:
            await self.start_fake()
        self.stats = unhole.Stats(os.path.join(self.tmp.name, "stats.db"), 7)
        self.addCleanup(self.stats.stop)
        neighbours = unhole.Neighbours()
        neighbours.read = neighbours.read_networks = lambda: ""
        neighbours.probe = lambda ip, scope: None
        neighbours.table = {"10.10.1.19": PC, "2001:db8::1": PC, "2001:db8::2": TV}
        self.s = unhole.Server(self.cfg, self.stats, unhole.Upstream("127.0.0.1", self.up_port, 2), neighbours)
        await self.s.start(self.port, ("127.0.0.1",))
        self.assertIs(self.s.loop, loop)

    async def start_fake(self):
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: self.fake, local_addr=("127.0.0.1", self.up_port))
        self.fake_tcp = await asyncio.start_server(self.fake.tcp, "127.0.0.1", self.up_port)

    async def ask(self, name, qtype=1, ip="127.0.0.1", **kw):
        return parse(await self.s.answer(query(name, qtype, **kw), ip, False))

    @aio
    async def test_real_udp_and_tcp(self):
        await self.server()
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.setblocking(False)
            c.connect(("127.0.0.1", self.port))
            c.send(query("www.example", qid=77))
            reply = await asyncio.wait_for(loop.sock_recv(c, 4096), 5)
        self.assertEqual(reply[:2], b"\0\x4d")
        self.assertEqual(parse(reply), (0, [(1, b"\xc0\0\2\1")]))
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        for name, ip in (("www.example", b"\xc0\0\2\1"), ("ads.example", b"\0" * 4)):   # samme forbindelse to gange
            w.write(struct.pack("!H", len(query(name))) + query(name))
            size = struct.unpack("!H", await r.readexactly(2))[0]
            self.assertEqual(parse(await r.readexactly(size)), (0, [(1, ip)]))
        w.close()

    @aio
    async def test_blocking(self):
        await self.server()
        self.assertEqual(await self.ask("ads.example"), (0, [(1, b"\0" * 4)]))
        self.assertEqual(await self.ask("ads.example", 28, edns=True), (0, [(28, b"\0" * 16)]))
        self.assertEqual(await self.ask("ads.example", 65), (0, []))
        self.assertEqual(self.fake.asked, [], "blokerede navne må ikke sendes videre")
        self.assertEqual(await self.ask("alias.test"), (0, [(1, b"\0" * 4)]), "sporing bag alias")
        self.s.paused_until = time.time() + 60
        self.assertEqual((await self.ask("ads.example"))[1], [(1, b"\xc0\0\2\1")])

    @aio
    async def test_local_names(self):
        await self.server()
        self.assertEqual(await self.ask("PC.lan"), (0, [(1, bytes([10, 10, 1, 19]))]))
        self.assertEqual([t for t, _ in (await self.ask("web.lan", 28))[1]], [5, 28])
        self.assertEqual(await self.ask("pc.lan", 65), (0, []))
        self.assertEqual((await self.ask("use-application-dns.net"))[0], 3)
        ptr = lambda ip: unhole.ipaddress.ip_address(ip).reverse_pointer
        name = (12, unhole.write_name("pc.lan"))
        self.assertEqual(await self.ask(ptr("10.10.1.19"), 12), (0, [name]))
        self.assertEqual(await self.ask(ptr("2001:db8::1"), 12), (0, [name]), "skiftende IPv6 navngives via MAC")
        self.assertEqual(await self.ask(ptr("2001:db8::2"), 12), (3, []), "kendt enhed uden navn: spørg ikke udenfor")
        self.assertEqual(self.fake.asked, [])

    @aio
    async def test_only_own_network(self):
        await self.server()
        self.assertIsNone(await self.s.answer(query("a.dk"), "8.8.8.8", False))
        self.assertIsNone(await self.s.answer(query("a.dk"), "2a00::1", False))
        self.assertEqual((await self.ask("a.dk", ip="2001:db8::1"))[0], 0)
        self.assertEqual((await self.ask("a.dk", ip="fe80::1%eth0"))[0], 0)
        self.assertEqual((await self.ask("a.dk", ip="::ffff:10.1.1.1"))[0], 0)

    @aio
    async def test_bad_input(self):
        await self.server()
        self.assertIsNone(await self.s.answer(b"kort", "127.0.0.1", False))
        self.assertEqual((await self.s.answer(b"\0\1\1\0\0\2" + b"\0" * 6, "127.0.0.1", False))[3] & 15, 1)
        self.assertEqual((await self.s.answer(b"\0\1\x28\0\0\1" + b"\0" * 6, "127.0.0.1", False))[3] & 15, 4)

    @aio
    async def test_invalid_query_is_refused_at_once(self):
        """Apps, der afprøver DNS, sender med vilje ugyldige opslag. unhole ventede 8 sekunder på et svar, den allerede havde fået."""
        await self.server()
        good = query("google.com")
        for bad in (good[:2] + b"\x03\0" + good[4:], good[:6] + b"\0\1" + good[8:], good[:8] + b"\0\1" + good[10:]):
            for tcp in (False, True):
                reply = await asyncio.wait_for(self.s.answer(bad, "127.0.0.1", tcp), 2)
                self.assertEqual((reply[:2], reply[3] & 15), (bad[:2], unhole.FORMERR))
                self.assertEqual(reply[12:], good[12:], "spørgsmålet er med, så klienten kan genkende svaret")

    @aio
    async def test_waits_for_unbound_to_start(self):
        """Netop fejlen fra Pi-hole: Unbound er ikke klar, når det første opslag kommer."""
        await self.server(unbound=False)
        waiting = [asyncio.ensure_future(self.ask("n%d.example" % i)) for i in range(20)]
        await asyncio.sleep(0.6)
        await self.start_fake()
        for rcode, answers in await asyncio.gather(*waiting):
            self.assertEqual((rcode, len(answers)), (0, 1))

    @aio
    async def test_unbound_gone_gives_servfail(self):
        await self.server(unbound=False)
        self.assertEqual(await self.ask("a.example"), (2, []))
        self.assertEqual(self.s.upstream.pending, {})

    def test_root_is_not_a_visited_domain(self):
        """Firewallens kontrol hvert minut spørger efter roden og stod som en tom linje i Mest besøgte."""
        stats = unhole.Stats(os.path.join(self.tmp.name, "stats.db"), 7)
        for name in ("", "", "a.example"):
            stats.add(time.time(), PC, "10.0.0.1", name, 2, "ok", "", 1.0)
        stats.stop()
        out = stats.summary(24, lambda client, ips: client)
        self.assertEqual((out["top"], out["total"]), ([{"name": "a.example", "total": 1}], 3))

    @aio
    async def test_stats_merge_by_mac(self):
        await self.server()
        for ip in ("10.10.1.19", "2001:db8::1", "2001:db8::1", "2001:db8::2"):
            await self.ask("ads.example" if ip.endswith("2") else "a.example", ip=ip)
        await self.ask("use-application-dns.net", ip="127.0.0.1")   # healthcheck: tæller ikke med
        self.stats.stop()
        out = self.stats.summary(24, self.s.name_of)
        self.assertEqual([(c["name"], c["total"], c["blocked"], len(c["ips"])) for c in out["clients"]],
                         [("pc.lan", 3, 0, 2), ("2001:db8::2", 1, 1, 1)])
        self.assertEqual((out["total"], out["blocked"], len(out["series"]), out["series"][-1]["total"] > 0), (4, 1, 24, True))
        self.assertEqual([q["name"] for q in self.stats.recent(self.s.name_of, "ads")], ["ads.example"])
        self.assertEqual(self.stats.recent(self.s.name_of, "%"), [])

    def test_repeated_queries_are_one_line(self):
        stats = unhole.Stats(os.path.join(self.tmp.name, "stats.db"), 7)
        now = time.time()
        for ago, client, qtype, status in ((0, PC, 28, "blocked"), (1, TV, 1, "blocked"), (2, PC, 1, "blocked"), (200, PC, 65, "blocked"),
                                           (201, PC, 1, "ok"), (900, PC, 1, "blocked")):
            stats.add(now - ago, client, "10.0.0.1", "a.example", qtype, status, "", 1.0)
        stats.stop()
        out = stats.recent(lambda client, ips: client)
        self.assertEqual([(q["client"], q["status"], q["types"], q["count"], round(q["ts"] - q["first"])) for q in out],
                         [(PC, "blocked", ["A", "AAAA", "HTTPS"], 3, 200), (TV, "blocked", ["A"], 1, 0), (PC, "ok", ["A"], 1, 0),
                          (PC, "blocked", ["A"], 1, 0)])
        self.assertEqual(sum(q["count"] for q in stats.recent(lambda client, ips: client, limit=1)), 3)

    @aio
    async def test_web(self):
        await self.server()
        web = unhole.ThreadingHTTPServer(("127.0.0.1", 0), unhole.make_web(self.s, "hemmelig"))
        threading.Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)

        def call(path, body=None, password="hemmelig", header=True):
            r = urllib.request.Request("http://127.0.0.1:%d%s" % (web.server_port, path),
                                       data=None if body is None else json.dumps(body).encode())
            if password:
                r.add_header("Authorization", "Basic " + base64.b64encode(("x:" + password).encode()).decode())
            if header:
                r.add_header("X-Unhole", "1")
            try:
                with urllib.request.urlopen(r, timeout=5) as f:
                    return f.status, f.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()
        run = lambda *a, **k: asyncio.get_running_loop().run_in_executor(None, functools.partial(call, *a, **k))
        self.assertEqual((await run("/", password=None))[0], 401)
        self.assertEqual((await run("/api/summary", password="forkert"))[0], 401)
        self.assertIn(b"unhole", (await run("/"))[1])
        self.assertEqual((await run("/api/summary"))[0], 200)
        self.assertEqual((await run("/../unhole.py"))[0], 404)
        self.assertEqual((await run("/api/domain", {"domain": "ads.example", "action": "allow"}, header=False))[0], 403)
        self.assertEqual((await run("/api/domain", {"domain": "<b>", "action": "allow"}))[0], 400)
        self.assertEqual((await run("/api/pause", []))[0], 400)
        self.assertEqual((await self.ask("ads.example"))[1], [(1, b"\0" * 4)])
        self.assertEqual(await run("/api/domain", {"domain": "ads.example", "action": "allow"}), (200, b'{"ok": true}'))
        self.assertEqual((await self.ask("ads.example"))[1], [(1, b"\xc0\0\2\1")])
        self.assertIn("allow", [d["action"] for d in unhole.Config(self.tmp.name)["domains"]])

        # Regler: se, tilføj med underdomæner, skift og fjern
        rules = lambda body: [(r["shown"], r["tree"], r["action"]) for r in json.loads(body)]
        await run("/api/domain", {"domain": "Ny.Example.", "action": "deny", "tree": True})
        self.assertEqual(await self.ask("x.ny.example"), (0, [(1, b"\0" * 4)]))
        self.assertIn(("ny.example", True, "deny"), rules((await run("/api/domains"))[1]))
        self.assertIn(b"note", (await run("/api/domain", {"domain": "ads.example", "action": "deny", "tree": True}))[1])
        await run("/api/domain", {"domain": "ny.example", "action": "allow", "tree": True})
        listed = json.loads((await run("/api/domains"))[1])
        self.assertEqual([r["action"] for r in listed if r["shown"] == "ny.example"], ["allow"])
        rule = next(r for r in listed if r["shown"] == "ny.example")
        self.assertEqual((await run("/api/rule/remove", rule))[0], 200)
        self.assertEqual((await run("/api/rule/remove", rule))[0], 404)
        self.assertNotIn("ny.example", [r[0] for r in rules((await run("/api/domains"))[1])])


class OwnDns(Base):
    """Pi-hole blev slukket, og unhole spurgte stadig den, når den selv skulle hente navne og lister."""
    config, server, start_fake = ServerTests.config, ServerTests.server, ServerTests.start_fake

    @aio
    async def test_own_lookups_do_not_need_the_dns_of_the_machine(self):
        await self.server()
        real, asked = socket.getaddrinfo, []

        def machine(host, *args, **kw):
            if not host[0].isdigit() and ":" not in host:
                asked.append(host)
                raise socket.gaierror(-3, "Try again")
            return real(host, *args, **kw)
        self.addCleanup(setattr, socket, "getaddrinfo", real)
        socket.getaddrinfo = machine
        self.cfg.data.update(dns_port=self.port, upstream_port=self.up_port)
        unhole.use_own_dns(self.cfg, threading.get_ident())

        def look(host, family=0):
            try:
                return sorted({a[4][0] for a in socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)})
            except socket.gaierror:
                return "fejl"
        run = functools.partial(asyncio.get_running_loop().run_in_executor, None, look)
        self.assertEqual(await run("lists.example"), ["192.0.2.1"])
        self.assertEqual(await run("ads.example"), ["192.0.2.1"], "egne opslag bliver ikke blokeret")
        self.assertEqual(await run("web.lan", socket.AF_INET), ["10.10.1.19"], "lokalt navn gennem et alias")
        self.assertEqual(await run("pc.lan", socket.AF_INET6), ["fd00::19"])
        self.assertEqual(await run("10.0.0.1"), ["10.0.0.1"])
        self.assertEqual(asked, [])
        # Kan unhole ikke selv finde navnet, er maskinens DNS stadig en reserve
        self.assertEqual(await run("kun-ipv4.example", socket.AF_INET6), "fejl")
        self.assertEqual(await run("localhost"), "fejl")
        self.assertEqual(asked, ["kun-ipv4.example", "localhost"])
        self.assertEqual(await run("x" * 64 + ".example"), "fejl", "ugyldigt navn")
        self.assertEqual(look("i-serverens-egen-tråd.example"), "fejl", "må ikke vente på sig selv")


@unittest.skipUnless(shutil.which("openssl"), "kræver openssl")
class CertificateTests(Base):
    """Selve hentningen prøves mod Let's Encrypts testserver i linux.sh."""

    def issue(self, name, days):
        """Som et certifikat fra Let's Encrypt, men udstedt af sig selv."""
        key, crt = os.path.join(self.tmp.name, "k"), os.path.join(self.tmp.name, "c")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name, "-addext",
                        "subjectAltName=DNS:" + name, "-keyout", key, "-out", crt, "-days", str(days)],
                       check=True, capture_output=True, env=dict(os.environ, MSYS_NO_PATHCONV="1"))
        with open(key, "rb") as k, open(crt, "rb") as c:
            return k.read(), c.read()

    def test_https_redirect_and_renewal(self):
        name = "unhole.example"
        self.cfg.data.update(https_port=free_port(), web_port=free_port())
        self.cfg.data["cert"] = {"names": [name], "directory": "https://acme.example/directory"}
        cert = unhole.Certificate(self.cfg)
        self.assertTrue(cert.due(), "intet certifikat endnu")
        self.assertIsNone(cert.listen(None), "intet https uden certifikat")
        chain, asked = [None], []
        self.addCleanup(setattr, unhole, "Acme", unhole.Acme)
        self.addCleanup(setattr, unhole, "new_key", unhole.new_key)

        class FakeAcme:
            def __init__(self, directory, key_file):
                asked.append(directory)

            def obtain(self, names, csr, dns):
                if chain[0] is None:
                    raise ValueError("Let's Encrypt: nej")
                asked.append((names, dns.token))
                return chain[0][1]
        unhole.Acme, real_key = FakeAcme, unhole.new_key
        self.assertFalse(cert.renew("hemmelig"))
        self.assertEqual((cert.error, cert.valid, cert.due()), ("Let's Encrypt: nej", None, False), "prøver ikke igen med det samme")
        chain[0] = self.issue(name, 90)
        self.assertFalse(cert.renew("hemmelig"), "nøgle og certifikat passer ikke sammen")
        self.assertEqual(sorted(f for f in os.listdir(self.tmp.name) if f.startswith("cert")), [])
        unhole.new_key = lambda: chain[0][0]
        self.assertTrue(cert.renew("hemmelig"), cert.error)
        self.assertEqual(asked[-1], ([name], "hemmelig"))
        self.assertFalse(cert.aging())
        if os.name == "posix":
            self.assertEqual(os.stat(cert.file).st_mode & 0o777, 0o600)

        server = type("Server", (), {"cfg": self.cfg, "cert": cert})()
        handler = unhole.make_web(server, "hemmelig")
        web = cert.listen(handler)
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        plain = unhole.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=plain.serve_forever, daemon=True).start()
        self.addCleanup(plain.server_close)
        self.addCleanup(plain.shutdown)

        def get(host, secure):
            """(status, Location, certifikatet) uden at følge omdirigeringen"""
            with socket.create_connection(("127.0.0.1", self.cfg["https_port"] if secure else plain.server_port), 5) as s:
                shown = None
                if secure:
                    trust = ssl.create_default_context(cadata=chain[0][1].decode())
                    s = trust.wrap_socket(s, server_hostname=host)
                    shown = s.getpeercert()["serialNumber"]
                s.sendall(("GET / HTTP/1.0\r\nHost: %s\r\nAuthorization: Basic %s\r\n\r\n" % (
                    host, base64.b64encode(b"x:hemmelig").decode())).encode())
                head = s.makefile("rb").read().partition(b"\r\n\r\n")[0].decode()
                s.close()
            return int(head.split()[1]), (re.findall(r"Location: (\S+)", head) or [""])[0], shown
        status, location, first = get(name, True)
        self.assertEqual((status, location), (200, ""))
        self.assertEqual(get(name, False)[:2], (302, "https://%s:%d/" % (name, self.cfg["https_port"])))
        self.assertEqual(get("127.0.0.1", False)[:2], (200, ""), "med IP-adressen virker siden som før")
        self.cfg["cert"]["names"] = ["*.example"]
        self.assertEqual([get(h, False)[0] for h in (name, "a.b.example", "example")], [302, 200, 200], "gælder ét led")
        self.cfg["cert"]["names"] = [name]
        # En forbindelse, der aldrig siger noget, må ikke holde de andre oppe
        with socket.create_connection(("127.0.0.1", self.cfg["https_port"])):
            self.assertEqual(get(name, True)[0], 200)

        # Fornyes, når en tredjedel er tilbage, og tages i brug uden genstart
        cert.tried = -1e9
        self.assertFalse(cert.due())
        cert.valid = (time.time() - 61 * 86400, time.time() + 29 * 86400)
        self.assertTrue(cert.due())
        good, chain[0] = chain[0], None
        self.assertFalse(cert.renew("hemmelig"))
        chain[0] = good
        self.assertEqual(get(name, True)[2], first, "det gamle bruges, når fornyelsen fejler")
        chain[0] = self.issue(name, 90)
        with open(cert.token_file, "w", encoding="utf-8") as f:
            f.write("gemt\n")
        self.assertTrue(cert.renew(), cert.error)
        self.assertEqual(asked[-1][1], "gemt")
        self.assertNotEqual(get(name, True)[2], first)
        self.assertTrue(real_key().startswith(b"-----BEGIN PRIVATE KEY"))

    def test_signature_is_what_acme_wants(self):
        acme = unhole.Acme.__new__(unhole.Acme)
        acme.key_file = os.path.join(self.tmp.name, "acme.key")
        unhole.write_atomic(acme.key_file, unhole.new_key(), 0o600)
        pub = os.path.join(self.tmp.name, "pub")
        unhole.write_atomic(pub, unhole.openssl("pkey", "-in", acme.key_file, "-pubout"))
        for _ in range(12):     # heltallene er ikke altid lige lange
            raw = acme.sign(b"besked")
            self.assertEqual(len(raw), 64)
            ints = b""
            for half in (raw[:32], raw[32:]):
                n = half.lstrip(b"\0")
                n = b"\0" + n if n[0] & 0x80 else n
                ints += b"\x02" + bytes([len(n)]) + n
            sig = os.path.join(self.tmp.name, "sig")
            unhole.write_atomic(sig, b"\x30" + bytes([len(ints)]) + ints)
            self.assertIn(b"OK", unhole.openssl("dgst", "-sha256", "-verify", pub, "-signature", sig, data=b"besked"))

    def test_cloudflare_finds_the_zone(self):
        calls = []

        def call(method, path, body=None):
            calls.append((method, path, body))
            return [{"id": "z1"}] if path == "/zones?name=example.co.uk" else {"id": "r1"} if method == "POST" else []
        dns = unhole.Cloudflare("x")
        dns.call = call
        self.assertEqual(dns.add("_acme-challenge.unhole.home.example.co.uk", "bevis"), "/zones/z1/dns_records/r1")
        self.assertEqual([p for m, p, _ in calls if m == "GET"],
                         ["/zones?name=" + z for z in ("unhole.home.example.co.uk", "home.example.co.uk", "example.co.uk")])
        with self.assertRaisesRegex(ValueError, "no access"):
            dns.add("_acme-challenge.andet.example", "bevis")


class PasswordTests(Base):
    def test_generated_once_and_never_empty(self):
        password = unhole.load_password(self.cfg)
        self.assertGreater(len(password), 10)
        self.assertEqual(unhole.load_password(self.cfg), password)
        open(os.path.join(self.tmp.name, "password"), "w").close()
        with self.assertRaises(SystemExit):
            unhole.load_password(self.cfg)


class KeaTests(Base):
    def kea(self, **rows):
        self.cfg.data["opnsense"] = {"url": "https://opn", "domain": "lan"}
        kea = unhole.Kea(self.cfg)
        self.rows = {"dhcpv4/search_reservation": [{"ip_address": "10.0.0.20", "hostname": "NAS.gammel.lan"},
                                                   {"ip_address": "10.0.0.5", "hostname": "printer", "hw_address": "AA:00:00:00:00:05"}],
                     "leases4/search": [{"address": "10.0.0.100", "hostname": "Laptop_1", "state": "0"},
                                        {"address": "10.0.0.101", "hostname": "nas"},
                                        {"address": "10.0.0.102", "hostname": "afvist", "state": "1"},
                                        {"address": "10.0.0.103", "hostname": "", "hwaddr": "aa:00:00:00:00:03"}],
                     "dhcpv6/search_reservation": [],
                     "leases6/search": [{"address": "fd00::41", "hostname": "", "hwaddr": "aa:00:00:00:00:05", "expire": 100},
                                        {"address": "fd00::42", "hostname": "", "hwaddr": "aa:00:00:00:00:05", "expire": "900"},
                                        {"address": "fd00::43", "hostname": None, "hwaddr": "aa:00:00:00:00:03"}]}
        kea.call = lambda path: self.rows[path]
        return kea

    def test_names(self):
        kea = self.kea()
        self.assertTrue(kea.refresh())
        self.assertEqual(kea.hosts, ["10.0.0.20 nas.lan nas", "10.0.0.5 printer.lan printer", "10.0.0.100 laptop1.lan laptop1",
                                     "fd00::42 printer.lan printer", "# aa:00:00:00:00:05 printer.lan"])
        self.assertEqual(unhole.Policy(self.cfg, unhole.Gravity("x"), kea.hosts).mac_names, {"aa:00:00:00:00:05": "printer.lan"})
        self.assertFalse(kea.refresh(), "intet ændret")
        self.assertEqual(unhole.Kea(self.cfg).hosts, kea.hosts, "huskes efter en genstart")

    def test_error_keeps_names(self):
        kea = self.kea()
        kea.refresh()
        for answer in ([], None):
            self.rows = dict.fromkeys(self.rows, answer)
            self.assertFalse(kea.refresh())
            self.assertTrue(kea.error)
            self.assertEqual(len(kea.hosts), 5)

    def test_short_outage_is_retried_soon_and_not_reported(self):
        kea = self.kea()
        good, self.rows = self.rows, {}
        self.assertTrue(kea.due())
        kea.refresh()
        self.assertTrue(kea.lasting_error(), "virkede det aldrig, skal det siges med det samme")
        self.rows = good
        kea.refresh()
        self.rows = {}
        kea.last -= 100
        self.assertFalse(kea.due())
        kea.refresh()
        self.assertEqual((bool(kea.error), kea.lasting_error()), (True, ""))
        kea.last -= 30
        self.assertTrue(kea.due())
        kea.last_ok -= 1000
        self.assertTrue(kea.lasting_error())

    def test_imported_names_follow_dhcp_and_own_names_win(self):
        self.cfg.data["hosts"] = ["10.0.0.20 nas.lan nas", "10.9.9.9 printer.lan printer", "10.0.0.1 ruter.lan"]
        kea = self.kea()
        kea.refresh()
        self.assertEqual(self.cfg["hosts"], ["10.9.9.9 printer.lan printer", "10.0.0.1 ruter.lan"])
        self.rows["dhcpv4/search_reservation"][0]["ip_address"] = "10.0.0.21"
        self.assertTrue(kea.refresh())
        names = {k: [str(ip) for ip in v] for k, v in unhole.Policy(self.cfg, unhole.Gravity("x"), kea.hosts).forward.items()}
        self.assertEqual(names["nas.lan"], ["10.0.0.21"])
        self.assertEqual(names["printer"], ["10.9.9.9", "fd00::42"], "egen IPv4, men DHCP's IPv6")
        self.assertEqual(names["ruter.lan"], ["10.0.0.1"])

    def test_key_is_never_sent_unencrypted_and_never_saved_on_error(self):
        self.cfg.data["opnsense"]["url"] = "http://opn"
        kea = unhole.Kea(self.cfg)
        kea.credentials = lambda: self.fail("nøglen må ikke læses")
        kea.refresh()
        self.assertIn("https", kea.error)
        real, unhole.getpass.getpass = unhole.getpass.getpass, lambda prompt: "x"
        try:
            with self.assertRaises(SystemExit):
                unhole.setup_opnsense(self.cfg, "http://opn", "lan")
        finally:
            unhole.getpass.getpass = real
        self.assertFalse(os.path.exists(kea.key_file))
        self.assertEqual(unhole.Config(self.tmp.name)["opnsense"]["url"], "")


    @unittest.skipUnless(shutil.which("openssl"), "kræver openssl")
    def test_real_https(self):
        cert, key = (os.path.join(self.tmp.name, n) for n in ("cert.pem", "tls.key"))
        with open(os.path.join(self.tmp.name, "req.cnf"), "w") as f:
            f.write("[req]\ndistinguished_name=d\nx509_extensions=e\nprompt=no\n[d]\nCN=localhost\n"
                    "[e]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-config", f.name,
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        seen, redirect = [], []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                seen.append((self.path, self.headers["Authorization"]))
                good = self.headers["Authorization"] == "Basic " + base64.b64encode(b"k=1:s+/=").decode()
                self.send_response(302 if redirect else 200 if good else 401)
                self.send_header("Location", "/andet")
                self.end_headers()
                row = b'{"ip_address":"10.0.0.7","hostname":"nas"}' if "dhcpv4" in self.path else b""
                self.wfile.write(b'{"rows":[%s]}' % row if good else b"nej")

            do_GET = do_POST

            def log_message(self, *a):
                pass
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        web.socket = context.wrap_socket(web.socket, server_side=True)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        self.cfg.data["opnsense"] = {"url": "https://localhost:%d" % web.server_port, "domain": "lan", "leases": False}
        kea = unhole.Kea(self.cfg)
        with open(kea.key_file, "w") as f:
            f.write("key=k=1\nsecret=s+/=\n")
        kea.refresh()
        self.assertIn("CERTIFICATE_VERIFY_FAILED", kea.error)
        self.assertEqual(seen, [], "nøglen må ikke sendes til en server med ukendt certifikat")
        self.cfg.data["opnsense"]["ca_cert"] = "cert.pem"
        self.assertTrue(kea.refresh(), kea.error)
        self.assertEqual(kea.hosts, ["10.0.0.7 nas.lan nas"])
        seen.clear()
        redirect.append(1)
        kea.refresh()
        self.assertEqual(([p for p, _ in seen], kea.error[:8]), (["/api/kea/dhcpv4/search_reservation"], "HTTP 302"))
        redirect.clear()
        with open(kea.key_file, "w") as f:
            f.write("key=forkert\nsecret=x\n")
        kea.refresh()
        self.assertIn("HTTP 401 - check the API key", kea.error)


class SyncTests(unittest.TestCase):
    def node(self, follow="", **config):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        cfg = unhole.Config(tmp.name)
        cfg.data.update({"lists": [], "follow": follow, **config})
        cfg.save()
        stats = unhole.Stats(os.path.join(tmp.name, "stats.db"), 7)
        self.addCleanup(stats.stop)
        server = unhole.Server(cfg, stats, None)
        web = unhole.ThreadingHTTPServer(("127.0.0.1", 0), unhole.make_web(server, "pw"))
        threading.Thread(target=web.serve_forever, daemon=True).start()

        def stop():
            web.shutdown()
            web.server_close()
        self.addCleanup(stop)
        server.stop, server.url = stop, "http://127.0.0.1:%d" % web.server_port
        return server

    def pair(self):
        main = self.node(groups=["Default", "TV"], lists=[{"url": "http://l"}], clients={TV: ["TV"]}, hosts=["10.0.0.1 nas.lan"],
                         domains=[{"domain": "ads.example", "action": "deny"}])
        main.kea.hosts = ["10.0.0.2 pc.lan pc"]
        main.reload()
        second = self.node(follow=main.url)
        unhole.load_secret(second.sync.key_file, main.sync.key())
        return main, second

    def post(self, server, path, body):
        r = urllib.request.Request(server.url + path, data=json.dumps(body).encode(), headers={
            "X-Unhole": "1", "Authorization": "Basic " + base64.b64encode(b"x:pw").decode()})
        try:
            with urllib.request.urlopen(r, timeout=10) as f:
                return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_second_server_gets_everything_and_survives(self):
        main, second = self.pair()
        self.assertTrue(second.sync.pull(second), second.sync.error)
        self.assertEqual(second.policy.decide("ads.example", 1), "domain")
        self.assertEqual(sorted(second.policy.forward), ["nas.lan", "pc", "pc.lan"])
        self.assertEqual(second.policy.client_mask("10.0.0.9", TV), 2)
        self.assertEqual(second.cfg["follow"], main.url, "egne indstillinger røres ikke")
        self.assertEqual([f["ip"] for f in main.sync.status()["followers"]], ["127.0.0.1"])
        policy = second.policy
        second.sync.pull(second)
        self.assertIs(second.policy, policy, "intet bygges om uden ændringer")
        main.stop()
        self.assertFalse(second.sync.pull(second))
        self.assertTrue(second.sync.error)
        self.assertEqual(second.policy.decide("ads.example", 1), "domain")
        again = unhole.Server(unhole.Config(second.cfg.dir), second.stats, None)
        self.assertIn("pc.lan", again.policy.forward, "huskes efter en genstart uden hovedserver")

    def test_changes_go_through_main(self):
        main, second = self.pair()
        second.sync.pull(second)
        self.assertEqual(self.post(second, "/api/domain", {"domain": "ny.example", "action": "deny"}), (200, {"ok": True}))
        for server in (main, second):
            self.assertEqual(server.policy.decide("ny.example", 1), "domain")
        self.assertEqual(self.post(second, "/api/domain", {"domain": "<b>", "action": "deny"}), (400, {"error": "Invalid domain"}))
        self.post(second, "/api/pause", {"seconds": 300})
        self.assertTrue(main.paused_until > time.time() and second.paused_until > time.time())
        self.post(main, "/api/pause", {"seconds": 0})
        second.sync.pull(second)
        self.assertEqual(second.paused_until, 0)
        main.stop()
        self.assertEqual(self.post(second, "/api/domain", {"domain": "x.example", "action": "deny"})[0], 502)
        self.assertEqual(self.post(second, "/api/pause", {"seconds": 300})[0], 200)
        self.assertGreater(second.paused_until, time.time())

    def test_groups(self):
        main, second = self.pair()
        second.sync.pull(second)
        post = lambda path, **body: self.post(second, path, body)[0]
        names = lambda: [s.cfg["groups"] for s in (main, second)]
        device = lambda who: next(d for d in unhole.group_overview(main)["devices"] if d["id"] == who)
        main.cfg.data["domains"][0]["groups"] = ["Default"]
        main.reload()
        # En kopi får de samme regler og lister, også dem uden angivet gruppe
        self.assertEqual(post("/api/group", action="add", name=" Børn  2 ", copy="Default"), 200)
        self.assertEqual(names(), [["Default", "TV", "Børn 2"]] * 2)
        self.assertEqual([main.policy.decide("ads.example", m) for m in (1, 2, 4)], ["domain", None, "domain"])
        self.assertEqual(main.cfg["lists"][0]["groups"], ["Default", "Børn 2"])
        self.assertEqual((post("/api/group", action="add", name="tv"), post("/api/group", action="add", name=" "),
                          post("/api/group", action="add", name="x", copy="findes ikke")), (400, 400, 400))
        # Enheder: en ny begynder med den første gruppe, og MAC-adressen må være skrevet anderledes
        self.assertEqual(post("/api/member", kind="client", id=PC, group="Børn 2", on=True), 200)
        self.assertEqual(second.policy.client_mask("10.0.0.9", PC), 5)
        self.assertEqual(post("/api/member", kind="client", id=TV.upper().replace(":", "-"), group="TV", on=False), 200)
        self.assertEqual((main.policy.client_mask("10.0.0.9", TV), device(TV)["groups"], len(main.cfg["clients"])), (0, [], 2))
        self.assertEqual(post("/api/member", kind="client", id="vrøvl", group="TV", on=True), 400)
        # Regler og lister
        rule = {"domain": "ads.example", "action": "deny", "kind": "exact"}
        self.assertEqual(post("/api/member", kind="rule", id=rule, group="TV", on=True), 200)
        self.assertEqual(second.policy.decide("ads.example", 2), "domain")
        self.assertEqual(post("/api/member", kind="rule", id=dict(rule, domain="nej.example"), group="TV", on=True), 400)
        self.assertEqual(post("/api/member", kind="list", id={"url": "http://l", "type": "block"}, group="Default", on=False), 200)
        self.assertEqual(second.cfg["lists"][0]["groups"], ["Børn 2"])
        self.assertEqual(post("/api/member", kind="andet", id={}, group="TV", on=True), 400)
        # Omdøb og slet: ingen enhed må miste al blokering, fordi dens eneste gruppe forsvinder
        self.assertEqual(post("/api/group", action="rename", name="Børn 2", new="Unge"), 200)
        self.assertEqual(device(PC)["groups"], ["Default", "Unge"])
        post("/api/member", kind="client", id=PC, group="Default", on=False)
        self.assertEqual(post("/api/group", action="remove", name="Unge"), 200)
        self.assertEqual((device(PC)["groups"], names()), (["Default"], [["Default", "TV"]] * 2))
        self.assertEqual(main.cfg["lists"][0]["groups"], [])
        self.assertEqual(post("/api/group", action="remove", name="Default"), 400)
        self.assertEqual((post("/api/client/forget", id=TV), post("/api/client/forget", id=TV)), (200, 400))
        self.assertEqual(second.policy.client_mask("10.0.0.9", TV), 1)

    def test_lists(self):
        main, second = self.pair()
        second.sync.pull(second)
        post = lambda action, url, kind="block": self.post(second, "/api/list", {"action": action, "url": url, "type": kind})
        real, texts = unhole.download, {"http://l": "gammel.example\n", "https://n/x.txt": "ny.example\n", "https://n/ok": "ny.example\n"}
        unhole.download = lambda url, base: (texts[url], "downloaded")
        self.addCleanup(setattr, unhole, "download", real)

        def build():
            for server in (main, second):
                self.assertTrue(unhole.build_gravity(server.cfg))
                server.reload(True)
        verdict = lambda name, mask=1: [s.policy.decide(name, mask) for s in (main, second)]
        build()
        self.assertEqual(post("add", " https://n/x.txt "), (200, {"ok": True}))
        self.assertEqual(second.cfg["lists"], main.cfg["lists"])
        self.assertEqual(main.cfg["lists"][1], {"url": "https://n/x.txt", "type": "block", "enabled": True, "groups": ["Default"]})
        build()
        self.assertEqual((verdict("ny.example"), verdict("ny.example", 2)), (["list"] * 2, [None] * 2))
        # Slået fra gælder med det samme, også før filen er bygget igen, og den kan slås til igen
        self.assertEqual(post("off", "https://n/x.txt")[0], 200)
        self.assertEqual((verdict("ny.example"), verdict("gammel.example")), ([None] * 2, ["list"] * 2))
        self.assertEqual(post("on", "https://n/x.txt")[0], 200)
        self.assertEqual(verdict("ny.example"), ["list"] * 2)
        self.assertEqual(post("add", "https://n/ok", "allow")[0], 200)
        build()
        self.assertEqual(verdict("ny.example"), [""] * 2)
        self.assertEqual(post("add", "https://n/x.txt")[1], {"error": "This list is already there"})
        for bad in ("", "n/x.txt", "ftp://n/x", "file:///etc/passwd", "https://", "https://n:port/x", "https://n/a b", "https://n/\n", "https://ø/x",
                    "https://n/" + "x" * 2000):
            self.assertEqual(post("add", bad + "x" if bad.endswith("\n") else bad)[0], 400, bad)
        self.assertEqual([post("remove", "https://findes/ikke")[0], post("andet", "http://l")[0], post("add", "http://l", "andet")[0]], [400] * 3)
        self.assertEqual([post("remove", "https://n/ok", "allow")[0], post("remove", "https://n/x.txt")[0]], [200, 200])
        self.assertEqual(verdict("ny.example"), [None] * 2)
        # Nummer to følger ikke en server uden lister, så den sidste kan kun slås fra
        self.assertEqual(post("remove", "http://l")[0], 400)
        self.assertEqual(post("off", "http://l")[0], 200)
        build()
        self.assertEqual((main.gravity.n, verdict("gammel.example")), (0, [None] * 2))
        self.assertEqual(main.gravity.info["id"], unhole.lists_id(main.cfg), "bygges ikke om hver time")
        self.assertTrue(second.sync.pull(second), second.sync.error)

    def test_own_device_names(self):
        main, second = self.pair()
        main.kea.hosts = ["# %s tv.lan" % TV]
        main.reload()
        for client, ip in ((TV, "10.0.0.8"), (PC, "10.0.0.7"), (PC, "fd00::7")):
            main.stats.add(time.time(), client, ip, "a.example", 1, "ok", "", 1.0)
        main.stats.stop()
        second.sync.pull(second)
        post = lambda path, **body: self.post(second, path, body)[0]
        shown = lambda: {d["id"]: (d["name"], d["label"]) for d in unhole.group_overview(main)["devices"]}
        self.assertEqual(shown()[TV], ("tv.lan", ""))
        self.assertEqual(post("/api/client/name", id=TV.upper().replace(":", "-"), name="  Stuens   <b>TV</b> "), 200)
        self.assertEqual(shown()[TV], ("Stuens <b>TV</b>", "Stuens <b>TV</b>"), "websiden viser det som tekst")
        self.assertEqual(second.name_of(TV, []), "Stuens <b>TV</b>", "også på nummer to")
        # En enhed, der er sat op med sin IP, og siden får navn via sin MAC, må ikke ende med to navne
        post("/api/client/name", id="10.0.0.7", name="Gammelt")
        self.assertEqual(shown()[PC], ("Gammelt", "Gammelt"))
        post("/api/client/name", id=PC, name="Kontor")
        self.assertEqual((shown()[PC][0], len(main.cfg["names"])), ("Kontor", 2))
        self.assertEqual((post("/api/client/name", id=TV, name="x" * 61), post("/api/client/name", id="vrøvl", name="x")), (400, 400))
        self.assertEqual(post("/api/client/name", id=TV, name=" "), 200)
        self.assertEqual(shown()[TV], ("tv.lan", ""))
        self.assertEqual((post("/api/client/forget", id=PC), main.cfg["names"]), (200, {}))

    def test_local_records(self):
        main, second = self.pair()
        second.sync.pull(second)
        post = lambda path, **body: self.post(second, path, body)
        add = lambda name, target: post("/api/record", name=name, target=target)[0]
        rows = lambda: [(r["kind"], r["names"], r["target"]) for r in unhole.record_overview(second)]
        self.assertEqual(rows(), [("host", ["nas.lan"], "10.0.0.1"), ("dhcp", ["pc.lan", "pc"], "10.0.0.2")])
        self.assertEqual((add(" Printer.LAN. ", "10.0.0.3"), add("printer.lan", "FD00::3"), add("foto.lan", "printer.lan"), add("f", "foto.lan")), (200,) * 4)
        ask = lambda name, qtype=1: second.policy.local(unhole.parse_query(query(name, qtype)), second.neighbours)
        self.assertEqual([r[3] for r in ask("printer.lan")[1]], [bytes([10, 0, 0, 3])])
        self.assertEqual([r[1] for r in ask("f", 28)[1]], [5, 5, 28])
        # Dit eget navn vinder over hele linjen fra DHCP, som så heller ikke vises
        self.assertEqual(add("pc.lan", "10.0.0.9"), 200)
        self.assertNotIn("dhcp", [kind for kind, _names, _target in rows()])
        self.assertEqual(post("/api/record", name="pc.lan", target="10.0.0.10")[1]["note"], "pc.lan now has several addresses: 10.0.0.9, 10.0.0.10")
        for name, target in (("pc.lan", "10.0.0.9"), ("foto.lan", "10.0.0.4"), ("nas.lan", "printer.lan"), ("x.lan", "ukendt.lan"), ("x.lan", "x.lan"),
                             ("foto.lan", "f"), ("x.lan", "fe80::1%eth0"), ("x.lan", "0.0.0.0"), ("x.lan", "10.0.0.999"), ("<b>", "10.0.0.4"),
                             ("a b", "10.0.0.4"), ("", "10.0.0.4"), ("10.0.0.5", "10.0.0.4"), ("a,b", "pc.lan"), ("x.lan", "")):
            self.assertEqual(add(name, target), 400, (name, target))
        line = next(r["line"] for r in unhole.record_overview(second) if r["target"] == "10.0.0.3")
        self.assertEqual(post("/api/record/remove", kind="host", line=line), (200, {"ok": True}), "der er stadig en IPv6-adresse")
        self.assertEqual(post("/api/record/remove", kind="host", line="fd00::3 printer.lan")[1].get("note"), "These aliases no longer work: foto.lan")
        self.assertEqual(post("/api/record/remove", kind="host", line=line)[0], 400, "findes ikke mere")
        self.assertEqual(post("/api/record/remove", kind="alias", line="foto.lan,printer.lan")[0], 200)
        self.assertEqual(main.cfg["cnames"], ["f,foto.lan"])
        self.assertEqual(main.cfg["hosts"], second.cfg["hosts"])

    def test_device_overview(self):
        main = self.node(groups=["Default", "TV"], clients={TV.upper(): ["TV"], "10.0.0.7": ["TV"], "10.1.0.0/16": ["Default", "TV"]})
        main.kea.hosts = ["# %s tv.lan" % TV]
        main.reload()
        # Den nyeste adresse er en skiftende IPv6, men enheden skal stadig vises med den adresse, den er sat op med
        for ago, client, ip in ((9, PC, "10.0.0.7"), (0, PC, "fd00::7"), (0, "aa:00:00:00:00:09", "10.1.0.9")):
            main.stats.add(time.time() - ago, client, ip, "a.example", 1, "ok", "", 1.0)
        main.stats.stop()
        self.assertEqual([(d["id"], d["name"], len(d["ips"]), d["groups"], d["own"]) for d in unhole.group_overview(main)["devices"]], [
            ("aa:00:00:00:00:09", "10.1.0.9", 1, ["Default", "TV"], False), (TV, "tv.lan", 0, ["TV"], True),
            ("10.0.0.7", "10.0.0.7", 2, ["TV"], True), ("10.1.0.0/16", "10.1.0.0/16", 0, ["Default", "TV"], True)])

    def test_wrong_key_and_replay(self):
        main, second = self.pair()
        second.sync.key = lambda: "forkert"
        self.assertFalse(second.sync.pull(second))
        self.assertIn("wrong key", second.sync.error)
        self.assertEqual(second.cfg["domains"], [])
        key, now, path = main.sync.key(), str(int(time.time())), "/api/pause"
        body = b'{"seconds": 300}'

        def send(body, stamp, nonce, signed):
            r = urllib.request.Request(main.url + path, data=body, headers={"X-Unhole-Sync": ":".join((stamp, nonce, signed))})
            try:
                return urllib.request.urlopen(r, timeout=5).status
            except urllib.error.HTTPError as e:
                return e.code
        good = unhole.signature(key, "POST", path, now, "n1", body)
        self.assertEqual(send(b'{"seconds": 999}', now, "n1", good), 401, "ændret indhold")
        self.assertEqual(send(body, now, "n1", good), 200)
        self.assertEqual(send(body, now, "n1", good), 401, "samme kald igen")
        old = str(int(time.time()) - 600)
        self.assertEqual(send(body, old, "n2", unhole.signature(key, "POST", path, old, "n2", body)), 401, "for gammelt")

    def test_empty_main_and_loops_are_refused(self):
        main, second = self.pair()
        second.sync.pull(second)
        main.cfg.data["domains"] = []
        self.assertFalse(second.sync.pull(second))
        self.assertIn("empty", second.sync.error)
        self.assertEqual(len(second.cfg["domains"]), 1)
        main.cfg.data["follow"] = second.url
        self.assertFalse(second.sync.pull(second))
        self.assertIn("follows another", second.sync.error)

    def test_lists_change_triggers_rebuild(self):
        main, second = self.pair()
        before = unhole.lists_id(second.cfg)
        second.sync.pull(second)
        self.assertNotEqual(unhole.lists_id(second.cfg), before)
        self.assertEqual(unhole.lists_id(second.cfg), unhole.lists_id(main.cfg))


class NewDevices(SyncTests):
    """Arver node(), pair() og post(). Selve testene i SyncTests skal ikke køres igen."""
    PHONE = "02:11:22:33:44:55"

    def hook(self, status=200):
        got = []

        class Hook(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(status)
                self.end_headers()

            def log_message(self, *a):
                pass
        web = unhole.ThreadingHTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        return "http://127.0.0.1:%d/api/webhook/x" % web.server_port, got

    def see(self, server, client, ip, ago=0.0):
        server.stats.add(time.time() - ago, client, ip, "a.example", 1, "ok", "", 1.0)
        db = server.stats.connect()
        server.stats.flush(db)
        db.close()

    def old(self, server):
        """Serveren har holdt øje i mere end et døgn."""
        server.stats.note([(PC, 0, time.time(), 1)])

    def test_devices_from_before_the_upgrade_are_not_new(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "stats.db")
        stats = unhole.Stats(path, 7)
        stats.add(time.time(), PC, "10.0.0.1", "a.example", 1, "ok", "", 1.0)
        stats.stop()
        db = stats.connect()
        db.execute("DROP TABLE devices")
        db.close()
        stats = unhole.Stats(path, 7)
        stats.add(time.time(), PC, "10.0.0.1", "a.example", 1, "ok", "", 1.0)
        stats.add(time.time(), TV, "10.0.0.2", "a.example", 1, "ok", "", 1.0)
        stats.add(time.time(), "10.0.0.3", "10.0.0.3", "a.example", 1, "ok", "", 1.0)   # uden MAC, fx over VPN
        stats.stop()
        self.assertEqual(list(stats.untold()), [TV])
        self.assertEqual(stats.first_seen()[PC], 0)
        unhole.Stats(path, 7).stop()
        self.assertEqual(list(stats.untold()), [TV], "det er kun nye første gang")

    def test_one_message_with_name(self):
        url, got = self.hook()
        server = self.node(hosts=["10.0.0.5 telefon.lan"], notify=url)
        self.old(server)
        self.see(server, self.PHONE, "fd00::5")
        self.see(server, self.PHONE, "10.0.0.5", -1)
        server.report_devices()
        server.report_devices()
        self.see(server, self.PHONE, "10.0.0.6", -9)
        server.report_devices()
        self.assertEqual([(g["event"], g["message"], g["devices"][0]["mac"]) for g in got],
                         [("new_device", "telefon.lan (10.0.0.5)", self.PHONE)])

    def test_quiet_while_learning_and_without_webhook(self):
        url, got = self.hook()
        server = self.node(notify=url)
        server.report_devices()
        self.see(server, self.PHONE, "10.0.0.5")
        server.report_devices()
        self.assertEqual((got, server.stats.untold()), ([], {}))
        server.cfg.data["notify"] = ""
        self.old(server)
        self.see(server, TV, "10.0.0.6")
        server.report_devices()
        self.assertEqual((got, server.stats.untold()), ([], {}))

    def test_tries_again_until_it_works(self):
        bad, _ = self.hook(500)
        good, got = self.hook()
        server = self.node(notify=bad)
        self.old(server)
        self.see(server, TV, "10.0.0.6")
        server.report_devices()
        self.assertEqual(unhole.device_overview(server)["error"], "The webhook answered HTTP 500")
        server.cfg.data["notify"] = good
        server.report_devices()
        self.assertEqual((len(got), server.notify_error), (1, ""))

    def test_two_servers_tell_once(self):
        url, got = self.hook()
        main, second = self.pair()
        self.old(main)
        self.assertTrue(second.sync.pull(second), second.sync.error)
        # Adressen gemmes på hovedserveren, også når den skrives på nummer to, og prøves først
        self.assertEqual(self.post(second, "/api/notify", {"url": url})[0], 200)
        self.assertEqual((main.cfg["notify"], second.cfg["notify"], got.pop()["event"]), (url, url, "test"))
        self.assertEqual(self.post(second, "/api/notify", {"url": "http://127.0.0.1:1/x"})[0], 400)
        self.assertEqual(self.post(main, "/api/notify", {"url": "file:///etc/passwd"})[0], 400)
        self.assertEqual(main.cfg["notify"], url, "en adresse, der ikke virker, gemmes ikke")

        self.see(second, self.PHONE, "10.0.0.5", 60)     # har kun spurgt nummer to
        self.see(second, PC, "10.0.0.1")                 # ny for nummer to, men hovedserveren kender den
        self.see(main, self.PHONE, "10.0.0.5")
        second.sync.pull(second)
        self.assertEqual(second.stats.untold(), {})
        main.report_devices()
        self.assertEqual([[d["mac"] for d in g["devices"]] for g in got], [[self.PHONE]])
        for server in (main, second):
            shown = unhole.device_overview(server)["devices"]
            self.assertEqual([(d["id"], d["random"]) for d in shown], [(self.PHONE, True)])
            self.assertLess(shown[0]["first"], time.time() - 50)

    def test_only_a_server_can_report_devices(self):
        main = self.node()
        self.assertEqual(self.post(main, "/api/devices", {"devices": {TV: 1}})[0], 404)
        self.assertEqual(main.stats.first_seen(), {})


    def test_older_main_server_and_unknown_fields(self):
        main, second = self.pair()
        export = main.sync.export
        main.sync.export = lambda server: (lambda e: (e["config"].pop("notify_lang"), e["config"].update(later="x"), e)[2])(export(server))
        self.assertTrue(second.sync.pull(second), second.sync.error)
        self.assertNotIn("later", second.cfg.data)
        self.assertEqual(second.policy.decide("ads.example", 1), "domain")


class AlarmTests(NewDevices):
    def test_problems_and_when_they_are_fixed(self):
        url, got = self.hook()
        main = self.node(notify=url, notify_lang="da")
        main.unbound = unhole.Unbound("x")
        alarms, now = main.alarms, time.time()
        told = lambda: [(g["event"], g["title"], g["message"]) for g in got]
        main.roots.error = unhole.RootCheck.SILENT
        main.unbound.restarts = 1
        alarms.check(main, now)
        me = socket.gethostname()
        self.assertEqual(told(), [("problem", "Problem", "Unbound på %s stoppede og blev startet igen" % me)])
        alarms.check(main, now + 299)
        self.assertEqual(len(got), 1, "et kort udfald er ikke værd at melde")
        alarms.check(main, now + 301)
        alarms.check(main, now + 400)
        self.assertEqual(told()[1:], [("problem", "Problem", "%s kan ikke slå navne op: rodserverne svarer ikke" % me)])
        main.roots.error = ""
        alarms.check(main, now + 500)
        self.assertEqual(told()[2:], [("fixed", "Løst", "%s kan ikke slå navne op: rodserverne svarer ikke" % me)],
                         "en genstart er ikke noget, der bliver løst")
        main.unbound.restarts = 2
        alarms.check(main, now + 600)
        self.assertEqual(len(got), 4)

    def test_tries_again_when_home_assistant_is_away(self):
        bad, _ = self.hook(500)
        url, got = self.hook()
        main = self.node(notify=bad, notify_lang="en")
        main.gravity.info = {"lists": [{"url": "https://lists.example/x.txt", "status": "HTTP 404, using the old one"},
                                       {"url": "https://ok.example/y.txt", "status": "unchanged"}], "time": 0}
        main.alarms.check(main)
        self.assertEqual(main.notify_error, "The webhook answered HTTP 500")
        main.cfg.data["notify"] = url
        main.alarms.check(main)
        main.alarms.check(main)
        self.assertEqual([g["message"] for g in got], ["Lists could not be downloaded: lists.example"])

    def test_both_servers_watch_each_other(self):
        url, got = self.hook()
        main, second = self.pair()
        main.cfg.data["notify"] = url
        main.reload()
        self.assertTrue(second.sync.pull(second))
        main.sync.followers["127.0.0.1"] -= 301
        main.alarms.check(main)
        self.assertEqual([g["message"] for g in got], ["127.0.0.1 has stopped syncing from the main server"])
        second.sync.error = "timed out"
        second.alarms.check(second, time.time())
        second.alarms.check(second, time.time() + 301)
        self.assertEqual(got[-1]["message"], "%s cannot reach the main server: timed out" % socket.gethostname())

    def test_test_message_in_the_language_of_the_page(self):
        url, got = self.hook()
        main = self.node()
        self.assertEqual(self.post(main, "/api/notify", {"url": url, "lang": "da"})[0], 200)
        self.assertEqual((got[0]["title"], got[0]["message"], main.cfg["notify_lang"]), ("Prøve", "Dette er en prøve fra unhole", "da"))


class UpdateTests(unittest.TestCase):
    def alpine(self, installed, index, python):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        for path, text in ((("lib", "apk", "db", "installed"), installed), (("etc", "apk", "arch"), "x86_64\n"),
                           (("etc", "apk", "repositories"), "# kommentar\nhttps://cdn.example/v3.25/main\n")):
            os.makedirs(os.path.join(tmp.name, *path[:-1]), exist_ok=True)
            with open(os.path.join(tmp.name, *path), "w", encoding="utf-8") as f:
                f.write(text)
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as tar:
            data = index.encode()
            info = tarfile.TarInfo("APKINDEX")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        updates, asked = unhole.Updates(tmp.name), []
        def fetch(url):
            asked.append(url)
            if url.endswith("APKINDEX.tar.gz"):
                return raw.getvalue()
            return json.dumps({"latest": python}).encode()
        updates.fetch = fetch
        return updates, asked

    def test_finds_newer_packages_and_python(self):
        newer = "%d.%d.%d" % (sys.version_info[0], sys.version_info[1], sys.version_info[2] + 1)
        updates, asked = self.alpine("P:unbound\nV:1.26.3-r0\nA:x86_64\n\nP:musl\nV:1.2.5-r9\n\nP:eget\nV:1\n",
                                     "C:x\nP:unbound\nV:1.26.4-r0\n\nP:musl\nV:1.2.5-r9\n", newer)
        self.assertTrue(updates.due() is False and updates.last > time.monotonic() - 86400, "først efter ti minutter")
        updates.check()
        self.assertEqual(updates.found, ["unbound 1.26.3-r0 → 1.26.4-r0", "Python %s → %s" % (platform.python_version(), newer)])
        self.assertEqual(asked[0], "https://cdn.example/v3.25/main/x86_64/APKINDEX.tar.gz")

    def test_nothing_new_and_errors(self):
        updates, _ = self.alpine("P:unbound\nV:1.26.3-r0\n", "P:unbound\nV:1.26.3-r0\n", platform.python_version())
        updates.check()
        self.assertEqual((updates.found, updates.error), ([], ""))
        updates.fetch = lambda url: b"ikke en tar-fil"
        updates.check()
        self.assertTrue(updates.error)
        self.assertEqual(updates.found, [], "det gamle svar står, til der kommer et nyt")
        self.assertFalse(unhole.Updates(os.path.join(ROOT, "findes-ikke")).due(), "kun i billedet")


for name in [n for n in dir(SyncTests) if n.startswith("test_")]:
    setattr(NewDevices, name, None)
for name in [n for n in dir(NewDevices) if n.startswith("test_")]:
    setattr(AlarmTests, name, None)


class LiveTests(Base):
    def test_only_what_is_new(self):
        stats = unhole.Stats(os.path.join(self.tmp.name, "live.db"), 7)
        self.addCleanup(stats.stop)
        add = lambda name: stats.add(time.time(), PC, "10.0.0.1", name, 28, "blocked", "list", 1.0)
        live = lambda after: stats.live(lambda client, ips: "pc.lan", after)
        names = lambda got: [x["name"] for x in got["rows"]]
        self.assertEqual(live(0)["rows"], [])
        for i in range(150):
            add("n%d" % i)
        first = live(0)
        self.assertEqual(names(first), ["n%d" % i for i in range(50, 150)])
        self.assertEqual({k: first["rows"][0][k] for k in ("client", "ip", "type", "status", "reason")},
                         {"client": "pc.lan", "ip": "10.0.0.1", "type": "AAAA", "status": "blocked", "reason": "list"})
        self.assertEqual(names(live(first["last"])), [])
        add("ny")
        self.assertEqual(names(live(first["last"])), ["ny"])
        for i in range(1500):
            add("x")
        self.assertEqual(len(live(first["last"])["rows"]), 1000, "hukommelsen må ikke vokse")

    def test_numbers_rise_after_a_restart(self):
        """Ellers ville en åben side vente på, at den nye server nåede op på det gamle nummer."""
        old = unhole.Stats(os.path.join(self.tmp.name, "a.db"), 7)
        old.add(time.time(), PC, "10.0.0.1", "a", 1, "ok", "", 1.0)
        old.stop()
        new = unhole.Stats(os.path.join(self.tmp.name, "a.db"), 7)
        self.addCleanup(new.stop)
        self.assertGreater(new.number, old.number)


class ImportTests(Base):
    def test_import(self):
        api = {"groups": {"groups": [{"id": 0, "name": "Default", "enabled": True}, {"id": 3, "name": "TV", "enabled": True},
                                     {"id": 4, "name": "Fra", "enabled": False}]},
               "lists": {"lists": [{"address": "http://l", "type": "block", "enabled": True, "groups": [0, 3, 4]}]},
               "domains": {"domains": [{"domain": "a.dk", "type": "deny", "kind": "exact", "enabled": True, "groups": [3]},
                                       {"domain": "x;querytype=A", "type": "deny", "kind": "regex", "enabled": True, "groups": [0]}]},
               "clients": {"clients": [{"client": TV.upper(), "groups": [3]}]},
               "config/dns": {"config": {"dns": {"hosts": ["10.0.0.1 a.lan a"], "cnameRecords": ["b.lan,a.lan"]}}}}

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(api[self.path[5:]]).encode())

            def log_message(self, *a):
                pass
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.server_close)
        self.addCleanup(web.shutdown)
        unhole.import_pihole(self.cfg, "http://127.0.0.1:%d/admin/" % web.server_port)
        cfg = unhole.Config(self.tmp.name)
        self.assertEqual(cfg["lists"][0]["groups"], ["Default", "TV"])
        self.assertEqual(len(cfg["domains"]), 1)
        p = unhole.Policy(cfg, unhole.Gravity("findes-ikke"))
        self.assertEqual(p.decide("a.dk", p.client_mask("10.0.0.9", TV)), "domain")
        self.assertIsNone(p.decide("a.dk", p.client_mask("10.0.0.9", PC)))


class RootCheckTests(unittest.TestCase):
    def root(self, flags):
        """En server på en ledig port. flags er de to bytes i svaret, der siger, hvem der svarer. None svarer ikke."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))

        def run():
            try:
                while True:
                    data, addr = s.recvfrom(4096)
                    self.assertEqual(data[2] & 1, 0, "må ikke bede om et opslag")
                    if flags:
                        s.sendto(data[:2] + flags + data[4:], addr)
            except OSError:
                pass
        threading.Thread(target=run, daemon=True).start()
        return s.getsockname()

    def test_who_answers(self):
        real, other, silent = self.root(b"\x84\0"), self.root(b"\x80\x80"), self.root(None)
        check = unhole.RootCheck()
        for roots, wanted in (([real, real], ""), ([real, silent], ""), ([other, other], check.REDIRECTED), ([real, other], check.REDIRECTED),
                              ([silent], check.SILENT), ([("ikke en adresse", 53), real], "")):
            check.ROOTS = roots
            self.assertEqual(check.ask(0.3), wanted, roots)

    def test_forgets_wrong_answers_when_redirect_is_gone(self):
        check, answers = unhole.RootCheck(), []
        check.ask = lambda: answers.pop(0)
        self.assertTrue(check.due())
        answers[:] = ["", check.SILENT, "", check.REDIRECTED, check.REDIRECTED, ""]
        self.assertEqual([check.refresh() for _ in range(6)], [False] * 5 + [True])
        self.assertFalse(check.due())
        check.error = check.SILENT
        check.last -= 30
        self.assertTrue(check.due(), "advarslen skal hurtigt væk igen")

    @aio
    async def test_planned_restart_is_not_an_error(self):
        started, stop = [], []

        class Process:
            pid = 1

            def __init__(self):
                self.done = asyncio.Event()

            async def wait(self):
                await self.done.wait()
                return 0

            def terminate(self):
                stop.append(1)
                self.done.set()

        async def start(*args):
            started.append(Process())
            return started[-1]
        real = asyncio.create_subprocess_exec
        asyncio.create_subprocess_exec = start
        self.addCleanup(setattr, asyncio, "create_subprocess_exec", real)
        unbound = unhole.Unbound("x")
        unbound.restart()
        job = asyncio.create_task(unbound.run())
        await asyncio.sleep(0.05)
        unbound.restart()
        await asyncio.sleep(0.05)
        self.assertEqual((len(started), len(stop), unbound.restarts), (2, 1, 0))
        started[-1].done.set()
        await asyncio.sleep(0.3)
        self.assertEqual((len(started), unbound.restarts), (3, 1), "et rigtigt stop tælles stadig")
        job.cancel()


class UnboundStatistics(unittest.TestCase):
    STATS = """thread0.num.queries=60
total.num.queries=100
total.num.cachehits=75
total.num.prefetch=4
total.num.expired=2
total.requestlist.current.all=1
total.recursion.time.avg=0.080500
total.recursion.time.median=0.0312
time.up=3725.123456
mem.cache.rrset=1048576
mem.cache.message=524288
histogram.000000.000000.to.000000.000001=1
histogram.000000.008192.to.000000.016384=9
histogram.000000.016384.to.000000.032768=5
histogram.000000.262144.to.000000.524288=3
histogram.000000.524288.to.000001.000000=4
histogram.000001.000000.to.000002.000000=2
histogram.000016.000000.to.000032.000000=1
num.answer.rcode.NOERROR=80
num.answer.rcode.NXDOMAIN=15
num.answer.rcode.SERVFAIL=5
num.answer.rcode.nodata=20
num.answer.secure=12
msg.cache.count=300
rrset.cache.count=900
"""

    def unbound(self, stats):
        u, asked = unhole.Unbound("x"), []
        u.control = lambda command: asked.append(command) or {"status": "version: 1.24.2\nverbosity: 1\n", "stats_noreset": stats}[command]
        return u, asked

    def test_numbers(self):
        u, asked = self.unbound(self.STATS)
        got = u.overview()
        self.assertEqual(asked, ["status", "stats_noreset"], "må ikke nulstille tallene")
        self.assertEqual((got["version"], got["uptime"], got["queries"], got["cached"], got["memory"], got["error"]),
                         ("1.24.2", 3725, 100, 75, 1572864, ""))
        self.assertEqual((got["average"], got["median"]), (80.5, 31.2))
        self.assertEqual(got["times"], [10, 5, 0, 0, 0, 3, 4, 3])
        self.assertEqual(got["answers"], {"ok": 60, "nodata": 20, "nxdomain": 15, "servfail": 5, "secure": 12, "bogus": 0})

    def test_no_answer(self):
        """Siden skal kunne vises, også mens Unbound starter."""
        u, _ = self.unbound("noget vrøvl=ja")
        self.assertIn("statistics", u.overview()["error"])

        def gone(command):
            raise ConnectionRefusedError(command)
        u.control = gone
        got = u.overview()
        self.assertEqual((got["running"], got["restarts"]), (False, 0))
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
            self.assertIn('["%s"' % got["error"], f.read())

    def test_same_socket_in_both_files(self):
        with open(os.path.join(ROOT, "unbound.conf"), encoding="utf-8") as f:
            self.assertIn("control-interface: %s\n" % unhole.Unbound.SOCKET, f.read())

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "kun Linux")
    def test_socket(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        s, asked, answers = socket.socket(socket.AF_UNIX), [], [b"version: 1\n", b"error unknown command\n", b""]
        self.addCleanup(s.close)
        u = unhole.Unbound("x")
        u.SOCKET = os.path.join(tmp.name, "u.sock")
        s.bind(u.SOCKET)
        s.listen()

        def run():
            for answer in answers:
                c, _ = s.accept()
                asked.append(c.recv(100))
                c.sendall(answer)
                c.close()
        threading.Thread(target=run, daemon=True).start()
        self.assertEqual(u.control("status"), "version: 1\n")
        for _ in range(2):
            with self.assertRaises(OSError):
                u.control("x")
        self.assertEqual(asked[0], b"UBCT1 status\n")


class HomeAssistant(Base):
    def options(self, **options):
        with open(os.path.join(self.tmp.name, "options.json"), "w", encoding="utf-8") as f:
            json.dump(options, f)
        unhole.home_assistant_options(self.cfg)
        return unhole.Config(self.tmp.name)["opnsense"]

    def test_options(self):
        self.assertEqual(self.options()["url"], "")
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "opnsense.key")))
        got = self.options(opnsense_url="https://opn/", opnsense_domain="lan", opnsense_key=" k ", opnsense_secret="s=1", opnsense_ca=None)
        self.assertEqual((got["url"], got["domain"], got["ca_cert"], got["leases"]), ("https://opn", "lan", "", True))
        self.assertEqual(unhole.Kea(self.cfg).credentials(), ("k", "s=1"))
        self.assertEqual(self.options(opnsense_domain="lan")["url"], "", "ryddes feltet, spørges OPNsense ikke mere")

    @unittest.skipUnless(shutil.which("openssl"), "kræver openssl")
    def test_certificate_without_line_breaks(self):
        pem, key = (os.path.join(self.tmp.name, n) for n in ("x.pem", "x.key"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=opn", "-keyout", key, "-out", pem],
                       check=True, capture_output=True)
        with open(pem, encoding="utf-8") as f:
            text = f.read()
        saved = os.path.join(self.tmp.name, "opnsense-ca.pem")
        for given in (text, text.replace("\n", " "), text.replace("\n", "")):
            self.assertEqual(self.options(opnsense_url="https://opn", opnsense_ca=given)["ca_cert"], "opnsense-ca.pem")
            with open(saved, encoding="utf-8") as f:
                self.assertEqual(f.read().split(), text.split())
        for bad in ("vrøvl", "-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE-----", text[:200]):
            self.assertEqual(self.options(opnsense_url="https://opn", opnsense_ca=bad)["ca_cert"], "", bad)

    def test_web_only_for_home_assistant(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        asked = []

        class Supervisor(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                asked.append((self.path, self.headers["Authorization"]))
                body = json.dumps({"result": "ok", "data": {"ip_address": "127.0.0.1", "ingress_port": port}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Supervisor)
        threading.Thread(target=api.serve_forever, daemon=True).start()
        self.addCleanup(api.server_close)
        self.addCleanup(api.shutdown)
        stats = unhole.Stats(os.path.join(self.tmp.name, "stats.db"), 7)
        self.addCleanup(stats.stop)
        server = unhole.Server(self.cfg, stats, None)

        def call(path, body=None, headers=()):
            r = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=body, headers=dict(headers))
            with urllib.request.urlopen(r, timeout=5) as f:
                return f.status, dict(f.headers), f.read()
        for only, fine in (("127.0.0.1", True), ("172.30.32.2", False)):
            web = unhole.home_assistant_web(server, "nøgle".encode().hex(), "http://127.0.0.1:%d" % api.server_port, only)
            try:
                if not fine:
                    for path in ("/", "/api/summary", "/api/sync"):
                        with self.assertRaises(OSError):
                            call(path)
                    continue
                status, headers, body = call("/")
                self.assertEqual((status, headers["X-Frame-Options"]), (200, "SAMEORIGIN"), "vises i en ramme hos Home Assistant")
                self.assertIn(b"unhole", body)
                self.assertEqual(call("/api/summary")[0], 200)
                with self.assertRaises(urllib.error.HTTPError) as e:
                    call("/api/pause", b'{"seconds":60}')
                self.assertEqual(e.exception.code, 403)
                self.assertEqual(call("/api/pause", b'{"seconds":60}', {"X-Unhole": "1"})[0], 200)
            finally:
                web.shutdown()
                web.server_close()
        self.assertEqual(asked[0], ("/addons/self/info", "Bearer " + "nøgle".encode().hex()))

    def test_page_works_in_a_subfolder(self):
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertEqual(re.findall(r"fetch\((.{6})", page), ['"." + '])
        self.assertFalse(re.findall(r"""(?:href|src|action)=["']/""", page))

    def test_version_follows_the_changelog(self):
        """Home Assistant tilbyder kun en opdatering, når tallet i config.yaml ændres."""
        read = lambda name: open(os.path.join(ROOT, name), encoding="utf-8").read()     # noqa: SIM115
        self.assertEqual(re.search(r'^version: "(.+)"$', read("config.yaml"), re.M)[1],
                         re.search(r"^## (\d\S*)", read("CHANGELOG.md"), re.M)[1])

    def test_the_image_gets_the_newest_packages(self):
        """Pythons billede på Docker Hub kan være dage bagefter Alpine. Så hjalp det ikke at bygge igen."""
        with open(os.path.join(ROOT, "Dockerfile"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"(?m)^RUN apk upgrade --no-cache && apk add")
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn("docker compose build --pull --no-cache", f.read())

    def test_every_option_is_explained(self):
        names = lambda name, start: re.findall(r"^  (\w+):", open(os.path.join(ROOT, name), encoding="utf-8")     # noqa: SIM115
                                               .read().split(start + ":\n")[1], re.M)
        wanted = names("config.yaml", "schema")
        self.assertEqual(len(wanted), 5)
        for language in ("en", "da"):
            self.assertEqual(names("translations/%s.yaml" % language, "configuration"), wanted)


class Danish(unittest.TestCase):
    """Websiden er skrevet på engelsk med en dansk ordbog. En glemt tekst ville stå på engelsk midt i det danske."""

    def setUp(self):
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
            self.page = f.read()
        block = lambda name, end: self.page.split("const %s = " % name)[1].split("\n" + end)[0]
        self.words = json.loads(block("DA", "};") + "\n}")
        self.server = [(re.compile(en), da) for en, da in json.loads(block("DA_SERVER", "].map") + "\n]")]

    def test_nothing_else_is_called_t(self):
        """Søjlernes tooltip hed også t, så det blev tomt: oversættelsen kunne ikke kaldes."""
        self.assertEqual(len(re.findall(r"(?<![\w.\"&?-])t\s*=(?![=>])", self.page)), 1)
        self.assertEqual(re.findall(r"\(\[?(?:\w+, )*t(?:, \w+)*\]?\) *=>|\bt *=>", self.page), [])

    def test_every_text_on_the_page(self):
        script = self.page.split("].map(([en, da])")[1]
        used = set(re.findall(r'\bt\("([^"]+)"', script)) | set(re.findall(r'(?:\?|:) "([A-Z][a-z][^"]*)"(?=[^"]*\))', script))
        html = self.page.split("<main>")[1].split("<script>")[0] if "<main>" in self.page else self.page.split("<header>")[1].split("<script>")[0]
        used |= {x.strip() for x in re.findall(r">([^<>]*[A-Za-z][^<>]*)<", html)} | set(re.findall(r'(?:placeholder|aria-label)="([^"]+)"', html))
        self.assertEqual(sorted(used - set(self.words) - {"unhole", "Status", "Pause 5 min", "Regex", "Alias", "Unbound", "http://192.168.1.10:8123/api/webhook/…"}), [])
        for en, da in self.words.items():
            self.assertEqual(sorted(re.findall(r"\{\d\}", en)), sorted(re.findall(r"\{\d\}", da)), en)

    def test_every_message_to_the_phone(self):
        with open(os.path.join(ROOT, "unhole.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        used = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("notice", "add"):
                arg = n.args[1 if n.func.id == "notice" else 2] if len(n.args) > (1 if n.func.id == "notice" else 2) else None
                for c in ast.walk(arg) if arg else ():
                    if isinstance(c, ast.Constant) and isinstance(c.value, str):
                        used.add(c.value)
        self.assertGreater(len(used), 10)
        self.assertEqual(sorted(used - set(unhole.NOTICE_DA)), [])
        for en, da in unhole.NOTICE_DA.items():
            self.assertEqual(sorted(re.findall(r"\{\d\}", en)), sorted(re.findall(r"\{\d\}", da)), en)

    def test_warning_about_dns(self):
        for text in (unhole.RootCheck.REDIRECTED, unhole.RootCheck.SILENT):
            self.assertTrue(any(en.fullmatch(text) for en, _ in self.server), text)

    def test_every_error_from_the_server(self):
        with open(os.path.join(ROOT, "unhole.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        change = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in (
            "change_rule", "change_group", "change_list", "add_record", "remove_record", "name_client", "set_notify", "send_notice",
            "take_devices")]
        self.assertGreaterEqual(len(change), 4)
        texts = {n.value for f in change for n in ast.walk(f) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                 and n.value != ast.get_docstring(f, clean=False) and re.match(r"(%s |[A-Z][A-Za-z]* |unhole )[a-z]+", n.value)}
        self.assertGreater(len(texts), 8)
        missing = [x for x in texts if not any(en.fullmatch(x.replace("%s", "x") + ("x" if x.endswith(": ") else "")) for en, _ in self.server)]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main(warnings="ignore")
