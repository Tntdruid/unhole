#!/usr/bin/env bash
# Tester Docker-billedet på et rigtigt Linux-netværk med rigtig Unbound.
# Kræver docker og internetadgang. Laver sit eget netværk og rydder op bagefter.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

NET=unhole-test SRV=unhole-test-server SRV2=unhole-test-second SLOW=unhole-test-slow CLI=unhole-test-client
PEBBLE=unhole-test-pebble CHALL=unhole-test-challenge CF=unhole-test-cloudflare
APP=unhole-test-app SUPER=unhole-test-supervisor
DATA=$(mktemp -d) DATA2=$(mktemp -d) DATA3=$(mktemp -d)
S4=172.30.53.2 S6=fd53::2 S6B=fd53::53 C4=172.30.53.3 C6=fd53::3 C6B=fd53::beef
S6P=2a0f:53::2 C6P=2a0f:53::beef
failed=0

cleanup() {
    docker rm -f $SRV $SRV2 $SLOW $CLI $PEBBLE $CHALL $CF $APP $SUPER >/dev/null 2>&1
    docker network rm $NET >/dev/null 2>&1
    sudo rm -rf "$DATA" "$DATA2" "$DATA3"
}
trap cleanup EXIT

check() {   # beskrivelse, forventet (regex), faktisk
    if grep -qE -- "$2" <<<"$3"; then
        echo "OK    $1"
    else
        echo "FEJL  $1"; echo "      ventede: $2"; echo "      fik:     ${3:0:600}"
        failed=1
    fi
}
jq() { docker exec -i $CLI jq "$@"; }
ask() { docker exec $CLI dig +time=10 +tries=1 "$@" 2>&1; }
api() { docker exec $CLI curl -fsS -u x:test "http://$S4:8080/api/$1"; }
wait_for() {    # beskrivelse, sekunder, kommando
    for ((i = 0; i < $2; i++)); do
        if eval "$3" >/dev/null 2>&1; then echo "OK    $1 (efter ca. $i s)"; return; fi
        sleep 1
    done
    echo "FEJL  $1"; failed=1
}

docker build -t unhole . || exit 1
docker network create --ipv6 --subnet 172.30.53.0/24 --subnet fd53::/64 $NET >/dev/null || exit 1
cat > "$DATA/config.json" <<EOF
{"domains": [{"domain": "(^|\\\\.)example\\\\.org\$", "action": "deny", "kind": "regex"}],
 "hosts": ["$C4 klient.lan klient"]}
EOF
# Maskinens DNS er død med vilje: unhole skal kunne hente sine lister ved at spørge sig selv
docker run -d --name $SRV --network $NET --ip $S4 --ip6 $S6 --dns 192.0.2.53 --cap-add NET_ADMIN \
    -e UNHOLE_PASSWORD=test -v "$DATA:/data" unhole >/dev/null || exit 1
docker run -d --name $CLI --network $NET --ip $C4 --ip6 $C6 --cap-add NET_ADMIN alpine:3 sleep 3600 >/dev/null || exit 1
docker exec $CLI apk add --no-cache -q bind-tools curl iproute2 jq || exit 1
docker exec $SRV ip -6 addr add $S6B/64 dev eth0 nodad
docker exec $CLI ip -6 addr add $C6B/64 dev eth0 nodad
docker exec $SRV ip -6 addr add $S6P/64 dev eth0 nodad
docker exec $CLI ip -6 addr add $C6P/64 dev eth0 nodad

wait_for "Unbound svarer" 60 "ask @$S4 example.com A +short | grep -qE '^[0-9.]+\$'"

# dig afviser svar fra en anden adresse end den spurgte, så det tester også afsenderadressen
check "UDP over IPv4"                    '^[0-9.]+$'            "$(ask @$S4 iana.org A +short)"
check "UDP over IPv6"                    '^[0-9.]+$'            "$(ask @$S6 iana.org A +short)"
check "UDP til ekstra IPv6-adresse"      '^[0-9.]+$'            "$(ask @$S6B iana.org A +short)"
ll=$(docker exec $SRV ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1)
check "UDP til link-local"               '^[0-9.]+$'            "$(ask "@$ll%eth0" iana.org A +short)"
check "TCP over IPv4"                    '^[0-9.]+$'            "$(ask @$S4 iana.org A +short +tcp)"
check "TCP over IPv6"                    '^[0-9.]+$'            "$(ask @$S6 iana.org A +short +tcp)"
check "Stort svar skifter til TCP"       'retrying in TCP mode' "$(ask @$S4 . DNSKEY +dnssec +bufsize=512)"
check "DNSSEC: gyldigt domæne"           'flags:.* ad[ ;]'      "$(ask @$S4 iana.org A +dnssec)"
check "DNSSEC: forfalsket afvises"       'status: SERVFAIL'     "$(ask @$S4 dnssec-failed.org A)"
# Opslag med TC-flaget sat er ugyldigt. Unbounds afvisning skal nå klienten med det samme
check "Ugyldigt opslag afvises straks"   '^1$'                  "$(docker exec $SRV python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"\0\1\3\0\0\1\0\0\0\0\0\0\4iana\3org\0\0\1\0\1", ("127.0.0.1", 53))
print(s.recv(512)[3] & 15)' 2>&1 | tail -1)"
check "Blokeret A"                       '^0\.0\.0\.0$'         "$(ask @$S4 www.example.org A +short)"
check "Blokeret AAAA"                    '^::$'                 "$(ask @$S6 www.example.org AAAA +short)"
check "Lokalt navn"                      "^$C4\$"               "$(ask @$S4 klient.lan A +short)"
check "Baglæns opslag på IPv6 via MAC"   '^klient\.lan\.$'      "$(ask @$S4 -x $C6B +short)"

# En offentlig IPv6-adresse på eget net, som serveren aldrig har hørt fra før
check "Ny offentlig IPv6-adresse får svar" '^[0-9.]+$'         "$(ask @$S6P -b $C6P iana.org A +short)"
ask @$S6 -b $C6B iana.org A +short >/dev/null
sleep 4
summary=$(api "summary")
check "Alle adresser er én klient"       '^1 klient\.lan [4-9]$' \
    "$(jq -r '"\(.clients | length) \(.clients[0].name) \(.clients[0].ips | length)"' <<<"$summary")"
jq -r '.clients[] | "      \(.client) \(.name): \(.ips | join(", "))"' <<<"$summary"
check "Unbound kører"                    '^true 0$'             "$(jq -r '"\(.unbound.running) \(.unbound.restarts)"' <<<"$summary")"

unbound=$(api unbound)
check "Unbounds egen statistik"          '^ [0-9]+\.[0-9.]+ true true true true$' \
    "$(jq -r '"\(.error) \(.version) \(.queries > 5) \(.answers.ok > 0) \(.memory > 0) \((.times | add) > 0)"' <<<"$unbound")"

wait_for "Listerne hentes af sig selv" 120 "api summary | jq -e '.gravity > 10000'"
check "Domæne fra listen er blokeret"    '^0\.0\.0\.0$'         "$(ask @$S4 doubleclick.net A +short)"

# Som en almindelig klient, der spørger igen efter 5 sekunder
docker exec $SRV pkill -9 unbound
check "Opslag lige efter Unbound dør"    '^[0-9.]+$'            "$(ask @$S4 ietf.org A +short +time=5 +tries=3)"
sleep 3
check "Unbound er genstartet"            '^true 1$'             "$(api summary | jq -r '"\(.unbound.running) \(.unbound.restarts)"')"
check "Statistik efter genstart"         '^true 1 $'            "$(api unbound | jq -r '"\(.running) \(.restarts) \(.error)"')"
wait_for "Healthcheck er grøn" 90 "docker inspect -f '{{.State.Health.Status}}' $SRV | grep -qx healthy"

echo "      Hukommelse: $(docker stats --no-stream --format '{{.MemUsage}}' $SRV)"
# Det første opslag på en langsom forbindelse tager flere sekunder, men svaret må ikke gå tabt.
# Egen container kun med IPv4, så en død IPv6-forbindelse ikke lægges oveni
docker run -d --name $SLOW --cap-add NET_ADMIN unhole >/dev/null
sleep 3
if docker exec $SLOW tc qdisc add dev eth0 root netem delay 400ms 2>/dev/null; then
    check "Langsomt opslag får svar"     '^rcode 0 svar [1-9]'  "$(docker exec -i $SLOW python3 - 2>&1 <<'EOF'
import socket, struct, sys
sys.path.insert(0, "/app")
import unhole
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(12)
s.sendto(struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + unhole.write_name("iana.org") + b"\0\1\0\1", ("127.0.0.1", 53))
r = s.recv(4096)
print("rcode", r[3] & 15, "svar", r[7])
EOF
)"
else
    echo "--    Langsomt opslag: sprunget over, netem findes ikke her"
fi
docker rm -f $SLOW >/dev/null

# Server nummer to, som følger den første
T4=172.30.53.4
check "Nummer to får adgang"             'It works: [0-9]+ lists and 1 rules' \
    "$(sudo cat "$DATA/sync.key" | docker run --rm -i --network $NET -v "$DATA2:/data" unhole --follow http://$S4:8080 2>&1)"

# Certifikat fra Pebble, Let's Encrypts egen testserver. CF spiller Cloudflare og giver bevisets navn videre til Pebbles DNS
docker run -d --name $CHALL --network $NET --ip 172.30.53.21 ghcr.io/letsencrypt/pebble-challtestsrv:latest -defaultIPv6 "" -defaultIPv4 127.0.0.1 >/dev/null
docker run -d --name $PEBBLE --network $NET --ip 172.30.53.22 --network-alias pebble ghcr.io/letsencrypt/pebble:latest \
    -config test/config/pebble-config.json -strict -dnsserver $CHALL:8053 >/dev/null
docker cp $PEBBLE:/test/certs/pebble.minica.pem "$DATA2/pebble.pem" 2>/dev/null
docker run -d --name $CF --network $NET --ip 172.30.53.23 --network-alias cf --entrypoint python3 unhole -u -c "$(cat <<EOF
import http.server, json, urllib.request
class Cloudflare(http.server.BaseHTTPRequestHandler):
    made = {}
    def answer(self, result, code=200):
        raw = json.dumps({"result": result, "errors": [] if code == 200 else [{"message": "Invalid API Token"}]}).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def tell(self, path, **body):
        urllib.request.urlopen("http://$CHALL:8055/" + path, json.dumps(body).encode()).read()
    def do_GET(self):
        if self.path == "/list.txt": self.send_response(200); self.end_headers(); return self.wfile.write(b"fra-siden.example\\n")
        if self.headers["Authorization"] != "Bearer rigtig": return self.answer(None, 403)
        self.answer([{"id": "z"}] if self.path == "/zones?name=example.test" else [])
    def do_POST(self):
        new = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.made["r%d" % len(self.made)] = new["name"]
        self.tell("set-txt", host=new["name"] + ".", value=new["content"])
        self.answer({"id": "r%d" % (len(self.made) - 1)})
    def do_DELETE(self):
        name = self.made[self.path.rpartition("/")[2]]
        self.tell("clear-txt", host=name + "."); print("fjernet", name); self.answer({})
http.server.ThreadingHTTPServer(("", 8090), Cloudflare).serve_forever()
EOF
)" >/dev/null
sudo python3 - "$DATA2/config.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1])); c["cert"] = {"names": [], "directory": "https://pebble:14000/dir", "cloudflare_api": "http://cf:8090"}
json.dump(c, open(sys.argv[1], "w"))
EOF
cert() { docker run --rm -i --network $NET -e SSL_CERT_FILE=/data/pebble.pem -v "$DATA2:/data" unhole --setup-cert unhole.example.test 2>&1; }
check "Forkert Cloudflare-nøgle"         'nothing was changed: Cloudflare: Invalid API Token' "$(echo forkert | cert)"
check "Certifikat hentes"                'the certificate is valid until' "$(echo rigtig | cert)"
check "Beviset i DNS er fjernet igen"    '^fjernet _acme-challenge.unhole.example.test$' "$(docker logs $CF 2>&1)"
check "Nøglerne kan kun læses af root"   '^600 600 600 $'       "$(sudo stat -c %a "$DATA2/cert.pem" "$DATA2/acme.key" "$DATA2/cloudflare.token" | tr '\n' ' ')"
docker run -d --name $SRV2 --network $NET --ip $T4 -e UNHOLE_PASSWORD=test -v "$DATA2:/data" unhole >/dev/null
wait_for "Nummer to blokerer efter samme regler" 60 "ask @$T4 www.example.org A +short | grep -qx 0.0.0.0"
docker exec $CLI apk add --no-cache -q openssl
check "https bruger certifikatet"        'DNS:unhole.example.test' \
    "$(docker exec $CLI sh -c "echo | openssl s_client -connect $T4:443 -servername unhole.example.test 2>/dev/null | openssl x509 -noout -ext subjectAltName" 2>&1)"
check "Websiden virker over https"       '^200$' \
    "$(docker exec $CLI curl -sk -o /dev/null -w '%{http_code}' -u x:test --resolve unhole.example.test:443:$T4 https://unhole.example.test/)"
check "Navnet sendes videre til https"   '^302 https://unhole.example.test/$' \
    "$(docker exec $CLI curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --resolve unhole.example.test:8080:$T4 http://unhole.example.test:8080/)"
wait_for "Nummer to henter selv listerne" 120 "ask @$T4 doubleclick.net A +short | grep -qx 0.0.0.0"
check "Lokalt navn på nummer to"         "^$C4\$"               "$(ask @$T4 klient.lan A +short)"
docker exec $CLI curl -fsS -u x:test -H 'X-Unhole: 1' -d '{"domain":"iana.org","action":"deny"}' "http://$T4:8080/api/domain" >/dev/null
docker exec $CLI curl -fsS -u x:test -H 'X-Unhole: 1' -d '{"action":"add","url":"http://cf:8090/list.txt","type":"block"}' "http://$T4:8080/api/list" >/dev/null
wait_for "Ny liste gælder på den første"  30 "ask @$S4 fra-siden.example A +short | grep -qx 0.0.0.0"
wait_for "Ny liste gælder på nummer to"   60 "ask @$T4 fra-siden.example A +short | grep -qx 0.0.0.0"
check "Ændring på nummer to gælder også den første" '^0\.0\.0\.0$' "$(ask @$S4 iana.org A +short)"

start=$SECONDS
docker stop -t 20 $SRV >/dev/null
check "Stopper pænt"                     '^0 [0-9]$'            "$(docker inspect -f '{{.State.ExitCode}}' $SRV) $((SECONDS - start))"

check "Nummer to svarer, når den første er nede" '^[0-9.]+$'   "$(ask @$T4 ietf.org A +short +time=5 +tries=3)"
check "Nummer to blokerer stadig"        '^0\.0\.0\.0$'         "$(ask @$T4 iana.org A +short)"

# Som app i Home Assistant: en falsk Supervisor fortæller, hvor websiden skal være, og kun den må komme ind
H4=172.30.53.30 V4=172.30.53.31
echo '{}' | sudo tee "$DATA3/options.json" >/dev/null
docker run -d --name $APP --init --network $NET --ip $H4 --add-host supervisor:$V4 --security-opt seccomp=unconfined \
    -e SUPERVISOR_TOKEN=hemmelig -v "$DATA3:/data" unhole >/dev/null
wait_for "App: DNS virker, før Home Assistant er klar" 60 "ask @$H4 example.com A +short | grep -qE '^[0-9.]+\$'"
docker run -d --name $SUPER --network $NET --ip $V4 --entrypoint python3 unhole -c '
import http.server, json
class Api(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        fine = self.headers["Authorization"] == "Bearer hemmelig" and self.path == "/addons/self/info"
        raw = json.dumps({"data": {"ip_address": "'$H4'", "ingress_port": 63001}} if fine else {}).encode()
        self.send_response(200 if fine else 403); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
http.server.HTTPServer(("", 80), Api).serve_forever()' >/dev/null
inside() { docker exec $SUPER wget -qO- "http://$H4:63001/${1:-}" 2>&1; }
wait_for "App: websiden åbner, når Home Assistant er klar" 60 "inside | grep '<title>unhole'"
check "App: data uden adgangskode"       '"unbound": \{"running": true' "$(inside api/summary)"
check "Rodserverne kan nås"              '"dns_error": ""'      "$(inside api/summary)"
check "App: andre bliver afvist"         '^000$' \
    "$(docker exec $CLI curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$H4:63001/api/summary")"
check "App: ingen webside uden om Home Assistant" '^000$' \
    "$(docker exec $CLI curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$H4:8080/")"
check "App: optaget port forklares"      'Is another DNS server, such as AdGuard Home' \
    "$(docker run --rm --network container:$APP unhole 2>&1)"

if [[ $failed == 1 ]]; then
    echo "--- log app ---"; docker logs $APP 2>&1 | tail -30
    echo "--- log 2 ---"; docker logs $SRV2 2>&1 | tail -30
    echo "--- log ---"; docker logs $SRV 2>&1 | tail -60
fi
exit $failed
