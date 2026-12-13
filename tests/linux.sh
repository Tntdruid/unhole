#!/usr/bin/env bash
# Tester Docker-billedet på et rigtigt Linux-netværk med rigtig Unbound.
# Kræver docker, jq og internetadgang. Laver sit eget netværk og rydder op bagefter.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

NET=unhole-test SRV=unhole-test-server CLI=unhole-test-client
DATA=$(mktemp -d)
S4=172.30.53.2 S6=fd53::2 S6B=fd53::53 C4=172.30.53.3 C6=fd53::3 C6B=fd53::beef
S6P=2a0f:53::2 C6P=2a0f:53::beef
failed=0

cleanup() {
    docker rm -f $SRV $CLI >/dev/null 2>&1
    docker network rm $NET >/dev/null 2>&1
    sudo rm -rf "$DATA"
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
docker run -d --name $SRV --network $NET --ip $S4 --ip6 $S6 --cap-add NET_ADMIN \
    -e UNHOLE_PASSWORD=test -v "$DATA:/data" unhole >/dev/null || exit 1
docker run -d --name $CLI --network $NET --ip $C4 --ip6 $C6 --cap-add NET_ADMIN alpine:3 sleep 3600 >/dev/null || exit 1
docker exec $CLI apk add --no-cache -q bind-tools curl iproute2 || exit 1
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
check "Blokeret A"                       '^0\.0\.0\.0$'         "$(ask @$S4 www.example.org A +short)"
check "Blokeret AAAA"                    '^::$'                 "$(ask @$S6 www.example.org AAAA +short)"
check "Lokalt navn"                      "^$C4\$"               "$(ask @$S4 klient.lan A +short)"
check "Baglæns opslag på IPv6 via MAC"   '^klient\.lan\.$'      "$(ask @$S4 -x $C6B +short)"

# En offentlig IPv6-adresse på eget net, som serveren aldrig har hørt fra før
check "Ny offentlig IPv6-adresse får svar" '^[0-9.]+$'         "$(ask @$S6P -b $C6P iana.org A +short)"
ask @$S6 -b $C6B iana.org A +short >/dev/null
sleep 4
summary=$(api "summary")
check "Alle adresser er én klient"       '^1 klient\.lan [5-9]$' \
    "$(jq -r '"\(.clients | length) \(.clients[0].name) \(.clients[0].ips | length)"' <<<"$summary")"
jq -r '.clients[] | "      \(.client) \(.name): \(.ips | join(", "))"' <<<"$summary"
check "Unbound kører"                    '^true 0$'             "$(jq -r '"\(.unbound.running) \(.unbound.restarts)"' <<<"$summary")"

wait_for "Listerne hentes af sig selv" 120 "api summary | jq -e '.gravity > 10000'"
check "Domæne fra listen er blokeret"    '^0\.0\.0\.0$'         "$(ask @$S4 doubleclick.net A +short)"

# Som en almindelig klient, der spørger igen efter 5 sekunder
docker exec $SRV pkill -9 unbound
check "Opslag lige efter Unbound dør"    '^[0-9.]+$'            "$(ask @$S4 ietf.org A +short +time=5 +tries=3)"
sleep 3
check "Unbound er genstartet"            '^true 1$'             "$(api summary | jq -r '"\(.unbound.running) \(.unbound.restarts)"')"
wait_for "Healthcheck er grøn" 90 "docker inspect -f '{{.State.Health.Status}}' $SRV | grep -qx healthy"

echo "      Hukommelse: $(docker stats --no-stream --format '{{.MemUsage}}' $SRV)"
start=$SECONDS
docker stop -t 20 $SRV >/dev/null
check "Stopper pænt"                     '^0 [0-9]$'            "$(docker inspect -f '{{.State.ExitCode}}' $SRV) $((SECONDS - start))"

if [[ $failed == 1 ]]; then
    echo "--- log ---"; docker logs $SRV 2>&1 | tail -60
fi
exit $failed
