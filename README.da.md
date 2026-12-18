<p align="center"><img src="logo.svg" width="96" alt=""></p>

# unhole

[English](README.md) · **Dansk**

En lille DNS-blokering oven på Unbound. Samme idé som Pi-hole, men i én Python-fil uden afhængigheder.

```
enheder ──► unhole (port 53) ──► Unbound (127.0.0.1:5335) ──► rodserverne
            lister, regler, grupper, statistik
```

- **Én enhed er én klient.** Adresser med samme MAC-adresse samles, så skiftende IPv6-adresser ikke fylder listen.
- **Unbound er indbygget.** unhole starter Unbound, genstarter den, hvis den stopper, og prøver igen, hvis den
  ikke er klar. Der bruges en ny TCP-forbindelse hver gang, så en lukket forbindelse ikke giver fejl.
- **Lidt hukommelse.** 2 mio. domæner fylder 19 MB.
- **Websiden findes på dansk og engelsk** og følger sproget i din browser.
- **Svarer kun eget netværk:** private adresser, enheder på samme net og det, der står i `allow_from`.

## Home Assistant

Er Home Assistant OS den eneste server, du har, kan unhole køre der som app (før kaldt add-on), på en pc eller en 64-bit
Raspberry Pi.

[![Add to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FTntdruid%2Funhole)

Tryk på knappen, eller tilføj `https://github.com/Tntdruid/unhole` under **Indstillinger → Apps → App store → ⋮ →
Repositories**. Installér så **unhole**, og start den.

1. Websiden åbnes i Home Assistant uden ekstra adgangskode. Slå **Vis i sidepanel** til, så den står i menuen.
2. Giv Home Assistant en fast IP-adresse, og prøv fra en computer: `nslookup doubleclick.net <IP på Home Assistant>`. Svaret
   skal være `0.0.0.0`, når listerne er hentet.
3. Sæt adressen som den eneste DNS-server i din routers DHCP.

Hele netværket mangler DNS, mens Home Assistant genstarter. AdGuard Home og andre DNS-apps skal stoppes først, for de bruger
samme port.

## Prøv den ved siden af Pi-hole

Brug en ny maskine eller LXC/VM med Docker på samme netværk som enhederne. Port 53, 5335 og 8080 skal være ledige.

På Debian og Ubuntu optager `systemd-resolved` ofte port 53. Sådan frigøres den:

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/unhole.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

Ret tidszonen i `docker-compose.yml`, hvis du ikke bor i Danmark, og start unhole:

```bash
docker compose build
docker compose run --rm unhole --import-pihole http://<pi-hole>
docker compose up -d
docker compose logs -f
```

Importen læser kun fra Pi-hole. Den **erstatter** lister, regler, grupper, klienter og lokale navne i unhole, også det,
du selv har ændret. Har Pi-hole en adgangskode, så tilføj `-e PIHOLE_PASSWORD=...` efter `--rm`.
Genstart med `docker compose restart` efter en import.

Første gang hentes listerne af sig selv. Indtil da virker DNS, men kun dine egne regler blokerer.

Websiden ligger på `http://<maskinen>:8080`. Brugernavnet er ligegyldigt, og adgangskoden ligger i `data/password`.
Siden bruger almindelig HTTP, indtil du [tilføjer et certifikat](#https-med-et-rigtigt-certifikat), så genbrug ikke en adgangskode fra andre steder.

Test fra en pc, før du ændrer noget i OPNsense:

```powershell
nslookup doubleclick.net <unholes IP>
```

## HTTPS med et rigtigt certifikat

unhole kan hente et gratis certifikat fra Let's Encrypt og selv forny det. Ingen porte skal åbnes mod internettet, men dit
domæne skal bruge Cloudflare til DNS (gratis-udgaven er nok).

1. Lav en nøgle hos Cloudflare under **My Profile → API Tokens → Create Token → Edit zone DNS**. Tilføj rettigheden
   **Zone → Zone → Read**, og vælg kun dit domæne.
2. Tilføj navnet på siden **Navne**, fx `unhole.eksempel.dk`, så det peger på maskinens IP-adresse.
3. Port 443 skal være ledig. Kør dette, og indsæt nøglen, når den spørger:

```bash
docker compose run --rm unhole --setup-cert unhole.eksempel.dk
docker compose restart
```

Åbn så `https://unhole.eksempel.dk`. Den gamle adresse med IP-adresse og port 8080 virker stadig, også hvis certifikatet en
dag udløber. Har du to servere, så gør det på dem begge med hvert sit navn.

Cloudflare-nøglen gemmes i `data/cloudflare.token`, og certifikatet med dets nøgle i `data/cert.pem`. Kun root kan læse dem.
Navnet bliver synligt i offentlige certifikatlister. Brug `"*.eksempel.dk"`, hvis du ikke vil have det.

## Lokale navne fra OPNsense

unhole kan hente navne fra Kea DHCP på OPNsense hvert 5. minut, både reservationer og leases. Lav en API-nøgle i OPNsense
under **System → Access → Users** til en bruger, der kun har adgang til Kea DHCP, og kør:

```bash
docker compose run --rm unhole --setup-opnsense https://firewall.eksempel.dk eksempel.dk
docker compose restart
```

Nøglen bliver prøvet først og gemmes i `data/opnsense.key`, som kun root kan læse. Certifikatet skal være gyldigt. Har
OPNsense et selvsigneret, så læg det i `data/` og skriv filnavnet i `ca_cert` under `opnsense` i `data/config.json`.

Dine egne navne på siden **Navne** (`hosts` i indstillingerne) vinder over navne fra DHCP. Svarer OPNsense ikke, bruges de sidst hentede navne.

## Fang enheder, der går uden om unhole

Nogle enheder spørger altid `8.8.8.8` eller en anden DNS-server. Har du en OPNsense-firewall, sender pluginnet
[os-unhole](https://github.com/Tntdruid/os-unhole) også deres opslag til unhole. Det fjerner selv sine regler, hvis
unhole holder op med at svare.

Browsere og apps kan også gemme deres opslag i almindelig webtrafik (DNS over HTTPS). Tryk på **Blokér krypteret DNS** på siden
**Lister** for at tilføje [HaGeZis liste](https://github.com/hagezi/dns-blocklists) over den slags servere. Det stopper ikke en
app, der går direkte til en IP-adresse, og en telefon, der er sat til en fast privat DNS-server, kan intet slå op, før du
slår det fra.

unhole skal selv kunne nå rodserverne. Omdirigerer en firewall eller internetudbyderen dens DNS, viser websiden en
advarsel, og så skal maskinen undtages.

## Nye enheder

Siden **Enheder** viser enheder, der har slået et navn op for første gang inden for de seneste 30 dage. Telefoner kan bruge en
tilfældig adresse på hvert netværk, så en telefon, du kender, kan godt stå som ny. Enheder på VPN eller bag en anden router
vises ikke.

unhole kan sende en besked, når der kommer en ny. Den siger også til, når noget har været galt et stykke tid, og når det er
i orden igen: den anden server holder op med at hente, en liste kan ikke hentes, rodserverne svarer ikke, et certifikat kan
ikke fornyes, eller Unbound måtte genstartes. Én gang i døgnet tjekker den, om Alpine har nyere pakker, fx Unbound og
OpenSSL, eller om der er en nyere Python, og siger det så også. Lav denne automation i Home Assistant, og ret slutningen af `webhook_id`
til noget, ingen kan gætte:

```yaml
alias: Besked fra unhole
triggers:
  - trigger: webhook
    webhook_id: unhole-noget-langt
    allowed_methods: [POST]
    local_only: true
actions:
  - action: notify.notify
    data:
      title: "{{ trigger.json.title }}"
      message: "{{ trigger.json.message }}"
```

Skriv så `http://<Home Assistant>:8123/api/webhook/unhole-noget-langt` på siden **Enheder**. Der sendes en prøve, når du
gemmer. Home Assistant siger også ja til en adresse, den ikke kender, så tjek, at beskeden kommer frem. På en ny installation
er der ingen beskeder det første døgn, mens unhole lærer, hvad du har.

Opdateringer kommer med en ny version af unhole, eller når du bygger den igen på hver server, én ad gangen:

```bash
docker compose build --pull --no-cache && docker compose up -d
```

## Lister

Tilføj, slå fra og fjern lister på siden **Lister**. Indsæt et link til en hosts-fil eller en ren liste med domæner. En ny
liste gælder for den første gruppe, til du klikker på de andre. Listerne hentes hver nat. Går det galt, bruges den seneste
gode udgave.

Lister med webadresser, fx [OpenPhish](https://github.com/openphish/public_feed), virker også. DNS kan kun blokere et helt
websted, så unhole bruger de adresser, der peger på forsiden, og springer resten over. Ellers ville ét dårligt dokument på
`docs.google.com` blokere Google Docs for alle.

Står der "ingen brugbare domæner", peger linket nok på en webside eller en liste, der kun skjuler dele af websider.

## Grupper

En enhed følger de regler og lister, der har mindst én gruppe til fælles med den. Nye enheder får den første gruppe. En
enhed uden grupper bliver slet ikke blokeret. Opret, omdøb og slet grupper under fanen **Grupper**, og klik på en gruppe
ud for en enhed, regel eller liste for at slå den til eller fra. Det virker med det samme.

## To servere

Med to servere har netværket stadig DNS, når den ene er nede. Nummer to henter regler, lister, grupper, klienter, lokale
navne og pause fra den første (hovedserveren) hvert 10. sekund. Ret bare på den af websiderne, du har åben: nummer to
sender ændringen videre til hovedserveren. Er hovedserveren nede, kører nummer to videre med det, den sidst hentede.

Vis nøglen på hovedserveren med `cat data/sync.key`, og kør så på nummer to, før den startes:

```bash
docker compose build
docker compose run --rm unhole --follow http://<hovedserveren>:8080
docker compose up -d
```

Kald mellem serverne er signeret med nøglen, men ikke krypteret. Urene må højst være to minutter fra hinanden.
Hver server har sin egen adgangskode og statistik. Skal nummer to være hovedserver, så tøm `follow` i dens
`data/config.json`, kør `--setup-opnsense` på den, hvis du bruger det, og genstart.

## Indstillinger

Alt ligger i `data/config.json`. Genstart efter ændringer.

| Felt | |
|---|---|
| `lists` | `{"url", "type": "block"/"allow", "enabled", "groups"}`. Hosts-filer, domænelister og `\|\|domæne^` |
| `domains` | `{"domain", "action": "allow"/"deny", "kind": "exact"/"regex", "enabled", "groups"}`. Tilladt vinder altid |
| `groups` | Navne. Den første gælder for klienter, der ikke er nævnt |
| `clients` | MAC-adresse, IP eller net → grupper |
| `names` | MAC-adresse, IP eller net → dit eget navn på websiden |
| `notify` | Webhook, der får besked om nye enheder |
| `hosts`, `cnames` | Lokale navne som i Pi-hole: `"192.168.1.19 pc.lan pc"` og `"web.lan,pc.lan"` |
| `opnsense` | `url`, `domain`, `leases` (dynamiske leases med) og `ca_cert` |
| `https_port`, `cert` | Port og navne til HTTPS. Ret navnene med `--setup-cert` |
| `update_hour` | Klokketime, hvor listerne hentes |
| `retention_days` | Dage med statistik |
| `allow_from` | Ekstra net, der må spørge, fx `["10.20.0.0/16"]` |

## Det kan den ikke

Samlet statistik for flere servere, DHCP og Pi-holes `;querytype=`-regler.

## Test

```bash
python3 tests/test_unhole.py   # kræver kun Python
bash tests/linux.sh            # bygger billedet og tester mod rigtig Unbound, kræver docker
```

## Licens

[MIT](LICENSE)
