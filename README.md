<p align="center"><img src="logo.svg" width="96" alt=""></p>

# unhole

**English** · [Dansk](README.da.md)

Small DNS blocker on top of Unbound. The same idea as Pi-hole, but in a single Python file with no dependencies.

```
devices ──► unhole (port 53) ──► Unbound (127.0.0.1:5335) ──► root servers
            lists, rules, groups, statistics
```

- **One device is one client.** Addresses with the same MAC address are grouped, so changing IPv6 addresses do not fill
  up the client list.
- **Unbound is built in.** unhole starts Unbound, restarts it if it stops, and tries again if it is not ready yet.
- **Uses little memory.** 2 million domains take up 19 MB.
- **Two servers in sync.** The network still has DNS when one of them is down.
- **Only answers your own network:** private addresses, devices on the same network, and what you add to `allow_from`.
- **Web page in English and Danish.** It follows the language of your browser.

## Home Assistant

If Home Assistant OS is the only server you have, unhole can run there as an app (formerly add-on), on a PC or a 64-bit
Raspberry Pi.

[![Add to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FTntdruid%2Funhole)

Press the button, or add `https://github.com/Tntdruid/unhole` under **Settings → Apps → App store → ⋮ → Repositories**. Then
install **unhole** and start it. The web page opens in Home Assistant with no extra password. The rest is in
[DOCS.md](DOCS.md).

## Try it next to Pi-hole

Use a separate machine, or an LXC/VM, with Docker on the same network as your devices. Ports 53, 5335 and 8080 must be free.

On Debian and Ubuntu, `systemd-resolved` often uses port 53. This frees it:

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/unhole.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

Get unhole:

```bash
git clone https://github.com/Tntdruid/unhole
cd unhole
```

Set your time zone in `docker-compose.yml`, and start unhole:

```bash
docker compose build
docker compose run --rm unhole --import-pihole http://<pi-hole>   # optional, Pi-hole v6
docker compose up -d
docker compose logs -f
```

The import only reads from Pi-hole. It **replaces** lists, rules, groups, clients and local names in unhole, including
your own changes. If Pi-hole has a password, add `-e PIHOLE_PASSWORD=...` after `--rm`. After an import, restart with
`docker compose restart`.

The lists are downloaded automatically the first time. Until then DNS works, but only your own rules block.

The web page is at `http://<machine>:8080`. Any user name works, and the password is in `data/password`. The page uses
plain HTTP until you [add a certificate](#https-with-a-real-certificate), so do not reuse a password from somewhere else.

Test it from a computer before you change the DNS server on your network:

```bash
nslookup doubleclick.net <IP of unhole>
```

## HTTPS with a real certificate

unhole can get a free certificate from Let's Encrypt and renew it by itself. No ports need to be open to the internet, but
your domain must use Cloudflare for DNS (the free plan is fine).

1. Create a token at Cloudflare under **My Profile → API Tokens → Create Token → Edit zone DNS**. Add the permission
   **Zone → Zone → Read**, and select only your domain.
2. Add the name on the **Names** page, e.g. `unhole.example.com`, pointing to the IP address of the machine.
3. Port 443 must be free. Run this, and paste the token when asked:

```bash
docker compose run --rm unhole --setup-cert unhole.example.com
docker compose restart
```

Then open `https://unhole.example.com`. The old address with the IP address and port 8080 still works, also if the
certificate expires one day. With two servers, do this on both, each with its own name.

The token is saved in `data/cloudflare.token` and the certificate with its key in `data/cert.pem`. Only root can read them.
The name becomes visible in public certificate logs. Use `"*.example.com"` if you do not want that.

## Local names

Add names for your own network on the **Names** page. A name points to an IP address or to another name.

unhole can also get names from Kea DHCP on OPNsense every 5 minutes, both reservations and leases. Create an API key in
OPNsense under **System → Access → Users** for a user that only has access to Kea DHCP, and run:

```bash
docker compose run --rm unhole --setup-opnsense https://firewall.example.com example.com
docker compose restart
```

The key is tested first and then saved in `data/opnsense.key`, which only root can read. The certificate must be valid. If
OPNsense uses a self-signed one, put it in `data/` and write its file name in `ca_cert` under `opnsense` in
`data/config.json`.

Your own names win over names from DHCP. If OPNsense does not answer, the last known names are used.

## Catch devices that bypass unhole

Some devices always ask `8.8.8.8` or another DNS server. If you have an OPNsense firewall, the plugin
[os-unhole](https://github.com/Tntdruid/os-unhole) sends their queries to unhole too. It removes its own rules if unhole
stops answering.

Browsers and apps can also hide their queries in normal web traffic (DNS over HTTPS). Press **Block encrypted DNS** on the
**Lists** page to add [HaGeZi's list](https://github.com/hagezi/dns-blocklists) of such servers. It does not stop an app that
connects straight to an IP address, and a phone set to a fixed private DNS server cannot look anything up until you turn
that off.

unhole must be able to reach the root servers itself. If a firewall or the internet provider redirects its DNS, the web page
shows a warning, and the machine needs an exception.

## New devices

The **Devices** page shows devices that asked for a name for the first time within the last 30 days. Phones can use a random
address on each network, so a phone you know may appear as new. Devices on a VPN or behind another router are not shown.

unhole can send a message when there is a new one. It also tells you when something has been wrong for a while and when it
is fixed again: the other server stops syncing, a list cannot be downloaded, the root servers do not answer, a certificate
cannot be renewed, or Unbound had to be restarted. Once a day it checks if Alpine has newer packages, such as Unbound and
OpenSSL, or if there is a newer Python, and tells you then too. In Home Assistant, make this automation and change the end of
`webhook_id` to something nobody can guess:

```yaml
alias: Message from unhole
triggers:
  - trigger: webhook
    webhook_id: unhole-something-long
    allowed_methods: [POST]
    local_only: true
actions:
  - action: notify.notify
    data:
      title: "{{ trigger.json.title }}"
      message: "{{ trigger.json.message }}"
```

Then write `http://<Home Assistant>:8123/api/webhook/unhole-something-long` on the **Devices** page. A test is sent when you
save. Home Assistant also says yes to an address it does not know, so check that the message arrives. On a new installation
there are no messages for the first day, while unhole learns what you have.

Updates come with a new version of unhole, or when you build it again on each server, one at a time:

```bash
docker compose build --pull --no-cache && docker compose up -d
```

## Lists

Add, turn off and remove lists on the **Lists** page. Paste a link to a hosts file or a plain list of domains. A new list
applies to the first group until you click the other groups. The lists are downloaded every night. If a download fails, the
last good version is used.

Lists of web addresses, such as the [OpenPhish feed](https://github.com/openphish/public_feed), work too. DNS can only block
a whole site, so unhole uses the addresses that point to the front page and skips the rest. Otherwise one bad document on
`docs.google.com` would block Google Docs for everyone.

If it says "no usable domains", the link probably points to a web page or a list that only hides parts of web pages.

## Groups

A device follows the rules and lists that share at least one group with it. New devices get the first group. A device with
no groups is not blocked at all. Create, rename and delete groups on the **Groups** page, and click a group next to a
device, rule or list to turn it on or off. It takes effect immediately. You can rename devices there too.

## Two servers

The second server gets rules, lists, groups, clients, names and pause from the first one (the main server) every 10
seconds. Make changes on either web page: the second server passes them on to the main server. If the main server is
down, the second one carries on with what it last received.

Show the key on the main server with `cat data/sync.key`. Then run this on the second server before you start it:

```bash
docker compose build
docker compose run --rm unhole --follow http://<main server>:8080
docker compose up -d
```

Calls between the servers are signed with the key, but not encrypted. The clocks must be within two minutes of each other,
and both servers must run the same version. Each server has its own password and statistics. To turn the second server into
the main server, clear `follow` in its `data/config.json`, run `--setup-opnsense` on it if you use that, and restart.

## Settings

Everything is in `data/config.json`. Restart after changing the file.

| Field | |
|---|---|
| `lists` | `{"url", "type": "block"/"allow", "enabled", "groups"}`. Hosts files, domain lists and `\|\|domain^` |
| `domains` | `{"domain", "action": "allow"/"deny", "kind": "exact"/"regex", "enabled", "groups"}`. Allowed always wins |
| `groups` | Names. The first one applies to clients that are not listed |
| `clients` | MAC address, IP or network → groups |
| `names` | MAC address, IP or network → your own name on the web page |
| `notify` | Webhook that is told about new devices |
| `hosts`, `cnames` | Local names as in Pi-hole: `"192.168.1.19 pc.lan pc"` and `"web.lan,pc.lan"` |
| `opnsense` | `url`, `domain`, `leases` (include dynamic leases) and `ca_cert` |
| `https_port`, `cert` | Port and names for HTTPS. Use `--setup-cert` to change the names |
| `update_hour` | Hour of the day when the lists are downloaded |
| `retention_days` | Days of statistics to keep |
| `allow_from` | Extra networks that may ask, e.g. `["10.20.0.0/16"]` |

## What it cannot do

Combined statistics for several servers, act as a DHCP server, and Pi-hole's `;querytype=` rules.

## Tests

```bash
python3 tests/test_unhole.py   # only needs Python
bash tests/linux.sh            # builds the image and tests against a real Unbound, needs docker
```

The comments in the code are in Danish.

unhole is not affiliated with Pi-hole.

## License

[MIT](LICENSE)
