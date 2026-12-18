# Changelog

## 0.11.1 (2026-12-18)

- Fixed: building the image again did not give the newest packages from Alpine, such as busybox and sqlite, until the Python
  image on Docker Hub was built again. Build with `docker compose build --pull --no-cache`.

## 0.11 (2026-12-18)

- Messages through the webhook when something has been wrong for a while, and when it is fixed: the other server stops
  syncing, a list cannot be downloaded, the root servers do not answer, a certificate cannot be renewed, or Unbound had to be
  restarted. The messages are in Danish when the web page is.
- unhole checks once a day if there are newer packages for the image, such as Unbound and OpenSSL, or a newer Python. The
  web page and a message say so.
- Change the title in your Home Assistant automation to `{{ trigger.json.title }}`. See the README.

## 0.10 (2026-12-17)

- New page: Live. It shows every query as it happens, and you can stop it, search, and show only what is blocked.

## 0.9 (2026-12-17)

- New page: Devices. It shows devices that are new on the network within the last 30 days.
- unhole can tell Home Assistant about a new device through a webhook, so you get a message on your phone. With two servers
  you get one message.
- A button on the Lists page blocks encrypted DNS, so browsers and apps cannot bypass unhole with DNS over HTTPS.
- Two servers must both have this version before they sync again.

## 0.8 (2026-12-15)

- New page: Unbound. It shows if Unbound runs, how much is answered from the cache, how long lookups take, and what the
  answers were.

## 0.7 (2026-12-15)

- Fixed: a new IPv6 address could be shown as its own device without a name for up to a minute, and get the rules of the
  first group. Addresses that were already saved that way are moved to the right device.
- IPv6 addresses are remembered after a restart.

## 0.6 (2026-12-14)

- The web page warns when a firewall, router or internet provider redirects DNS, or when the root servers do not answer.
  unhole recovers by itself when it is fixed.

## 0.5 (2026-12-14)

- unhole can be installed as an app in Home Assistant OS.
- A clear message when another DNS server already uses the port.
- The health check runs every 10 seconds, so a restart is seen as ready sooner.

## 0.4 (2026-12-14)

- Lists of web addresses, such as OpenPhish, now work. Only addresses that point to the front page of a site are used.

## 0.3 (2026-12-14)

- Add, turn off and remove lists on the web page. Lists without usable domains are marked.
- Fixed: if a download was cut off, the half list replaced the good one.
- Fixed: one list with a broken answer could stop the download of all lists.

## 0.2 (2026-12-14)

- HTTPS with a free certificate from Let's Encrypt through Cloudflare, renewed automatically (`--setup-cert`).
- Fixed: the tooltip in the chart was empty.

## 0.1.1 (2026-12-14)

- Fixed: unhole could not download lists or get names from OPNsense if the DNS server of the machine itself was down. It
  now asks itself first.

## 0.1 (2026-12-14)

First public release.

- DNS blocking on top of a built-in Unbound, with lists, your own rules, and groups.
- Addresses with the same MAC address are shown as one client.
- Local names and aliases, also from Kea DHCP on OPNsense.
- Two servers in sync.
- Import from Pi-hole v6.
- Web page in English and Danish.
