# unhole in Home Assistant

unhole blocks ads and trackers for every device on your network. It looks up names itself with a built-in Unbound, so no other
DNS provider is needed.

## Before you start

- Home Assistant needs a **fixed IP address**. Reserve one in your router.
- **Stop AdGuard Home** and other DNS apps first. Only one can use port 53.
- The whole network uses this DNS server. While Home Assistant restarts or updates, names cannot be looked up for a few minutes.

## Set it up

1. Start the app, and turn on **Show in sidebar**. The web page opens in Home Assistant with no extra password. Only
   administrators can see it.
2. Wait until the overview says how many domains are blocked. The first time takes a minute or two.
3. Test it from a computer. The answer should be `0.0.0.0`:

   ```
   nslookup doubleclick.net <IP of Home Assistant>
   ```

4. Set the IP address of Home Assistant as the **only** DNS server in the DHCP settings of your router. With a second server
   next to it, devices use that one too, and then nothing is blocked there.
5. Reconnect your devices, or wait until they renew their address.

Many routers also hand out a DNS server over IPv6. If ads are still shown, turn that off or set it to Home Assistant as well.

Turn on **Watchdog** so Home Assistant starts unhole again if it stops working.

## If something goes wrong

Set DNS in your router back to what it was. Your devices then work as before, without blocking.

| Message in the log | Meaning |
|---|---|
| `Port 53: Address already in use` | Another DNS server is running, most often AdGuard Home |
| `Could not open the web page in Home Assistant, trying again` | Home Assistant is still starting. DNS works in the meantime |

If nothing can be looked up and the web page warns that **another DNS server answers instead of the root servers**, something
on your network or at your internet provider redirects DNS. unhole asks the root servers itself, so it must be allowed to. On
your own firewall, make an exception for the IP address of Home Assistant. With the OPNsense plugin
[os-unhole](https://github.com/Tntdruid/os-unhole) it is the field **Exceptions**. The warning goes away by itself within a
minute.

A page that stopped working can be found under **Queries**. Press **Allow** next to the blocked domain.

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

Updates come with a new version of the app. To get them sooner, press **Rebuild** on the page of the app.

## Names from OPNsense

The fields under **Configuration** are only for people with an OPNsense firewall that uses Kea DHCP. Leave them empty
otherwise. You can name devices yourself on the **Groups** page.

## Backup

Your lists, rules, groups and names are part of the backups Home Assistant makes. Statistics are not, and the lists are
downloaded again after a restore.

## Not in the app

A certificate and two servers in sync need [the Docker version](https://github.com/Tntdruid/unhole).
