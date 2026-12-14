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

## Names from OPNsense

The fields under **Configuration** are only for people with an OPNsense firewall that uses Kea DHCP. Leave them empty
otherwise. You can name devices yourself on the **Groups** page.

## Backup

Your lists, rules, groups and names are part of the backups Home Assistant makes. Statistics are not, and the lists are
downloaded again after a restore.

## Not in the app

A certificate and two servers in sync need [the Docker version](https://github.com/Tntdruid/unhole).
