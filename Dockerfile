FROM python:3.13-alpine
# unbound: opslag, dnssec-root: rodnøglen, iproute2: "ip neigh" kobler IP-adresser til MAC-adresser, openssl: certifikat
# apk upgrade: Pythons billede bygges ikke igen, hver gang Alpine retter en pakke
RUN apk upgrade --no-cache && apk add --no-cache unbound dnssec-root iproute2 openssl tzdata
WORKDIR /app
COPY unhole.py index.html unbound.conf ./
RUN unbound-checkconf /app/unbound.conf
ENV PYTHONUNBUFFERED=1 UNHOLE_DATA=/data
VOLUME /data
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=6 CMD nslookup use-application-dns.net 127.0.0.1 2>&1 | grep -q NXDOMAIN
ENTRYPOINT ["python3", "/app/unhole.py"]
