# Tools of the ct-wrap gates that need capabilities or a newer OpenSSL than the host has:
# tcpdump/tshark (capture and dissection) and OpenSSL 3.5 (QUIC client, group selection).
FROM debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tcpdump tshark openssl curl ca-certificates openssh-client \
 && rm -rf /var/lib/apt/lists/*
