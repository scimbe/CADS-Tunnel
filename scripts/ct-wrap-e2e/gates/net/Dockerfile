# Tools of the ct-wrap gates that need capabilities or a newer OpenSSL than the host has:
# tcpdump/tshark (capture and dissection) and OpenSSL 3.5 (QUIC client, group selection).
FROM debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tcpdump tshark openssl curl ca-certificates openssh-client \
 && rm -rf /var/lib/apt/lists/*
