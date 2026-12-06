# RDP client of the ct-wrap gates: FreeRDP on a virtual display, with the tools to take and
# judge a picture of what the session shows.
FROM debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends freerdp3-x11 xvfb xauth imagemagick \
 && rm -rf /var/lib/apt/lists/*
COPY session.sh /usr/local/bin/rdp-session
RUN chmod 755 /usr/local/bin/rdp-session
