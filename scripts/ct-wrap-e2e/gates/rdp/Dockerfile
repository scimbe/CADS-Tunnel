# RDP client of the ct-wrap gates: FreeRDP on a virtual display, with the tools to take and
# judge a picture of what the session shows.
FROM debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends freerdp3-x11 xvfb xauth imagemagick \
 && rm -rf /var/lib/apt/lists/*
COPY session.sh /usr/local/bin/rdp-session
RUN chmod 755 /usr/local/bin/rdp-session
