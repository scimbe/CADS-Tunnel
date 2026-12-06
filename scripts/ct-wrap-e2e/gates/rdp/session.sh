#!/bin/sh
# rdp-session <host> <port> <user> <password> <seconds> <tag>
# One RDP session on a virtual display, held for <seconds>. Prints one line:
#   connected=<0|1> held=<0|1> colors=<n> size=<WxH>
# connected: FreeRDP finished the connection sequence; held: the client was still connected
# when the time was up; colors: distinct colours in the picture of the session at that
# moment (a desktop has thousands, an empty or black screen one). Writes /out/rdp-<tag>.log
# and /out/rdp-<tag>.png.
host=$1; port=$2; user=$3; pass=$4; secs=$5; tag=$6
Xvfb :9 -screen 0 1024x768x24 -nolisten tcp >/dev/null 2>&1 &
xvfb=$!
i=0; while [ ! -S /tmp/.X11-unix/X9 ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
DISPLAY=:9 "$(command -v xfreerdp3 || command -v xfreerdp)" "/v:$host:$port" "/u:$user" "/p:$pass" /cert:ignore /size:1024x768 /bpp:24 -clipboard /log-level:INFO >"/out/rdp-$tag.log" 2>&1 &
rdp=$!
sleep "$secs"
held=0; kill -0 "$rdp" 2>/dev/null && held=1
colors=0; size=none
if DISPLAY=:9 import -silent -window root "/out/rdp-$tag.png" 2>/dev/null; then
  colors=$(identify -format '%k' "/out/rdp-$tag.png" 2>/dev/null || echo 0)
  size=$(identify -format '%wx%h' "/out/rdp-$tag.png" 2>/dev/null || echo none)
fi
kill "$rdp" 2>/dev/null
i=0; while kill -0 "$rdp" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
kill "$xvfb" 2>/dev/null
# FreeRDP buffers its log until it exits: read it only now.
connected=0; grep -q -E 'Remote framebuffer format|Loading Dynamic Virtual Channel' "/out/rdp-$tag.log" && connected=1
chmod 644 "/out/rdp-$tag.log" "/out/rdp-$tag.png" 2>/dev/null
echo "connected=$connected held=$held colors=$colors size=$size"
