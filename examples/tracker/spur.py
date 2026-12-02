import os, re, json, socket, ipaddress, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
TOKEN = os.environ.get("IPINFO_TOKEN", "").strip()
HOST_KW = ("hosting","cloud","amazon","aws","google","microsoft","azure","ovh","hetzner",
           "digitalocean","linode","vultr","datacenter","data center","m247","leaseweb",
           "contabo","scaleway","oracle","server","vpn","proxy","colo")
def valid_ip(s):
    try:
        ip = ipaddress.ip_address(s)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)
    except Exception:
        return False
def ptr(ip):
    try:
        socket.setdefaulttimeout(2.0); return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None
def _get(url):
    req = urllib.request.Request(url, headers={"Accept":"application/json","User-Agent":"tracker-demo"})
    with urllib.request.urlopen(req, timeout=4) as r:
        return json.load(r)
def ipinfo(ip):
    out = {}
    if not TOKEN or not valid_ip(ip):
        return out
    try:
        j = _get("https://ipinfo.io/%s?token=%s" % (ip, TOKEN))
        out["ip"]=j.get("ip"); out["org"]=j.get("org"); out["city"]=j.get("city")
        out["region"]=j.get("region"); out["country"]=j.get("country"); out["tz"]=j.get("timezone")
        if j.get("loc") and "," in j["loc"]:
            la,lo=j["loc"].split(",",1); out["lat"]=float(la); out["lon"]=float(lo)
        m=re.match(r"AS(\d+)\s+(.*)", j.get("org") or "")
        if m: out["asn"]=m.group(1); out["org"]=m.group(2)
    except Exception:
        pass
    if not out.get("country"):
        try:
            j=_get("https://api.ipinfo.io/lite/%s?token=%s" % (ip, TOKEN))
            out["ip"]=j.get("ip"); out["asn"]=(j.get("asn") or "").replace("AS","")
            out["org"]=j.get("as_name"); out["country"]=j.get("country")
        except Exception:
            pass
    org=(out.get("org") or "").lower()
    if org: out["hosting"]=any(k in org for k in HOST_KW)
    return out
def client_ip(h, addr):
    """Fallback-Kette: WebRTC-?ip= ist nicht mehr nötig — ohne sie nimmt der
    Server die IP aus X-Forwarded-For (Caddy/Reverse-Proxy) oder dem Peer.
    So ist die Netz&Standort-Karte IMMER gefüllt, auch wenn der Browser
    seine öffentliche IP via WebRTC/STUN nicht preisgibt."""
    xff=(h.get("X-Forwarded-For") or "").split(",")[0].strip()
    if valid_ip(xff): return xff, "x-forwarded-for"
    peer=(addr[0] if addr else "").strip()
    if valid_ip(peer): return peer, "peer"
    return "", None
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        u=urlparse(self.path)
        if not u.path.startswith("/api/spur"):
            self.send_response(404); self.end_headers(); return
        q=parse_qs(u.query); ip=(q.get("ip",[""])[0] or "").strip(); via="webrtc-query" if valid_ip(ip) else None
        if not valid_ip(ip): ip, via = client_ip(self.headers, self.client_address)
        h=self.headers; ch=[k for k in h.keys() if k.lower().startswith("sec-ch-")]
        data={"tls_version":h.get("X-Tls-Version"),"tls_cipher":h.get("X-Tls-Cipher"),
              "ua":h.get("User-Agent"),"accept_language":h.get("Accept-Language"),
              "accept_encoding":h.get("Accept-Encoding"),
              "client_hints":", ".join(ch) if ch else None,"header_count":len(list(h.keys()))}
        if ip: data["ip"]=ip; data["ip_via"]=via
        data.update(ipinfo(ip))
        if valid_ip(ip): data["ptr"]=ptr(ip)
        body=json.dumps(data).encode()
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(body)
    def log_message(self,*a): pass
ThreadingHTTPServer(("0.0.0.0",8099),H).serve_forever()
