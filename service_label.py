"""Zero-change probable-service labels for destination IPs.

No DNS change, no router change: a destination IP is labelled from data the
app already has -- the ASN/organization from the local MMDB -- plus an
optional reverse-DNS (PTR) hostname hint looked up in the background.

A label is a *probable* service, never proof of the exact site visited:
a Google IP may be YouTube, Gmail or Drive, and a Cloudflare IP may be any
of millions of sites behind that CDN.  Every label therefore carries a
confidence level and the source it came from:

- ``high``   -- a specific PTR hostname (e.g. ``*.googlevideo.com``)
- ``medium`` -- a well-known ASN organization (e.g. AS32934 Meta)
- ``low``    -- a shared CDN/hosting ASN, or nothing recognised
"""

import ipaddress
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

# (hostname suffix or substring, service, category) -- checked in order, so
# specific services come before their parent company.
HOSTNAME_RULES = (
    ("googlevideo.com", "YouTube", "video"),
    ("youtube.com", "YouTube", "video"),
    ("ytimg.com", "YouTube", "video"),
    ("whatsapp.net", "WhatsApp", "messaging"),
    ("whatsapp.com", "WhatsApp", "messaging"),
    ("instagram.com", "Instagram", "social"),
    ("cdninstagram.com", "Instagram", "social"),
    ("messenger.com", "Messenger", "messaging"),
    ("facebook.com", "Facebook", "social"),
    ("fbcdn.net", "Facebook", "social"),
    ("fb.com", "Facebook", "social"),
    ("nflxvideo.net", "Netflix", "video"),
    ("netflix.com", "Netflix", "video"),
    ("netflix.net", "Netflix", "video"),
    ("tiktokcdn", "TikTok", "video"),
    ("tiktok.com", "TikTok", "video"),
    ("byteoversea.com", "TikTok", "video"),
    ("musical.ly", "TikTok", "video"),
    ("telegram.org", "Telegram", "messaging"),
    ("discord.gg", "Discord", "messaging"),
    ("discord.com", "Discord", "messaging"),
    ("discordapp", "Discord", "messaging"),
    ("zoom.us", "Zoom", "meeting"),
    ("twitch.tv", "Twitch", "video"),
    ("ttvnw.net", "Twitch", "video"),
    ("spotify.com", "Spotify", "audio"),
    ("scdn.co", "Spotify", "audio"),
    ("apple.com", "Apple", "platform"),
    ("icloud.com", "Apple iCloud", "platform"),
    ("microsoft.com", "Microsoft", "platform"),
    ("windowsupdate.com", "Windows Update", "platform"),
    ("office.com", "Microsoft 365", "platform"),
    ("live.com", "Microsoft", "platform"),
    ("cloudfront.net", "Amazon CloudFront", "cdn"),
    ("amazonaws.com", "Amazon AWS", "cloud"),
    ("amazon.com", "Amazon", "cloud"),
    ("akamai", "Akamai CDN", "cdn"),
    ("fastly", "Fastly CDN", "cdn"),
    ("cloudflare", "Cloudflare CDN", "cdn"),
    ("1e100.net", "Google", "platform"),
    ("google.com", "Google", "platform"),
    ("googleusercontent.com", "Google", "platform"),
    ("gstatic.com", "Google", "platform"),
    ("ftpbd", "BD FTP / media server", "local"),
    ("bdix", "BDIX server", "local"),
)

# (organization keyword, service, category, confidence)
ORG_RULES = (
    ("google", "Google / YouTube", "video", "medium"),
    ("facebook", "Meta · Facebook / WhatsApp", "social", "medium"),
    ("meta platforms", "Meta · Facebook / WhatsApp", "social", "medium"),
    ("netflix", "Netflix", "video", "medium"),
    ("bytedance", "TikTok / ByteDance", "video", "medium"),
    ("tiktok", "TikTok / ByteDance", "video", "medium"),
    ("telegram", "Telegram", "messaging", "medium"),
    ("discord", "Discord", "messaging", "medium"),
    ("zoom", "Zoom", "meeting", "medium"),
    ("twitch", "Twitch", "video", "medium"),
    ("spotify", "Spotify", "audio", "medium"),
    ("apple", "Apple", "platform", "medium"),
    ("microsoft", "Microsoft", "platform", "medium"),
    ("cloudflare", "Cloudflare CDN", "cdn", "low"),
    ("akamai", "Akamai CDN", "cdn", "low"),
    ("fastly", "Fastly CDN", "cdn", "low"),
    ("amazon", "Amazon / AWS", "cloud", "low"),
    ("alibaba", "Alibaba Cloud", "cloud", "low"),
    ("tencent", "Tencent Cloud", "cloud", "low"),
    ("oracle", "Oracle Cloud", "cloud", "low"),
    ("digitalocean", "DigitalOcean hosting", "hosting", "low"),
    ("ovh", "OVH hosting", "hosting", "low"),
    ("hetzner", "Hetzner hosting", "hosting", "low"),
    ("vultr", "Vultr hosting", "hosting", "low"),
    ("linode", "Linode hosting", "hosting", "low"),
    ("m247", "M247 (VPN / hosting)", "hosting", "low"),
)

_ASN_RE = re.compile(r"^AS(\d+)\s*(.*)$", re.IGNORECASE)


_LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918 / BDIX
    "100.64.0.0/10",                                    # CGNAT range
    "127.0.0.0/8", "169.254.0.0/16"))


def _is_local(ip):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(addr in net for net in _LOCAL_NETS)


def classify(asn="", hostname="", ip=""):
    """Return {service, category, confidence, source} for one destination."""
    host = (hostname or "").strip().rstrip(".").casefold()
    if host:
        for needle, service, category in HOSTNAME_RULES:
            if needle in host:
                return {"service": service, "category": category,
                        "confidence": "high", "source": "reverse DNS"}
    if ip and _is_local(ip):
        return {"service": "Local / BDIX server", "category": "local",
                "confidence": "medium", "source": "private IP"}
    org = ""
    match = _ASN_RE.match((asn or "").strip())
    if match:
        org = match.group(2).strip()
    elif asn:
        org = str(asn).strip()
    lowered = org.casefold()
    for needle, service, category, confidence in ORG_RULES:
        if needle in lowered:
            return {"service": service, "category": category,
                    "confidence": confidence, "source": "ASN"}
    if org:
        return {"service": org, "category": "other",
                "confidence": "low", "source": "ASN"}
    return {"service": "Unknown service", "category": "other",
            "confidence": "low", "source": "none"}


class ReverseDNSCache:
    """Background PTR lookups that never block a traffic sample.

    ``hostname(ip)`` only reads the cache and schedules a lookup for next
    time, so the 10-second conntrack sample is never delayed by DNS.
    Results (including misses) are cached; set ``SERVICE_RDNS=0`` to turn
    the lookups off entirely and label from ASN only.
    """

    def __init__(self, enabled=None, ttl=6 * 3600, miss_ttl=3600, workers=8):
        if enabled is None:
            enabled = os.environ.get("SERVICE_RDNS", "1").strip().casefold() not in (
                "0", "false", "no", "off")
        self.enabled = enabled
        self.ttl = ttl
        self.miss_ttl = miss_ttl
        self._cache = {}          # ip -> (hostname, expires_at)
        self._pending = set()
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=workers,
                                        thread_name_prefix="rdns") if enabled else None

    def hostname(self, ip):
        ip = str(ip or "")
        if not ip or _is_local(ip):
            return ""
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(ip)
            if hit and hit[1] > now:
                return hit[0]
            if self.enabled and ip not in self._pending and len(self._pending) < 512:
                self._pending.add(ip)
                self._pool.submit(self._lookup, ip)
            return hit[0] if hit else ""

    def _lookup(self, ip):
        host = ""
        try:
            host = socket.gethostbyaddr(ip)[0] or ""
        except (OSError, UnicodeError):
            host = ""
        with self._lock:
            self._pending.discard(ip)
            if len(self._cache) > 20000:      # keep memory bounded
                self._cache.clear()
            self._cache[ip] = (host, time.monotonic() +
                               (self.ttl if host else self.miss_ttl))

    def label(self, ip, asn=""):
        """Full service label for a destination IP + ASN text."""
        host = self.hostname(ip)
        result = classify(asn=asn, hostname=host, ip=ip)
        result["hostname"] = host
        return result
