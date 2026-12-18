"""Static reference sets and normalization tables for PhishGuard Core."""

from __future__ import annotations

KNOWN_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "su.pr",
        "tiny.cc",
        "lnkd.in",
        "db.tt",
        "qr.ae",
        "cur.lv",
        "ity.im",
        "q.gs",
        "po.st",
        "bc.vc",
        "u.to",
        "j.mp",
        "buzurl.com",
        "cutt.us",
        "u.bb",
        "yourls.org",
        "x.co",
        "prettylinkpro.com",
        "scrnch.me",
        "filoops.info",
        "vzturl.com",
        "qr.net",
        "1url.com",
        "tweez.me",
        "v.gd",
        "tr.im",
        "link.zip.net",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "rebrand.ly",
        "bl.ink",
        "t.ly",
        "s.id",
        "short.io",
        "tiny.one",
        "clck.ru",
        "vk.cc",
        "han.gl",
        "l.wl.co",
        "dub.sh",
        "dub.co",
        "shorter.me",
        "urlzs.com",
        "wa.me",
    }
)

FREE_HOSTING_DOMAINS: frozenset[str] = frozenset(
    {
        "godaddysites.com",
        "github.io",
        "gitlab.io",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "netlify.app",
        "netlify.com",
        "web.app",
        "firebaseapp.com",
        "appspot.com",
        "blogspot.com",
        "wordpress.com",
        "wixsite.com",
        "weebly.com",
        "squarespace.com",
        "herokuapp.com",
        "azurewebsites.net",
        "azurestaticapps.net",
        "cloudfront.net",
        "amazonaws.com",
        "googleapis.com",
        "blob.core.windows.net",
        "duckdns.org",
        "no-ip.org",
        "no-ip.biz",
        "ddns.net",
        "ngrok.io",
        "ngrok-free.app",
        "trycloudflare.com",
        "glitch.me",
        "repl.co",
        "replit.dev",
        "000webhostapp.com",
        "myshopify.com",
        "forms.gle",
        "canva.site",
        "framer.website",
        "carrd.co",
        "notion.site",
        "surge.sh",
        "render.com",
        "onrender.com",
        "fly.dev",
        "railway.app",
        "pythonanywhere.com",
        "rf.gd",
        "epizy.com",
        "infinityfreeapp.com",
        "webflow.io",
        "gitbook.io",
        "bitbucket.io",
        "r2.dev",
        "ipfs.io",
        "dweb.link",
        "b-cdn.net",
        "mybluehost.me",
        "hostingersite.com",
    }
)

# Specific shared-hosting hostnames under major apex domains (never exclude apex google.com!)
SHARED_HOSTING_HOSTS: frozenset[str] = frozenset(
    {
        "sites.google.com",
        "docs.google.com",
        "drive.google.com",
        "forms.google.com",
        "storage.googleapis.com",
    }
)

# Public hosting platforms where Tranco domain rank MUST NOT whitelist subdomains
SHARED_HOSTING_TRANCO_EXCLUDE: frozenset[str] = FREE_HOSTING_DOMAINS | KNOWN_SHORTENERS

SUSPICIOUS_KEYWORDS: frozenset[str] = frozenset(
    {
        "login",
        "log-in",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "update",
        "confirm",
        "banking",
        "password",
        "passwd",
        "credential",
        "wallet",
        "suspend",
        "suspended",
        "unlock",
        "billing",
        "invoice",
        "payment",
        "webscr",
        "auth",
        "authenticate",
        "sso",
        "owa",
        "recovery",
        "recover",
        "restore",
        "validate",
        "support",
        "helpdesk",
        "service",
        "client",
        "portal",
        "karta",
        "logowanie",
        "weryfikacja",
        "platnosc",
        "przesylka",
        "paczka",
        "odbior",
        "konto",
        "bezpieczenstwo",
        "faktura",
        "mandat",
        "doplata",
    }
)

# Common TLDs that appear as deceptive tokens inside subdomain or path
COMMON_TLD_TOKENS: frozenset[str] = frozenset(
    {
        "com",
        "net",
        "org",
        "info",
        "biz",
        "co",
        "pl",
        "de",
        "uk",
        "fr",
        "ru",
        "cn",
        "xyz",
        "top",
        "online",
        "site",
        "gov",
        "edu",
        "bank",
        "io",
        "app",
    }
)

HIGH_ABUSE_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "online",
        "site",
        "website",
        "space",
        "icu",
        "buzz",
        "work",
        "click",
        "link",
        "live",
        "shop",
        "cfd",
        "sbs",
        "rest",
        "quest",
        "cyou",
        "vip",
        "monster",
        "loan",
        "win",
        "bid",
        "stream",
        "gdn",
        "zip",
        "mov",
    }
)

EXECUTABLE_OR_ARCHIVE_EXTS: frozenset[str] = frozenset(
    {".exe", ".scr", ".apk", ".zip", ".rar", ".7z", ".iso", ".bat", ".ps1", ".msi", ".dmg", ".jar"}
)

WEB_SCRIPT_EXTS: frozenset[str] = frozenset(
    {".php", ".asp", ".aspx", ".jsp", ".cgi", ".html", ".htm"}
)

# Cyrillic / Greek / Extended Latin visual homoglyphs -> ASCII Latin
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0456": "i",  # Cyrillic і
    "\u0458": "j",  # Cyrillic ј
    "\u0455": "s",  # Cyrillic ѕ
    "\u04bb": "h",  # Cyrillic һ
    "\u04cf": "l",  # Cyrillic ӏ
    "\u043a": "k",  # Cyrillic к
    "\u043c": "m",  # Cyrillic м
    "\u0442": "t",  # Cyrillic т
    "\u0432": "b",  # Cyrillic в
    "\u043d": "h",  # Cyrillic н
    "\u03b1": "a",  # Greek α
    "\u03b5": "e",  # Greek ε
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03b9": "i",  # Greek ι
    "\u03ba": "k",  # Greek κ
    "\u03bd": "v",  # Greek ν
    "\u03c5": "u",  # Greek υ
    "\u0131": "i",  # Turkish dotless ı
    "\u0142": "l",  # Polish ł
    "\u00e0": "a",
    "\u00e1": "a",
    "\u00e2": "a",
    "\u00e4": "a",
    "\u00e5": "a",
    "\u00e7": "c",
    "\u00e8": "e",
    "\u00e9": "e",
    "\u00ea": "e",
    "\u00eb": "e",
    "\u00ec": "i",
    "\u00ed": "i",
    "\u00ee": "i",
    "\u00ef": "i",
    "\u00f1": "n",
    "\u00f2": "o",
    "\u00f3": "o",
    "\u00f4": "o",
    "\u00f6": "o",
    "\u00f9": "u",
    "\u00fa": "u",
    "\u00fb": "u",
    "\u00fc": "u",
    "\u00fd": "y",
    "\u00ff": "y",
    "\u0105": "a",
    "\u0107": "c",
    "\u0119": "e",
    "\u0144": "n",
    "\u015b": "s",
    "\u017a": "z",
    "\u017c": "z",
}

LEETSPEAK_TRANSLATION = str.maketrans(
    {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
