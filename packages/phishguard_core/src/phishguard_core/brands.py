"""Brand impersonation and typosquatting detection (global + Polish brands)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from phishguard_core.constants import HOMOGLYPH_MAP, LEETSPEAK_TRANSLATION

# Mapping: brand_token -> official registered_domains (eTLD+1)
# Covers major global tech, finance, cloud, social, crypto, shipping, retail + Polish ecosystem.
BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    # Big Tech & Cloud
    "google": frozenset(
        {
            "google.com",
            "google.pl",
            "google.de",
            "google.co.uk",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
            "youtube.com",
            "gmail.com",
        }
    ),
    "gmail": frozenset({"gmail.com", "google.com"}),
    "youtube": frozenset({"youtube.com", "youtu.be", "google.com"}),
    "microsoft": frozenset(
        {
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "microsoftonline.com",
            "azure.com",
            "msn.com",
            "sharepoint.com",
            "onedrive.com",
        }
    ),
    "office365": frozenset({"office.com", "office365.com", "microsoft.com", "microsoftonline.com"}),
    "outlook": frozenset({"outlook.com", "live.com", "microsoft.com", "office.com"}),
    "onedrive": frozenset({"onedrive.com", "live.com", "microsoft.com", "sharepoint.com"}),
    "sharepoint": frozenset({"sharepoint.com", "microsoft.com"}),
    "azure": frozenset({"azure.com", "microsoft.com", "azurewebsites.net"}),
    "apple": frozenset({"apple.com", "icloud.com", "me.com", "mzstatic.com"}),
    "icloud": frozenset({"icloud.com", "apple.com"}),
    "appleid": frozenset({"apple.com", "icloud.com"}),
    "amazon": frozenset(
        {
            "amazon.com",
            "amazon.pl",
            "amazon.de",
            "amazon.co.uk",
            "amazon.fr",
            "amazonaws.com",
            "primevideo.com",
        }
    ),
    "meta": frozenset({"meta.com", "facebook.com", "instagram.com", "whatsapp.com"}),
    "facebook": frozenset({"facebook.com", "fb.com", "messenger.com", "meta.com"}),
    "instagram": frozenset({"instagram.com", "meta.com"}),
    "whatsapp": frozenset({"whatsapp.com", "whatsapp.net", "wa.me"}),
    "netflix": frozenset({"netflix.com", "nflxext.com"}),
    "spotify": frozenset({"spotify.com", "scdn.co"}),
    "adobe": frozenset({"adobe.com", "adobe.io", "acrobat.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "dropbox": frozenset({"dropbox.com", "dropboxusercontent.com"}),
    "github": frozenset({"github.com", "githubusercontent.com"}),
    "gitlab": frozenset({"gitlab.com"}),
    "linkedin": frozenset({"linkedin.com", "licdn.com"}),
    "twitter": frozenset({"twitter.com", "x.com", "t.co"}),
    "discord": frozenset({"discord.com", "discordapp.com", "discord.gg"}),
    "telegram": frozenset({"telegram.org", "t.me"}),
    "tiktok": frozenset({"tiktok.com"}),
    "reddit": frozenset({"reddit.com", "redd.it"}),
    "snapchat": frozenset({"snapchat.com"}),
    "pinterest": frozenset({"pinterest.com"}),
    "zoom": frozenset({"zoom.us", "zoom.com"}),
    "slack": frozenset({"slack.com"}),
    "atlassian": frozenset({"atlassian.com", "atlassian.net", "jira.com", "bitbucket.org"}),
    "salesforce": frozenset({"salesforce.com", "force.com"}),
    "okta": frozenset({"okta.com"}),
    "cloudflare": frozenset({"cloudflare.com", "cloudflare.net"}),
    "godaddy": frozenset({"godaddy.com"}),
    "namecheap": frozenset({"namecheap.com"}),
    "digitalocean": frozenset({"digitalocean.com"}),
    "oracle": frozenset({"oracle.com"}),
    "ibm": frozenset({"ibm.com"}),
    "cisco": frozenset({"cisco.com"}),
    "intel": frozenset({"intel.com"}),
    "nvidia": frozenset({"nvidia.com"}),
    "samsung": frozenset({"samsung.com"}),
    "huawei": frozenset({"huawei.com"}),
    "xiaomi": frozenset({"mi.com", "xiaomi.com"}),
    "sony": frozenset({"sony.com", "playstation.com"}),
    "playstation": frozenset({"playstation.com", "sony.com"}),
    "xbox": frozenset({"xbox.com", "microsoft.com"}),
    "nintendo": frozenset({"nintendo.com", "nintendo.co.jp"}),
    "steam": frozenset({"steampowered.com", "steamcommunity.com", "valvesoftware.com"}),
    "steamcommunity": frozenset({"steamcommunity.com", "steampowered.com"}),
    "roblox": frozenset({"roblox.com"}),
    "epicgames": frozenset({"epicgames.com"}),
    "blizzard": frozenset({"blizzard.com", "battle.net"}),
    "openai": frozenset({"openai.com", "chatgpt.com"}),
    "chatgpt": frozenset({"chatgpt.com", "openai.com"}),
    "anthropic": frozenset({"anthropic.com", "claude.ai"}),
    "protonmail": frozenset({"proton.me", "protonmail.com"}),
    "yahoo": frozenset({"yahoo.com", "yahoo.co.jp", "ymail.com"}),
    "aol": frozenset({"aol.com"}),
    "zoho": frozenset({"zoho.com", "zoho.eu"}),
    "mailchimp": frozenset({"mailchimp.com"}),
    "shopify": frozenset({"shopify.com"}),
    "wordpress": frozenset({"wordpress.com", "wordpress.org"}),
    "squarespace": frozenset({"squarespace.com"}),
    "canva": frozenset({"canva.com"}),
    "figma": frozenset({"figma.com"}),
    "notion": frozenset({"notion.so", "notion.com"}),
    "wetransfer": frozenset({"wetransfer.com"}),
    # Global Finance, Payments & Crypto
    "paypal": frozenset({"paypal.com", "paypal.me"}),
    "stripe": frozenset({"stripe.com"}),
    "visa": frozenset({"visa.com", "visa.pl"}),
    "mastercard": frozenset({"mastercard.com", "mastercard.pl"}),
    "amex": frozenset({"americanexpress.com"}),
    "americanexpress": frozenset({"americanexpress.com"}),
    "chase": frozenset({"chase.com", "jpmorganchase.com"}),
    "bankofamerica": frozenset({"bankofamerica.com"}),
    "wellsfargo": frozenset({"wellsfargo.com"}),
    "citibank": frozenset({"citi.com", "citibank.com", "citibank.pl", "online.citibank.pl"}),
    "hsbc": frozenset({"hsbc.com", "hsbc.co.uk"}),
    "barclays": frozenset({"barclays.co.uk", "barclays.com"}),
    "lloyds": frozenset({"lloydsbank.com", "lloydsbank.co.uk"}),
    "natwest": frozenset({"natwest.com"}),
    "halifax": frozenset({"halifax.co.uk"}),
    "santander": frozenset({"santander.pl", "santander.com", "santander.co.uk", "santander.es"}),
    "deutschebank": frozenset({"db.com", "deutsche-bank.de"}),
    "commerzbank": frozenset({"commerzbank.de"}),
    "sparkasse": frozenset({"sparkasse.de"}),
    "volksbank": frozenset({"vr.de"}),
    "bnpparibas": frozenset({"bnpparibas.pl", "bnpparibas.com", "mabanque.bnpparibas"}),
    "creditagricole": frozenset({"credit-agricole.pl", "credit-agricole.fr"}),
    "societegenerale": frozenset({"societegenerale.fr", "societegenerale.com"}),
    "revolut": frozenset({"revolut.com"}),
    "wise": frozenset({"wise.com", "transferwise.com"}),
    "klarna": frozenset({"klarna.com"}),
    "skrill": frozenset({"skrill.com"}),
    "neteller": frozenset({"neteller.com"}),
    "payoneer": frozenset({"payoneer.com"}),
    "westernunion": frozenset({"westernunion.com"}),
    "venmo": frozenset({"venmo.com"}),
    "cashapp": frozenset({"cash.app"}),
    "intuit": frozenset({"intuit.com", "turbotax.com", "quickbooks.com"}),
    "turbotax": frozenset({"turbotax.com", "intuit.com"}),
    "binance": frozenset({"binance.com", "binance.us"}),
    "coinbase": frozenset({"coinbase.com"}),
    "kraken": frozenset({"kraken.com"}),
    "bybit": frozenset({"bybit.com"}),
    "okx": frozenset({"okx.com"}),
    "kucoin": frozenset({"kucoin.com"}),
    "metamask": frozenset({"metamask.io"}),
    "ledger": frozenset({"ledger.com"}),
    "trezor": frozenset({"trezor.io"}),
    "blockchain": frozenset({"blockchain.com"}),
    "trustwallet": frozenset({"trustwallet.com"}),
    "phantom": frozenset({"phantom.app"}),
    "uniswap": frozenset({"uniswap.org"}),
    "opensea": frozenset({"opensea.io"}),
    "robinhood": frozenset({"robinhood.com"}),
    "fidelity": frozenset({"fidelity.com"}),
    "schwab": frozenset({"schwab.com"}),
    "vanguard": frozenset({"vanguard.com"}),
    # Global Shipping, Retail & Travel
    "dhl": frozenset({"dhl.com", "dhl.de", "dhl.pl"}),
    "fedex": frozenset({"fedex.com"}),
    "ups": frozenset({"ups.com"}),
    "usps": frozenset({"usps.com"}),
    "royalmail": frozenset({"royalmail.com"}),
    "dpd": frozenset({"dpd.com", "dpd.com.pl", "dpd.de", "dpd.co.uk"}),
    "gls": frozenset({"gls-group.eu", "gls-poland.pl", "gls-group.com"}),
    "hermes": frozenset({"myhermes.de", "evri.com"}),
    "laposte": frozenset({"laposte.fr"}),
    "ebay": frozenset({"ebay.com", "ebay.de", "ebay.co.uk", "ebay.pl"}),
    "walmart": frozenset({"walmart.com"}),
    "target": frozenset({"target.com"}),
    "costco": frozenset({"costco.com"}),
    "bestbuy": frozenset({"bestbuy.com"}),
    "homedepot": frozenset({"homedepot.com"}),
    "ikea": frozenset({"ikea.com"}),
    "aliexpress": frozenset({"aliexpress.com"}),
    "alibaba": frozenset({"alibaba.com"}),
    "temu": frozenset({"temu.com"}),
    "shein": frozenset({"shein.com"}),
    "etsy": frozenset({"etsy.com"}),
    "zalando": frozenset({"zalando.pl", "zalando.de", "zalando.com"}),
    "vinted": frozenset({"vinted.pl", "vinted.com", "vinted.fr", "vinted.de", "vinted.co.uk"}),
    "booking": frozenset({"booking.com"}),
    "airbnb": frozenset({"airbnb.com", "airbnb.pl"}),
    "expedia": frozenset({"expedia.com"}),
    "uber": frozenset({"uber.com"}),
    "bolt": frozenset({"bolt.eu"}),
    "ryanair": frozenset({"ryanair.com"}),
    "wizzair": frozenset({"wizzair.com"}),
    "lufthansa": frozenset({"lufthansa.com"}),
    # Polish Banks, Payments, Couriers, E-Commerce, Telco & Gov
    "pkobp": frozenset({"pkobp.pl", "ipko.pl", "inteligo.pl"}),
    "ipko": frozenset({"ipko.pl", "pkobp.pl"}),
    "inteligo": frozenset({"inteligo.pl", "pkobp.pl"}),
    "mbank": frozenset({"mbank.pl", "mbank.cz", "mbank.sk"}),
    "ingbank": frozenset({"ing.pl", "ingbank.pl", "ing.com", "ing.de", "ing.nl"}),
    "mojeing": frozenset({"ing.pl", "ingbank.pl"}),
    "pekao": frozenset({"pekao.com.pl", "pekao24.pl"}),
    "pekao24": frozenset({"pekao24.pl", "pekao.com.pl"}),
    "bankmillennium": frozenset({"bankmillennium.pl"}),
    "millennium": frozenset({"bankmillennium.pl"}),
    "aliorbank": frozenset({"aliorbank.pl"}),
    "alior": frozenset({"aliorbank.pl"}),
    "velobank": frozenset({"velobank.pl"}),
    "nestbank": frozenset({"nestbank.pl"}),
    "pocztowy": frozenset({"pocztowy.pl"}),
    "bosbank": frozenset({"bosbank.pl"}),
    "blik": frozenset({"blik.com", "blikmobile.pl"}),
    "przelewy24": frozenset({"przelewy24.pl"}),
    "payu": frozenset({"payu.pl", "payu.com"}),
    "tpay": frozenset({"tpay.com"}),
    "dotpay": frozenset({"dotpay.pl"}),
    "autopay": frozenset({"autopay.pl", "bluemedia.pl"}),
    "inpost": frozenset({"inpost.pl", "paczkomaty.pl"}),
    "paczkomat": frozenset({"inpost.pl", "paczkomaty.pl"}),
    "allegro": frozenset({"allegro.pl", "allegrolokalnie.pl", "allegro.cz"}),
    "olx": frozenset({"olx.pl", "olx.com", "olx.ua", "olx.ro"}),
    "otomoto": frozenset({"otomoto.pl"}),
    "otodom": frozenset({"otodom.pl"}),
    "pocztapolska": frozenset({"poczta-polska.pl"}),
    "orlen": frozenset({"orlen.pl", "orlenpaczka.pl"}),
    "empik": frozenset({"empik.com"}),
    "mediaexpert": frozenset({"mediaexpert.pl"}),
    "eurocom": frozenset({"euro.com.pl"}),
    "xkom": frozenset({"x-kom.pl"}),
    "morele": frozenset({"morele.net"}),
    "ceneo": frozenset({"ceneo.pl"}),
    "biedronka": frozenset({"biedronka.pl"}),
    "zabka": frozenset({"zabka.pl"}),
    "lidl": frozenset({"lidl.pl", "lidl.de", "lidl.com"}),
    "rossmann": frozenset({"rossmann.pl", "rossmann.de"}),
    "pepco": frozenset({"pepco.pl", "pepco.eu"}),
    "orange": frozenset({"orange.pl", "orange.fr", "orange.com"}),
    "tmobile": frozenset({"t-mobile.pl", "t-mobile.com", "telekom.de"}),
    "plus": frozenset({"plus.pl"}),
    "play": frozenset({"play.pl"}),
    "vectra": frozenset({"vectra.pl"}),
    "polsat": frozenset({"polsatbox.pl", "polsat.pl", "plus.pl"}),
    "mobywatel": frozenset({"gov.pl", "mobywatel.gov.pl"}),
    "epuap": frozenset({"epuap.gov.pl", "gov.pl"}),
    "zus": frozenset({"zus.pl"}),
    "pgnig": frozenset({"pgnig.pl", "orlen.pl"}),
    "tauron": frozenset({"tauron.pl"}),
    "energa": frozenset({"energa.pl"}),
    "enea": frozenset({"enea.pl"}),
    "pge": frozenset({"gkpge.pl", "pge.pl"}),
    "pzu": frozenset({"pzu.pl"}),
    "interia": frozenset({"interia.pl"}),
    "onet": frozenset({"onet.pl"}),
    "wp": frozenset({"wp.pl"}),
    "o2": frozenset({"o2.pl", "o2.co.uk", "o2online.de"}),
    # Global Telecom / Gov / Misc high-phish targets
    "att": frozenset({"att.com"}),
    "verizon": frozenset({"verizon.com"}),
    "vodafone": frozenset({"vodafone.com", "vodafone.de", "vodafone.co.uk"}),
    "comcast": frozenset({"comcast.net", "xfinity.com"}),
    "xfinity": frozenset({"xfinity.com", "comcast.net"}),
    "swisscom": frozenset({"swisscom.ch"}),
    "telstra": frozenset({"telstra.com.au"}),
    "irs": frozenset({"irs.gov"}),
    "hmrc": frozenset({"gov.uk"}),
    "ameli": frozenset({"ameli.fr"}),
    "impots": frozenset({"impots.gouv.fr"}),
    "docomo": frozenset({"docomo.ne.jp"}),
    "rakuten": frozenset({"rakuten.co.jp", "rakuten.com"}),
    "mercadolibre": frozenset({"mercadolibre.com", "mercadolivre.com.br"}),
    "mercadopago": frozenset({"mercadopago.com", "mercadopago.com.br"}),
    "nubank": frozenset({"nubank.com.br"}),
    "itau": frozenset({"itau.com.br"}),
    "bradesco": frozenset({"bradesco.com.br"}),
    "bbva": frozenset({"bbva.com", "bbva.es", "bbva.mx"}),
    "caixabank": frozenset({"caixabank.es"}),
    "postbank": frozenset({"postbank.de"}),
    "unicredit": frozenset({"unicredit.it", "unicreditgroup.eu"}),
    "intesasanpaolo": frozenset({"intesasanpaolo.com"}),
    "poste": frozenset({"poste.it"}),
    "posten": frozenset({"posten.no"}),
    "postnord": frozenset({"postnord.se", "postnord.dk"}),
    "canadapost": frozenset({"canadapost-postescanada.ca"}),
    "auspost": frozenset({"auspost.com.au"}),
}

# Only brands with length >= 4 are used for substring/fuzzy typosquatting to avoid FPs
_FUZZY_BRANDS: tuple[str, ...] = tuple(b for b in BRAND_OFFICIAL_DOMAINS if len(b) >= 4)
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def normalize_confusables(text: str) -> str:
    """Fold Unicode homoglyphs, leetspeak, and common multi-char visual tricks ('rn'->'m', 'vv'->'w')."""
    lowered = text.lower()
    folded = "".join(HOMOGLYPH_MAP.get(ch, ch) for ch in lowered)
    folded = folded.translate(LEETSPEAK_TRANSLATION)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return folded


def damerau_levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    """Bounded Damerau-Levenshtein distance with early length cutoff."""
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    prev2: list[int] = []
    prev1 = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        min_row = i
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            val = min(prev1[j] + 1, curr[j - 1] + 1, prev1[j - 1] + cost)
            if i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, prev2[j - 2] + 1)
            curr[j] = val
            if val < min_row:
                min_row = val
        if min_row > max_dist:
            return max_dist + 1
        prev2 = prev1
        prev1 = curr
    return prev1[lb]


@dataclass(frozen=True, slots=True)
class BrandMatchResult:
    impersonation_in_subdomain: bool
    impersonation_in_path: bool
    impersonation_in_domain_token: bool
    typosquat_detected: bool
    min_typosquat_distance: int
    matched_brand: str | None


def detect_brand_impersonation(
    registered_domain: str,
    domain_label: str,
    subdomain: str,
    path: str,
) -> BrandMatchResult:
    """Detect brand mentions or typosquatting when the registered domain is NOT official for that brand."""
    reg_lower = registered_domain.lower()
    norm_domain = normalize_confusables(domain_label)
    norm_sub = normalize_confusables(subdomain)
    norm_path = normalize_confusables(path)

    sub_tokens = set(t for t in _TOKEN_SPLIT_RE.split(norm_sub) if len(t) >= 3)
    path_tokens = set(t for t in _TOKEN_SPLIT_RE.split(norm_path) if len(t) >= 4)
    dom_tokens = [t for t in _TOKEN_SPLIT_RE.split(norm_domain) if len(t) >= 3]
    dom_compact = re.sub(r"[^a-z0-9]", "", norm_domain)

    in_sub = False
    in_path = False
    in_dom_token = False
    typosquat = False
    min_dist = 99
    matched: str | None = None

    # 1. Exact/substring checks on subdomain & path tokens
    for tok in sub_tokens:
        if tok in BRAND_OFFICIAL_DOMAINS and reg_lower not in BRAND_OFFICIAL_DOMAINS[tok]:
            in_sub = True
            matched = matched or tok
            break

    if not in_sub and norm_sub:
        for brand in _FUZZY_BRANDS:
            if (
                len(brand) >= 5
                and brand in norm_sub
                and reg_lower not in BRAND_OFFICIAL_DOMAINS[brand]
            ):
                in_sub = True
                matched = matched or brand
                break

    for tok in path_tokens:
        if tok in BRAND_OFFICIAL_DOMAINS and reg_lower not in BRAND_OFFICIAL_DOMAINS[tok]:
            in_path = True
            matched = matched or tok
            break

    # 2. Brand embedded inside a spoofed registered domain (e.g. paypal-secure-login.com)
    for tok in dom_tokens:
        if tok in BRAND_OFFICIAL_DOMAINS and reg_lower not in BRAND_OFFICIAL_DOMAINS[tok]:
            in_dom_token = True
            matched = matched or tok
            break

    if not in_dom_token and len(dom_compact) >= 5:
        for brand in _FUZZY_BRANDS:
            if (
                len(brand) >= 5
                and brand in dom_compact
                and reg_lower not in BRAND_OFFICIAL_DOMAINS[brand]
            ):
                in_dom_token = True
                matched = matched or brand
                break

    # 3. Typosquatting via bounded Damerau-Levenshtein (distance 1 for len>=5, distance<=2 for len>=7)
    if dom_compact and len(dom_compact) >= 4:
        for brand in _FUZZY_BRANDS:
            if reg_lower in BRAND_OFFICIAL_DOMAINS[brand]:
                continue
            if abs(len(dom_compact) - len(brand)) > 2:
                continue
            max_d = 1 if len(brand) < 7 else 2
            dist = damerau_levenshtein(dom_compact, brand, max_dist=max_d)
            if dist <= max_d:
                if dist < min_dist:
                    min_dist = dist
                # Distance 0 after homoglyph/leetspeak folding (e.g. paypa1.com or pаypal.com) IS typosquatting!
                typosquat = True
                matched = matched or brand
                if dist == 0:
                    break

    return BrandMatchResult(
        impersonation_in_subdomain=in_sub,
        impersonation_in_path=in_path,
        impersonation_in_domain_token=in_dom_token,
        typosquat_detected=typosquat,
        min_typosquat_distance=min_dist if min_dist < 99 else -1,
        matched_brand=matched,
    )
