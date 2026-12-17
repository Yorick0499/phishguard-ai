"""Fetch live public threat intel feeds & Tranco Top 1M, plus generate Hard Negatives."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path

import httpx

FEEDS_DIR = Path("ml/data/feeds")
TIMEOUT = 25.0

OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_recent/"
CERT_PL_URL = "https://hole.cert.pl/domains/v2/domains.txt"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"

# Realistic benign Hard Negatives that naive models misclassify as phishing:
# - Legitimate OAuth / SSO / login / billing pages
# - Legitimate free-hosting / cloud SaaS sites (github.io, vercel.app, pages.dev, godaddysites.com)
# - Legitimate shorteners, Polish banks, couriers, e-commerce, and deep parameterized URLs
HARD_NEGATIVE_URLS: list[str] = [
    # Legitimate logins, OAuth, SSO, billing
    "https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&flowName=GlifWebSignIn",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=00000003&response_type=code&scope=openid",
    "https://appleid.apple.com/auth/authorize?client_id=com.apple.cloud&response_type=code",
    "https://www.paypal.com/signin?returnUri=https%3A%2F%2Fwww.paypal.com%2Fmyaccount%2Fsummary",
    "https://github.com/login?return_to=https%3A%2F%2Fgithub.com%2Fsettings%2Fsecurity",
    "https://gitlab.com/users/sign_in",
    "https://id.atlassian.com/login?application=jira",
    "https://auth.docker.com/u/login/identifier?state=hKFo2SB",
    "https://signin.aws.amazon.com/signin?redirect_uri=https%3A%2F%2Fconsole.aws.amazon.com%2F",
    "https://dash.cloudflare.com/login",
    "https://dashboard.stripe.com/login",
    "https://billing.stripe.com/p/login/test_12345",
    "https://www.dropbox.com/login?cont=https%3A%2F%2Fwww.dropbox.com%2Fhome",
    "https://account.adobe.com/security",
    "https://www.linkedin.com/checkpoint/lg/login",
    "https://www.amazon.com/ap/signin?openid.pape.max_auth_age=0",
    "https://www.netflix.com/pl-en/login",
    "https://accounts.spotify.com/en/login",
    "https://discord.com/login?redirect_to=%2Fchannels%2F%40me",
    "https://store.steampowered.com/login/?redir=account",
    "https://www.ebay.com/signin/",
    "https://account.docusign.com/oauth/auth",
    "https://app.slack.com/client/T0001/C0001",
    "https://zoom.us/signin#/login",
    "https://www.revolut.com/app-login/",
    "https://wise.com/login",
    "https://www.coinbase.com/signin",
    "https://accounts.binance.com/en/login",
    # Legitimate Polish banks, couriers, e-commerce, gov
    "https://www.ipko.pl/login",
    "https://online.mbank.pl/pl/Login",
    "https://login.ingbank.pl/mojeing/app/#login",
    "https://www.centrum24.pl/centrum24-web/login",
    "https://www.pekao24.pl/logowanie",
    "https://www.bankmillennium.pl/logowanie",
    "https://system.aliorbank.pl/sign-in",
    "https://goonline.bnpparibas.pl/#!/login",
    "https://ca24.credit-agricole.pl/web-client/login",
    "https://inpost.pl/sledzenie-przesylek?number=620000123456789012345678",
    "https://manager.paczkomaty.pl/auth/login",
    "https://allegro.pl/logowanie?origin_url=%2Fmoje-allegro%2Fzakupy",
    "https://www.olx.pl/konto/",
    "https://www.vinted.pl/member/signup/select_type",
    "https://www.poczta-polska.pl/sledzenie-przesylek/",
    "https://tracktrace.dpd.com.pl/parcelDetails?typ=1&p1=0000123456789",
    "https://www.dhl.com/pl-pl/home/tracking.html",
    "https://obywatel.gov.pl/nforms/ezdrowie",
    "https://login.gov.pl/login/login?ssot=abc123def",
    "https://www.zus.pl/portal/logowanie.npi",
    "https://panel.przelewy24.pl/logowanie",
    "https://secure.payu.com/pay/?orderId=123456789",
    "https://www.x-kom.pl/logowanie",
    "https://www.morele.net/login",
    "https://www.empik.com/logowanie",
    "https://www.mediaexpert.pl/login",
    # Legitimate free hosting / cloud / SaaS / docs sites (preventing blanket cloud-host FP)
    "https://pytorch.github.io/tutorials/beginner/basics/intro.html",
    "https://scikit-learn.github.io/stable/modules/classes.html",
    "https://fastapi.tiangolo.com/tutorial/security/oauth2-jwt/",
    "https://nextjs-commerce.vercel.app/search/featured",
    "https://ui-docs.vercel.app/docs/components/button",
    "https://developers-demo.pages.dev/guides/getting-started",
    "https://react-router-docs.netlify.app/en/main/start/overview",
    "https://my-bakery-shop.godaddysites.com/menu",
    "https://local-photography-studio.godaddysites.com/contact",
    "https://johndoe-portfolio.github.io/projects/ml-pipeline",
    "https://open-source-lib.readthedocs.io/en/latest/api.html",
    "https://status.openai.com/incidents/2026",
    "https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit",
    "https://sites.google.com/view/university-cs-course/syllabus",
    "https://storage.googleapis.com/public-datasets/readme.txt",
    "https://my-startup.webflow.io/pricing",
    "https://design-system.framer.website/components",
    "https://personal-notes.notion.site/Engineering-Handbook-12345",
    "https://tech-blog.wordpress.com/2026/01/15/rust-async-guide/",
    "https://math-notes.blogspot.com/2025/11/linear-algebra.html",
    "https://company-portal.azurewebsites.net/api/health",
    "https://demo-dashboard.herokuapp.com/analytics",
    "https://static-assets.r2.dev/images/logo.webp",
    # Legitimate shorteners / links
    "https://t.co/abc123XYZ",
    "https://bit.ly/3pythonDocs",
    "https://tinyurl.com/wiki-homepage",
    "https://youtu.be/dQw4w9WgXcQ",
    "https://lnkd.in/gExamplePost",
    "https://wa.me/48123456789",
    # Legitimate deep URLs with hashes, UUIDs, tokens, ports, subdomains
    "https://en.wikipedia.org/wiki/Phishing#Link_manipulation",
    "https://stackoverflow.com/questions/78912345/how-to-configure-oauth2-in-fastapi",
    "https://docs.python.org/3.12/library/urllib.parse.html",
    "https://arxiv.org/pdf/2305.12345.pdf",
    "https://www.youtube.com/watch?v=9bZkp7q19f0&list=RD9bZkp7q19f0&index=1",
    "https://news.ycombinator.com/item?id=41234567",
    "https://www.bbc.co.uk/news/technology-68123456",
    "https://www.gov.uk/government/organisations/hm-revenue-customs",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
    "https://hub.docker.com/_/python/tags?page=1&name=3.12-slim",
    "https://pypi.org/project/pydantic/2.9.2/",
    "https://www.npmjs.com/package/next/v/15.0.0",
    "https://huggingface.co/google/electra-small-discriminator",
    "https://www.microsoft.com/en-us/security/business/security-101/what-is-phishing",
    "https://www.walmart.com/ip/Apple-AirPods-Pro-2nd-Generation/1752657021",
    "https://www.target.com/c/electronics/-/N-5xtg6",
    "https://support.apple.com/en-us/102568",
    "https://cloud.google.com/security/products/web-risk",
    "https://www.cloudflare.com/learning/security/threats/phishing-attack/",
    "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
    "https://www.cert.pl/en/warning-list/",
    "https://niebezpiecznik.pl/post/jak-rozpoznac-phishing/",
    "https://zaufanatrzeciastrona.pl/post/uwaga-na-falszywe-sms-y/",
    "https://sekurak.pl/bezpieczenstwo-aplikacji-webowych/",
]


def _download_text(client: httpx.Client, url: str) -> str | None:
    try:
        resp = client.get(url, follow_redirects=True, timeout=TIMEOUT)
        resp.raise_for_status()
        return resp.text
    except Exception as exc:
        print(f"[WARN] Failed to fetch {url}: {exc}")
        return None


def ingest_all() -> dict[str, int]:
    FEEDS_DIR.mkdir(parents=True, exist_ok=True)
    summary: dict[str, int] = {}

    headers = {"User-Agent": "PhishGuard-AI-Research/1.0"}
    with httpx.Client(headers=headers) as client:
        # 1. OpenPhish
        text = _download_text(client, OPENPHISH_URL)
        if text:
            urls = [
                line.strip()
                for line in text.splitlines()
                if line.strip().startswith(("http://", "https://"))
            ]
            (FEEDS_DIR / "openphish.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
            summary["openphish"] = len(urls)
        else:
            summary["openphish"] = 0

        # 2. URLhaus recent active URLs + CERT.pl official phishing domain warning list
        uh_urls: list[str] = []
        text = _download_text(client, URLHAUS_URL)
        if text:
            uh_urls.extend(
                line.strip()
                for line in text.splitlines()
                if line.strip()
                and not line.startswith("#")
                and line.strip().startswith(("http://", "https://"))
            )
        cert_text = _download_text(client, CERT_PL_URL)
        if cert_text:
            cert_doms = [
                line.strip().lower()
                for line in cert_text.splitlines()
                if line.strip() and not line.startswith("#") and "." in line
            ]
            # Most recent 5,000 active phishing domains from CERT.pl
            uh_urls.extend(f"https://{d}/" for d in cert_doms[-5000:])
        if uh_urls:
            (FEEDS_DIR / "urlhaus.txt").write_text("\n".join(uh_urls) + "\n", encoding="utf-8")
        summary["urlhaus_and_certpl"] = len(uh_urls)

        # 3. Tranco Top 1M (skip re-download if freshly cached)
        tranco_out = FEEDS_DIR / "tranco_top200k.csv"
        if tranco_out.is_file() and tranco_out.stat().st_size > 1_000_000:
            summary["tranco_domains"] = 200_000
        else:
            try:
                resp = client.get(TRANCO_ZIP_URL, follow_redirects=True, timeout=45.0)
                resp.raise_for_status()
                with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                    csv_name = zf.namelist()[0]
                    raw_csv = zf.read(csv_name).decode("utf-8", errors="ignore")
                rows = []
                for rank_str, dom in csv.reader(io.StringIO(raw_csv)):
                    rows.append((int(rank_str), dom.strip().lower()))
                with tranco_out.open("w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["rank", "domain"])
                    w.writerows(rows[:200_000])
                summary["tranco_domains"] = min(len(rows), 200_000)
            except Exception as exc:
                print(f"[WARN] Failed to fetch Tranco: {exc}")
                summary["tranco_domains"] = 0

    # 4. Save Hard Negatives
    (FEEDS_DIR / "hard_negatives.txt").write_text(
        "\n".join(HARD_NEGATIVE_URLS) + "\n", encoding="utf-8"
    )
    summary["hard_negatives"] = len(HARD_NEGATIVE_URLS)

    (FEEDS_DIR / "ingest_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("Ingest summary:", json.dumps(summary))
    return summary


if __name__ == "__main__":
    ingest_all()
