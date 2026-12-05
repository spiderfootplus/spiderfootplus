# Data providers

Audited register of every API-key data source, last reviewed **2026-10-17**. It is also available live from the CLI:

```sh
spiderfootplus providers                 # all
spiderfootplus providers -s dead         # retired sources
spiderfootplus providers --free          # anything with a free tier/trial
spiderfootplus providers --category dns  # by category
```

## At a glance

- **75** providers tracked
- Status: 69 alive · 4 degraded · 2 dead
- Access: 12 free · 41 freemium · 20 paid-only
- Free tier or trial today: 51 yes · 10 limited · 14 no

**Legend** — *access*: `free` usable at no cost · `freemium` free tier/trial then paid · `paid` paid only · `none` unusable. *status*: `alive` · `degraded` (works but needs porting/attention) · `dead` (retire).

## Providers by category

### Attack-surface

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [FullHunt](https://fullhunt.io/) | alive | freemium | yes | Free tier with monthly quota. Native module `fullhunt`. |
| [LeakIX](https://leakix.net/) | alive | freemium | yes | Free API key; paid for full fields. Native module `leakix`. |

### Blockchain

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Bitcoin Who's Who](https://bitcoinwhoswho.com/) | alive | freemium | yes | Free tier with a key. |
| [Etherscan](https://etherscan.io/) | alive | freemium | yes | Free tier; unified v2 API (2025). Legacy v1 module must be ported. |

### Bot / abuse

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [BotScout](https://botscout.com/) | alive | freemium | yes | Free tier with a key. |

### Breach / darkweb

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Intelligence X](https://intelx.io/) | alive | freemium | limited | Limited free API key; full access paid. |

### Breach data

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [DeHashed](https://www.dehashed.com/) | alive | paid | no | Paid subscription for API access. |
| [Have I Been Pwned](https://haveibeenpwned.com/) | alive | paid | no | API key is purchased; no free tier (Pwned Passwords remains free & keyless). |
| [Leak-Lookup](https://leak-lookup.com/) | alive | paid | no | Paid credits. |

### Certificate transparency

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Cert Spotter](https://sslmate.com/certspotter/) | alive | freemium | yes | Free tier; paid for higher limits. (crt.sh is used keyless by default.) |

### Company registry

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [OpenCorporates](https://opencorporates.com/) | alive | paid | limited | API needs approval; free for public-benefit use, otherwise paid. |

### DNS / domain history

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [SecurityTrails](https://securitytrails.com/) | alive | freemium | limited | Free tier tightened (~50/mo); paid above. Native module `securitytrails`. |

### DNS / domain tools

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [ViewDNS](https://viewdns.info/) | alive | freemium | limited | Free web UI; API is paid with a small free allowance. |

### Darkweb search

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Onion City / onion.link](https://onion.link/) | dead | none | no | Service gone / parked (robots-blocked, no API). Retire this module. |

### Data validation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [AbstractAPI](https://www.abstractapi.com/) | alive | freemium | yes | Free tier per product. |

### Developer footprint

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Stack Exchange](https://api.stackexchange.com/) | alive | free | yes | Free API; key optional for higher quota. |

### Domain / recon utility

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [C99.nl](https://api.c99.nl/) | alive | paid | no | Cheap lifetime key; no free tier. |

### Domain intelligence

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Host.io](https://host.io/) | alive | freemium | yes | Free tier (1k/mo) then paid. |

### Email discovery

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Hunter](https://hunter.io/) | alive | freemium | yes | Free plan 50 credits/mo; paid above. Native module `hunter`. |
| [Snov.io](https://snov.io/) | alive | freemium | yes | Free trial credits then paid. |

### Email reputation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [EmailRep](https://emailrep.io/) | alive | free | yes | Free API key (operated by Sublime Security); contact for higher limits. |

### Exposed buckets

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [GrayHatWarfare](https://buckets.grayhatwarfare.com/) | alive | freemium | yes | Free tier then paid. |

### Fraud / enrichment

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [SEON](https://seon.io/) | alive | paid | yes | Free trial then paid. |

### Geocoding

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Google Maps Platform](https://cloud.google.com/maps-platform/) | alive | paid | yes | Monthly free credit then paid. |

### Host & port intelligence

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Censys](https://search.censys.io/) | degraded | freemium | limited | Migrated to the Censys Platform API in 2024; legacy Search API deprecated. Free tier is small and rate-limited — module needs porting to the new API. |
| [Onyphe](https://www.onyphe.io/) | alive | freemium | limited | Free tier exists but was tightened; heavy use is paid. |
| [Shodan](https://www.shodan.io/) | alive | paid | no | One-time paid membership unlocks the API; free lookups are minimal. Native module `shodan`. |

### IP / fraud

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [IPQualityScore](https://www.ipqualityscore.com/) | alive | freemium | yes | Free tier 5k/mo. |

### IP / proxy intelligence

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Focsec](https://focsec.com/) | alive | freemium | yes | Free tier for VPN/proxy/Tor detection. |
| [Spur](https://spur.us/) | alive | paid | no | Enterprise anonymity/VPN detection; no self-serve free tier. |

### IP geolocation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [IPinfo](https://ipinfo.io/) | alive | freemium | yes | Generous free tier (50k/mo). |
| [Ipregistry](https://ipregistry.co/) | alive | freemium | yes | Free tier (100k complimentary) then paid. |
| [ipapi (ip-api)](https://ipapi.com/) | alive | freemium | yes | Free for non-commercial; commercial is paid. |
| [ipapi.com](https://ipapi.com/) | alive | freemium | yes | APILayer; small free tier. |
| [ipstack](https://ipstack.com/) | alive | freemium | yes | APILayer; free tier 100/mo, HTTPS paid. |

### IP reputation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [AbuseIPDB](https://www.abuseipdb.com/) | alive | freemium | yes | Free tier 1k checks/day with an account. Native module `abuseipdb`. |
| [FraudGuard](https://fraudguard.io/) | alive | freemium | yes | Free tier 1k/mo. |
| [GreyNoise](https://greynoise.io/) | alive | freemium | limited | Enterprise API is paid; Community API is free (see greynoise_community). |
| [GreyNoise Community](https://greynoise.io/) | alive | free | yes | Free community endpoint, rate-limited. |
| [Project Honey Pot](https://www.projecthoneypot.org/) | alive | free | yes | Free http:BL key. |

### Imagery / social

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Flickr](https://www.flickr.com/) | alive | free | yes | Free API key (non-commercial). |

### Malware

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [MalwarePatrol](https://www.malwarepatrol.net/) | alive | freemium | yes | Free trial then paid. |
| [OPSWAT MetaDefender](https://metadefender.opswat.com/) | alive | freemium | yes | Free tier with an account. |

### Malware sandbox

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Hybrid Analysis](https://www.hybrid-analysis.com/) | alive | free | yes | Free with a vetted account. |

### Mobile malware

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Koodous](https://koodous.com/) | alive | freemium | yes | Relaunched; free tier for APK intel. |

### Name analysis

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [NameAPI](https://www.nameapi.org/) | alive | freemium | yes | Free tier (stamps) then paid. |

### Network / ASN

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [NetworksDB](https://networksdb.io/) | alive | freemium | yes | Free tier with daily cap. |

### OSINT enrichment

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Social Links](https://sociallinks.io/) | alive | paid | no | Enterprise SL API; paid only. |

### Passive DNS

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Zetalytics](https://zetalytics.com/) | alive | paid | yes | Free trial then paid. |

### Paste search

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Pastebin](https://pastebin.com/) | degraded | paid | no | Scraping API needs a PRO (paid) account; keyless scraping is blocked. Low value now. |

### Person enrichment

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [FullContact](https://www.fullcontact.com/) | degraded | paid | no | Pivoted to enterprise identity resolution; self-serve person-enrichment free tier is gone. Sales-led only. |

### Phone / data tools

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [NeutrinoAPI](https://www.neutrinoapi.com/) | alive | freemium | yes | Free tier then paid. |

### Phone intelligence

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Twilio Lookup](https://www.twilio.com/) | alive | paid | yes | Trial credit then pay-as-you-go. |

### Phone validation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [numverify](https://numverify.com/) | alive | freemium | yes | APILayer; free tier then paid. |

### SMS / phone

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [TextMagic](https://www.textmagic.com/) | alive | paid | yes | Trial then paid. |

### Social discovery

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Social Profiles (Google CSE)](https://developers.google.com/custom-search) | alive | freemium | yes | Uses Google CSE; same free quota. |

### Subdomain dataset

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [ProjectDiscovery Chaos](https://chaos.projectdiscovery.io/) | alive | free | yes | Free API key for the public subdomain dataset. Native module `projectdiscovery`. |

### Technology fingerprint

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [BuiltWith](https://builtwith.com/) | alive | paid | limited | API is paid; very small free lookups. |
| [WhatCMS](https://whatcms.org/) | alive | freemium | yes | Free tier then paid. |

### Threat intelligence

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [AlienVault OTX](https://otx.alienvault.com/) | alive | free | yes | Free with an account. Native module `alienvault`. |
| [CIRCL](https://www.circl.lu/) | alive | free | yes | Free for research (CVE/BGP/passive DNS/SSL). |
| [IBM X-Force Exchange](https://exchange.xforce.ibmcloud.com/) | alive | freemium | yes | Free tier with an account. |
| [Pulsedive](https://pulsedive.com/) | alive | freemium | yes | Free tier then paid. |
| [VirusTotal](https://www.virustotal.com/) | alive | freemium | yes | Free public API v3 (4 requests a minute, 500 a day). Native module `virustotal`; the legacy module uses v3 too. |
| [abuse.ch](https://abuse.ch/) | alive | free | yes | Free, but now requires an Auth-Key (free account) since 2024. |

### Torrent intel

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [IKnowWhatYouDownload](https://iknowwhatyoudownload.com/) | alive | paid | limited | Paid API; limited demo. |

### URL reputation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Google Safe Browsing](https://developers.google.com/safe-browsing) | alive | free | yes | Free Lookup API with a key. |
| [urlscan.io](https://urlscan.io/) | alive | freemium | yes | Search answers without a key (checked 2026-12-05); a free account key raises the quota. Native module `urlscan`. |

### WHOIS

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [JsonWHOIS](https://jsonwhois.com/) | degraded | freemium | limited | Low activity; confirm it is still maintained before relying on it. |

### WHOIS history

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Whoisology](https://whoisology.com/) | alive | paid | no | Paid. |
| [Whoxy](https://www.whoxy.com/) | alive | paid | no | Cheap paid credits; no real free tier. |

### Web search

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Bing Shared IP](https://www.bing.com/) | dead | none | no | Bing Search APIs retired by Microsoft (2023). No replacement — retire this module. |
| [Google Custom Search](https://developers.google.com/custom-search) | alive | freemium | yes | 100 queries/day free, then paid per 1k. |

### Wi-Fi geolocation

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [WiGLE](https://wigle.net/) | alive | free | yes | Free with an account; rate-limited. |

### Zone / domain data

| Provider | Status | Access | Free tier | Notes |
| --- | --- | --- | --- | --- |
| [Zonefiles.io](https://zonefiles.io/) | alive | paid | no | Paid. |

## Retired / degraded — action needed

| Provider | Status | Why |
| --- | --- | --- |
| Censys | degraded | Migrated to the Censys Platform API in 2024; legacy Search API deprecated. Free tier is small and rate-limited — module needs porting to the new API. |
| FullContact | degraded | Pivoted to enterprise identity resolution; self-serve person-enrichment free tier is gone. Sales-led only. |
| JsonWHOIS | degraded | Low activity; confirm it is still maintained before relying on it. |
| Bing Shared IP | dead | Bing Search APIs retired by Microsoft (2023). No replacement — retire this module. |
| Onion City / onion.link | dead | Service gone / parked (robots-blocked, no API). Retire this module. |
| Pastebin | degraded | Scraping API needs a PRO (paid) account; keyless scraping is blocked. Low value now. |

> This table is generated from `data/providers.yaml`. Update that file (and the nightly health check, once live) rather than editing here.
