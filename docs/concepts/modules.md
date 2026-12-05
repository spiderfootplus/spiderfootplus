# Modules

A module is a small async unit that watches some event types and produces others.
`spiderfootplus modules` lists them; a `[key]` marker means the module needs an API key,
`[py]` means it is a legacy Python module running through the bridge.

Native modules that ship today include DNS resolution, certificate-transparency
lookups (crt.sh), HTTP probing, a rate-limited port scanner, archive/parameter
crawling, DNS records (MX/NS/TXT/SPF/DMARC/CAA), TLS certificate inspection,
security-header checks, well-known file discovery (robots/sitemap/security.txt),
a depth-limited site map that lists a site's pages and its input surface
(forms, sign-in and upload pages, and query parameters), subdomain brute
force with wildcard detection, the template vulnerability scanner, and domain
registration over RDAP (whois).

Modules that need a third-party API read their key from configuration — see
[Data providers](../reference/providers.md) for which sources are alive and which
still have a free tier.

To add one, see [Add an integration](../guides/add-an-integration.md).
