# Write a vulnerability template

The template scanner checks web hosts for exposed files, panels and
misconfigurations, and can ask [DNS questions](#dns-questions) about the host
names a scan finds. A template is a YAML file in
`crates/spiderfootplus-templates/templates/`; it is embedded into the binary at build time, so
adding one is just dropping in a file. You can also keep templates in a
directory of your own and [run them without rebuilding](#run-your-own-directory).

```yaml
id: env-file-exposed
info:
  name: Exposed .env file
  severity: high              # critical | high | medium | low | info
  tags: [exposure, config]
http:
  - method: GET
    redirects: true           # follow redirects; off unless you say so
    path: ["/.env", "/.env.local", "/.env.production"]
    stop-at-first-match: true
    matchers-condition: and   # all matchers must pass
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body            # body | header | status | all | a header's name
        regex: ["(?m)^[A-Z0-9_]+=", "(APP_|DB_|AWS_|SECRET|API_KEY)"]
        condition: and        # all regex must match
```

A template is read in full or not at all. An unknown field, a pattern or
expression that does not compile, or a placeholder nothing fills in is an
error that names the problem, so a template never loads and then quietly
checks nothing.

## Requests

Each entry under `http` sends one or more requests to the scan target and
applies its matchers to every answer.

| field | meaning |
| --- | --- |
| `method` | `GET` (default), `HEAD`, `OPTIONS` or `POST` |
| `path` | paths on the target; `/x` and `{{BaseURL}}/x` are the same |
| `headers`, `body` | sent with every path |
| `raw` | whole requests written out, instead of `path` (below) |
| `redirects` | `true` follows redirects (up to 5). Off by default: the matchers see the answer to the request as written |
| `stop-at-first-match` | stop after the first path that fires |
| `req-condition` | apply the matchers once, after the last request (see [Several requests](#several-requests)) |

Templates observe. A method that changes the remote side (`PUT`, `DELETE`,
`PATCH`) is refused, and a request always goes to the scan target: one that
names another host is refused when the template is read and never sent.

### Raw requests

`raw` writes the request out: a request line, headers, a blank line and a
body. It is sent through the same HTTP client as everything else, so the
proxy, the scan scope and the per-host limit apply; the client sets `Host`
and `Content-Length` itself.

```yaml
http:
  - raw:
      - |
        POST /graphql HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"query":"{__typename}"}
    matchers:
      - type: word
        words: ['"__typename"']
```

### Placeholders

`{{name}}` in a path, a raw request, a header value or a body is filled in
before the request is sent.

| placeholder | for `https://app.example.com:8443` |
| --- | --- |
| `{{BaseURL}}`, `{{RootURL}}` | `https://app.example.com:8443` |
| `{{Hostname}}` | `app.example.com:8443` |
| `{{Host}}`, `{{FQDN}}` | `app.example.com` |
| `{{Port}}` | `8443` |
| `{{Scheme}}` | `https` |
| `{{Path}}` | the path of the base URL, empty for a host root |

A placeholder can also be one of the template's `variables`, a value an
earlier extractor found, or an [expression](#expressions) over those:
`{{base64(Host)}}`.

```yaml
variables:
  product: Acme
  probe: "/{{to_lower(product)}}/status"
```

A request whose placeholder has no value yet (an extractor found nothing) is
not sent.

## Matchers

| type | matches on |
| --- | --- |
| `status` | the HTTP status code (`status: [200, 403]`) |
| `word` | literal substrings (`words: [...]`, `condition: and/or`); `encoding: hex` for words written as hex |
| `regex` | regular expressions (`regex: [...]`) |
| `size` | the length of the part in bytes (`size: [1024]`) |
| `dsl` | [expressions](#expressions) (`dsl: [...]`, `condition: and/or`) |

Each matcher takes `part`, `case_insensitive: true`, `negative: true` to
invert it, and an optional `name`, which the finding shows when the matcher
passes. The request's `matchers-condition` (`and`/`or`) combines the matchers.

`part` is `body` (the default), `header` (all headers), `status`, `all`
(status, headers and body together) or one header by name, lower case with
`-` written `_`: `content_type`, `location`, `x_powered_by`. A matcher on a
part the answer does not have does not pass, and `negative` does not turn
that into a pass.

### Expressions

A `dsl` matcher is an expression that is true or false:

```yaml
matchers:
  - type: dsl
    dsl:
      - 'status_code == 200 && contains(to_lower(body), "index of /")'
      - 'compare_versions(version, ">= 2.0.0", "< 2.4.7")'
    condition: and
```

**Values:** `status_code`, `content_length`, `body`, `all_headers` (or
`header`), `raw` (status, headers and body), every header by name
(`content_type`, `server`), the placeholders above, the template's
`variables` and what extractors found.

**Operators:** `&&` `||` `!`, `==` `!=` `<` `<=` `>` `>=`, `=~` and `!~`
(matches a regular expression), `+` `-` `*` `/` `%`, and parentheses.
Strings take single, double or back quotes.

**Functions:**

| | |
| --- | --- |
| text | `contains` `contains_all` `contains_any` `starts_with` `ends_with` `len` `to_lower` `to_upper` `trim_space` `trim` `trim_left` `trim_right` `trim_prefix` `trim_suffix` `replace` `replace_regex` `regex` `concat` `join` |
| conversion | `to_string` `to_number` `base64` `base64_decode` `hex_encode` `hex_decode` `url_encode` `url_decode` |
| hashes | `md5` `sha256` |
| versions | `compare_versions(version, ">= 1.2", "< 2.0")` |

An expression that cannot be evaluated (a header the answer does not have, a
number compared with text) does not match. There are no functions that reach
outside the response: no random values, no clock, no out-of-band callbacks.

## Extractors

An extractor pulls values out of an answer. They are shown with the finding,
and a named one can be used by later requests and by expressions.

| type | reads |
| --- | --- |
| `regex` | `regex: [...]`, with `group` for a capture group |
| `kval` | headers by name: `kval: [server, x_powered_by]` |
| `dsl` | the value of an expression |
| `json` | paths into a JSON answer: `json: ['.build.version']` |

```yaml
extractors:
  - type: regex
    name: version
    part: body
    group: 1
    regex: ['Product ([0-9.]+)']
```

`internal: true` keeps a value for later requests without showing it. A
finding shows at most five values per extractor and 120 characters of each.

### JSON paths

A `json` extractor reads the part as JSON and walks it:

| path | reads |
| --- | --- |
| `.version` , `.build.version` | a member, and a member of that |
| `."content type"` , `.["content type"]` | a member whose name is not a plain word |
| `.items[0]` , `.items[-1]` | an element; negative counts from the end |
| `.items[]` | every element of a list, or every value of an object |
| `.items[] \| .name` | one path applied to what another found |

```yaml
extractors:
  - type: json
    name: modules
    json: ['.modules[].name']
```

Text is reported as it is, numbers and `true`/`false` as written, an object
or list as JSON. `null`, a member that is not there and an answer that is not
JSON give nothing. Only paths are read: a filter that computes or selects
(`select(...)`, `keys`, `length`, `,`) is refused when the template is read.

## Several requests

A template can hold several `http` entries. They run in order, and a value
an earlier one extracted fills the placeholders of a later one:

```yaml
http:
  - path: ["/login"]
    extractors:
      - type: regex
        name: build
        internal: true
        group: 1
        regex: ['data-build="([a-z0-9]+)"']
  - path: ["/api/status?build={{build}}"]
    matchers:
      - type: word
        words: ['"edition"']
```

To compare the answers to several requests, name them by position:
`body_1`, `status_code_2`, `location_1`. The matchers then run once, after
the last request, and the entry is one finding:

```yaml
http:
  - path: ["/", "/does-not-exist-7f3a"]
    matchers:
      - type: dsl
        dsl: ['status_code_1 == 200 && status_code_2 == 200 && len(body_1) == len(body_2)']
```

`req-condition: true` asks for the same without a numbered name.
`stop-at-first-match: true` at the top of a template stops at the first
entry that fires.

## DNS questions

A template can ask DNS about a host instead of, or as well as, sending it
HTTP. Each entry under `dns` asks for one record type and applies its
matchers to the answer:

```yaml
id: dmarc-policy-none
info:
  name: DMARC policy does not act on failures
  severity: low
dns:
  - name: "_dmarc.{{FQDN}}"   # the host, or a name under it; default {{FQDN}}
    type: TXT                 # A AAAA CNAME MX NS TXT SOA PTR CAA SRV; default A
    matchers:
      - type: word
        words: ["p=none"]
    extractors:
      - type: regex
        name: record
        regex: ['v=DMARC1[^\n]*']
```

| part | holds |
| --- | --- |
| `answer` (also `body`, `raw`, `all`: the default) | the records, one a line, columns separated by tabs: `name. 300 IN TXT v=DMARC1; p=none` |
| `rcode` | `NOERROR`, or `NXDOMAIN` when the name does not exist |

`word`, `regex`, `size` and `dsl` matchers and `regex` and `dsl` extractors
work as they do for HTTP; expressions read `answer` and `rcode`. A DNS answer
has no status and no headers, so `status` matchers and `kval` extractors are
refused there.

- The questions are asked once for each host name the scan finds
  (`INTERNET_NAME`), through the same resolver the DNS modules use. DNS
  queries do not pass through `--proxy`.
- A question is about the scan target: its name must end with `{{FQDN}}`
  (`{{Host}}` and `{{Hostname}}` are the same there), and a name that is not
  the host or under it is never asked.
- A name with no record of the type, or one that does not exist, is an
  answer, and a `negative` matcher can fire on it. When no server answers
  (a timeout, a refusal, SERVFAIL) nothing is concluded and the entry does
  not fire.
- `dns` and `http` entries of one template run apart: a value extracted by
  one is not in reach of the other.

## Port banners

Many services say who they are as soon as a connection opens: SSH, FTP,
SMTP, Telnet, MySQL. The port scan keeps that first answer, and a template's
`tcp` entries read it:

```yaml
id: openssh-before-8
info:
  name: OpenSSH older than 8.0
  severity: low
tcp:
  - ports: [22, 2222]          # leave out to read the banner of any port
    matchers-condition: and
    matchers:
      - type: word
        words: ["SSH-2.0-OpenSSH_"]
      - type: dsl
        dsl: ['compare_versions(version, "< 8.0")']
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ['OpenSSH_([0-9]+\.[0-9]+)']
```

The banner is the part `banner` (also `data`, `body`, `raw`, `all`: the
default). `word`, `regex`, `size` and `dsl` matchers and `regex` and `dsl`
extractors work as they do for HTTP. The placeholders are `{{Host}}` (the
address), `{{Port}}` and `{{Hostname}}` (the two together). A banner has no
status, no headers and is not JSON, so those matchers and extractors are
refused.

- Nothing is sent and no connection is opened for a `tcp` entry. It reads
  the banner the `port_scan` module reported (`TCP_PORT_OPEN_BANNER`), so it
  needs a scan that includes `port_scan`, and it sees only services that
  speak first. An entry cannot send data to a port (`inputs`): that would
  be more than observing, and it is refused when the template is read.
- `tcp` entries run apart from the `http` and `dns` entries of the same
  template.

## Certificates

A template's `ssl` entries read the certificate a host served:

```yaml
id: certificate-from-internal-ca
info:
  name: Certificate issued by the internal CA on a public host
  severity: low
ssl:
  - matchers:
      - type: word
        part: issuer
        words: ["Example Corp Internal CA"]
    extractors:
      - type: regex
        name: expires
        part: not_after
        regex: ['^[0-9-]+']
```

The parts are `subject`, `issuer`, `not_after` (the expiry, RFC 3339) and
`serial`; `certificate` (also `body`, `raw`, `all`: the default) is all of
them, one `name: value` line each. The placeholders are `{{Host}}`,
`{{Port}}` and `{{Hostname}}` (the two together). `word`, `regex`, `size`
and `dsl` matchers and `regex` and `dsl` extractors work as they do for
HTTP.

- No connection is opened for an `ssl` entry. It reads the certificate the
  `tls_cert` module reported (`SSL_CERTIFICATE_RAW`), so it needs a scan
  that includes `tls_cert`, and it sees the port that module asks (443
  unless its `port` option says otherwise). An entry cannot name an address
  or a TLS version to try.
- Expired, expiring, mismatched and self-signed certificates are already
  reported by `tls_cert` and `tls_health`; a template is for what is
  particular to you, such as an issuer or a name that should not be there.

## Avoid false positives

Single-page apps return `200` with HTML for almost any path. Always pair a status
matcher with a **content signature**: a word or regex that proves the file is
really what you think, like `"[core]"` for a `.git/config` or
`"-----BEGIN .* PRIVATE KEY-----"` for a key. The bundled templates are good models.

## Severity

Severity maps to the finding's event type (`VULNERABILITY_CVE_*` /
`VULNERABILITY_GENERAL`) and feeds the vulnerability correlation rules.

## Test it

```sh
cargo test -p spiderfootplus-templates
spiderfootplus templates                 # confirm it loads with the right severity
spiderfootplus scan <a test host> -m template_scan
```

## Run your own directory

Point a scan at a directory (or one file) to run its templates on top of the
bundled set, without rebuilding:

```sh
spiderfootplus scan <host> -m template_scan --set template_scan.templatedir=./my-templates
```

A template with the `id` of a bundled one replaces it, so you can retune a
check. A file the engine cannot run is left out and named in the log; the
rest still load. If the directory does not exist or holds nothing usable, the
module stops with the reason instead of running without your templates.

To see what a directory gives before you scan with it:

```sh
spiderfootplus templates --dir ./my-templates
```

This lists every file left out and why.

## Importing existing template sets

The format follows the widely used public one (`id`, `info`, `http` and `dns`
with `matchers` and `extractors`, `raw`, `dsl`, `variables`,
`matchers-condition`, `part`, `negative`, ...), and a directory is read with
that format's rules, so
templates written for it work unchanged when the engine can run all of them.

A template is refused, with the reason, when:

- it uses another protocol (`tcp`, `ssl`, `file`, `headless`,
  `javascript`, `code`, ...), a `flow` script, or is `self-contained`;
- it needs something the engine does not have: payload lists, malformed
  (`unsafe`) requests, pipelining, a shared session cookie, out-of-band
  callbacks, response timing, random values, `xpath` extractors, a `json`
  extractor that is more than a path, `binary` matchers, or a function not
  in the table above;
- its `dns` question is one the engine does not ask: a record type outside
  the list above, a class other than `IN`, no recursion, a trace, resolvers
  of its own, a name built from `{{RDN}}` or another placeholder the engine
  does not fill in, or a part of the answer other than `answer` and `rcode`;
- it does more than observe: a method other than `GET`, `HEAD`, `OPTIONS` or
  `POST`, or a tag that says it stresses the target, guesses credentials or
  carries an attack payload (`intrusive`, `dos`, `fuzz`, `brute-force`,
  `default-login`, `rce`, `sqli`, `xss`, `lfi`, `ssrf`, `ssti`, `xxe`,
  `traversal`, `redirect`, `auth-bypass`, ...).

The tag rule is a filter, not a proof: a public template is tagged by its
author. Read what you import before you scan a host you do not own.
