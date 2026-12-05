# Events & the taxonomy

Everything a scan discovers is an **event**: a typed fact with data, the module
that produced it, and a link to the event it came from. That parent link is what
builds the graph.

Run `spiderfootplus types` to see the full taxonomy (170+ types). Every type has a
**kind**:

| Kind | Meaning | Examples |
| --- | --- | --- |
| Entity | A thing in the world | `DOMAIN_NAME`, `IP_ADDRESS`, `EMAILADDR` |
| Subentity | Something that belongs to an entity | `TCP_PORT_OPEN`, `SSL_CERTIFICATE_ISSUED`, `LINKED_URL_INTERNAL` |
| Descriptor | A fact about an entity | `SECURITY_HEADER_MISSING`, `VULNERABILITY_CVE_HIGH` |
| Data | Bulk content | `RAW_DNS_RECORDS`, `WEBSERVER_HTTPHEADERS` |
| Internal | Scan plumbing | `ROOT` |

The kind drives how the terminal colours an event and how correlation rules walk
from a descriptor up to the entity it concerns.
