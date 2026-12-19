# Spiderfootplus

Attack-surface and OSINT automation that finishes its scans.

Give it a domain, IP, netblock, ASN, email, phone number, name, username or
crypto address. Hundreds of modules query public sources, probe what they find
and feed each other through a typed event bus until there is nothing left to
discover. Correlation rules then turn the raw graph into findings.

One binary. The terminal, the web UI, the REST API and the MCP server share the
same engine and the same contract.

## Why it exists

The tool this is modelled on stopped being maintained: scans that ran for days
and hung, modules that silently returned nothing when their data source died, no
way to pause or resume, and a dated interface. Spiderfootplus keeps the parts that
worked — the event model, the module contract, the correlation rules — and
rebuilds the engine so scans are fast, finish cleanly, and tell you when a module
failed instead of hiding it.

## Start here

* [Installation](getting-started/installation.md)
* [Quick start](getting-started/quickstart.md)
* [Migrating from SpiderFoot](guides/migrating-from-spiderfoot.md)
* [CLI reference](cli/reference.md)

## Extend it

* [Add an integration (write a module)](guides/add-an-integration.md)
* [Write a vulnerability template](guides/writing-a-template.md)
* [Write a correlation rule](guides/writing-a-correlation-rule.md)

## Reference

* [Data providers](reference/providers.md)
* [Configuration](reference/configuration.md)
* [Architecture](concepts/architecture.md)
