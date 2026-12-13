# Quick start

## Your first scan

```sh
spiderfootplus scan example.com
```

Results stream as they are found. At the end you get a per-type summary, any
findings the correlation rules raised, and a module-health line that tells you if
anything failed.

## Pick what runs

```sh
# By use case (default is footprint)
spiderfootplus scan example.com -u passive

# Exactly these modules (dependencies are not added: include the ones that
# feed them, e.g. dns_resolve before port_scan)
spiderfootplus scan example.com -m dns_resolve,crtsh,port_scan

# See what a use case would run
spiderfootplus modules -u footprint
```

## Scan several targets

```sh
spiderfootplus scan example.com example.org 10.0.0.0/24
spiderfootplus scan -f targets.txt          # one target per line, # for comments
```

## Work with stored scans

```sh
spiderfootplus scans                 # list past scans
spiderfootplus tui                   # browse them full-screen: findings, events, changes
spiderfootplus show <scan-id>        # status, counts, findings, module health
spiderfootplus events <scan-id> -t IP_ADDRESS
spiderfootplus report <scan-id>      # a shareable brief
spiderfootplus diff <old-id> <new-id>   # what changed between two runs
```

## Machine-readable output

```sh
spiderfootplus scan example.com -o json > events.json    # pure JSON, no colour
spiderfootplus report <scan-id> -o json
spiderfootplus export <scan-id> -o gexf --out graph.gexf
```

## Serve the web UI and API

```sh
spiderfootplus serve          # http://127.0.0.1:5001, prints an API token
```
