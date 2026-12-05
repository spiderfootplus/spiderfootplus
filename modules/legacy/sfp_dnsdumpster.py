# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_dnsdumpster
# Purpose:     SpiderFoot plug-in for subdomain enumeration using
#              dnsdumpster.com
#
# Author:      TheTechromancer
#
# Created:     05/21/2021
# Copyright:   (c) Steve Micallef 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_dnsdumpster(SpiderFootPlugin):

    meta = {
        "name": "DNSDumpster",
        "summary": "Passive subdomain enumeration using HackerTarget's DNSDumpster",
        "flags": ["apikey"],
        "useCases": ["Investigate", "Footprint", "Passive"],
        "categories": ["Passive DNS"],
        "dataSource": {
            "website": "https://dnsdumpster.com/",
            "model": "FREE_AUTH_LIMITED",
            "references": ["https://dnsdumpster.com/developer/"],
            "apiKeyInstructions": [
                "Visit https://dnsdumpster.com/",
                "Sign up for a free account",
                "The API key is on your account page",
            ],
            "description": "DNSdumpster.com is a domain research tool that can discover hosts related to a domain.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
    }

    # Option descriptions
    optdescs = {
        "api_key": "DNSDumpster API key (free with an account).",
    }

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.debug("Setting up sfp_dnsdumpster")
        self.results = self.tempStorage()
        self.errorState = False
        self.opts.update(userOpts)

    def watchedEvents(self):
        return ["DOMAIN_NAME", "INTERNET_NAME"]

    def producedEvents(self):
        return ["INTERNET_NAME", "INTERNET_NAME_UNRESOLVED"]

    def query(self, domain):
        """Hostnames DNSDumpster knows under `domain`, from its API.

        The website form this module used to scrape now needs a signed-in
        session; the API is the supported way in and takes a free key.
        """
        res = self.sf.fetchUrl(
            f"https://api.dnsdumpster.com/domain/{domain}",
            headers={"X-API-Key": self.opts["api_key"]},
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "Spiderfoot"),
        )
        # The free tier allows one request every two seconds.
        time.sleep(2)
        code = str(res.get("code"))
        if code in ("401", "403"):
            self.error("DNSDumpster rejected the API key")
            self.errorState = True
            return []
        if code == "429":
            self.error("DNSDumpster rate limit reached")
            return []
        if code != "200" or not res.get("content"):
            self.error(f"Bad response code \"{code}\" from DNSDumpster")
            return []
        try:
            data = json.loads(res["content"])
        except Exception as e:
            self.error(f"Unexpected DNSDumpster response: {e}")
            return []
        return sorted(parse_hosts(data))

    def sendEvent(self, source, host):
        if self.sf.resolveHost(host) or self.sf.resolveHost6(host):
            e = SpiderFootEvent("INTERNET_NAME", host, self.__name__, source)
        else:
            e = SpiderFootEvent("INTERNET_NAME_UNRESOLVED", host, self.__name__, source)
        self.notifyListeners(e)

    def handleEvent(self, event):
        query = str(event.data).lower()

        if self.errorState:
            return

        if not self.opts["api_key"]:
            self.error("You enabled sfp_dnsdumpster but did not set an API key!")
            self.errorState = True
            return

        self.debug(f"Received event, {event.eventType}, from {event.module}")

        # skip if we've already processed this event (or its parent domain/subdomain)
        target = self.getTarget()
        eventDataHash = self.sf.hashstring(query)
        if eventDataHash in self.results or \
                (target.matches(query, includeParents=True) and not
                 target.matches(query, includeChildren=False)):
            self.debug(f"Skipping already-processed event, {event.eventType}, from {event.module}")
            return
        self.results[eventDataHash] = True

        for hostname in self.query(query):
            if target.matches(hostname, includeParents=True) and not \
                    target.matches(hostname, includeChildren=False):
                self.sendEvent(event, hostname)
            else:
                self.debug(f"Invalid subdomain: {hostname}")


def parse_hosts(data):
    """Every hostname in a DNSDumpster API answer: A, CNAME, MX and NS records."""
    hosts = set()
    if not isinstance(data, dict):
        return hosts
    for kind in ("a", "cname", "mx", "ns"):
        for rec in data.get(kind) or []:
            host = rec.get("host") if isinstance(rec, dict) else rec
            if isinstance(host, str) and host:
                hosts.add(host.strip().rstrip(".").lower())
    return hosts
