# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_etherscan
# Purpose:      SpiderFoot plug-in to look up a ethereum wallet's balance by
#               querying etherscan.io.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     26/01/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent, SpiderFootPlugin


class sfp_etherscan(SpiderFootPlugin):

    meta = {
        'name': "Etherscan",
        'summary': "Queries etherscan.io to find the balance of identified ethereum wallet addresses.",
        'flags': ["apikey"],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Public Registries"],
        'dataSource': {
            'website': "https://etherscan.io",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://etherscan.io/apis"
            ],
            'apiKeyInstructions': [
                "Visit https://etherscan.io",
                "Register a free account",
                "Browse to https://etherscan.io/myapikey",
                "Click on Add beside API Key",
                "Your API Key will be listed under API Key Token",
            ],
            'favIcon': "https://etherscan.io/images/favicon3.ico",
            'logo': "https://etherscan.io/images/brandassets/etherscan-logo-circle.png",
            'description': "Etherscan allows you to explore and search the Ethereum blockchain "
            "for transactions, addresses, tokens, prices and other activities taking place on Ethereum (ETH)",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': "API Key for etherscan.io",
        'pause': "Number of seconds to wait between each API call."
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return [
            "ETHEREUM_ADDRESS"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return [
            "ETHEREUM_BALANCE",
            "RAW_RIR_DATA"
        ]

    def query(self, qry):
        queryString = f"https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance&address={qry}&tag=latest&apikey={self.opts['api_key']}"
        # Wallet balance
        res = self.sf.fetchUrl(queryString,
                               timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'])

        time.sleep(self.opts['pause'])

        if res['content'] is None:
            self.info(f"No Etherscan data found for {qry}")
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_etherscan but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)
        if data is None:
            self.info(f"No Etherscan data found for {eventData}")
            return

        # status "1" is a result; "0" carries the reason in `result`
        # (bad key, rate limit, invalid address), which is not a balance.
        if str(data.get('status')) != "1":
            reason = data.get('result') or data.get('message') or "unknown error"
            self.error(f"Etherscan refused the query for {eventData}: {reason}")
            if "key" in str(reason).lower():
                self.errorState = True
            return

        # The API returns the balance in wei.
        try:
            balance = int(data.get('result')) / 10**18
        except (TypeError, ValueError):
            self.error(f"Unexpected Etherscan balance for {eventData}: {data.get('result')}")
            return

        evt = SpiderFootEvent("ETHEREUM_BALANCE", f"{str(balance)} ETH", self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_etherscan class
