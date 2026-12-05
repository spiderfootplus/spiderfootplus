"""Python client for the Spiderfootplus REST API.

    from spiderfootplus_client import Client

    sfp = Client()                       # SPIDERFOOTPLUS_URL / SPIDERFOOTPLUS_API_TOKEN
    scan = sfp.start_scan("example.com", use_case="passive")
    sfp.wait(scan["id"])
    print(sfp.grade(scan["id"]))
"""

from .client import DONE, ApiError, Client
from .types import *  # noqa: F401,F403

__all__ = ["Client", "ApiError", "DONE"]
__version__ = "0.1.0"
