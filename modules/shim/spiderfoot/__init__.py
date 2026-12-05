# Spiderfootplus compatibility shim for legacy Python modules.
# Original code: Copyright 2012-2022 Steve Micallef, MIT licence (see NOTICE).
from .event import SpiderFootEvent
from .threadpool import SpiderFootThreadPool
from .plugin import SpiderFootPlugin
from .target import SpiderFootTarget
from .helpers import SpiderFootHelpers
from spiderfoot.__version__ import __version__

__all__ = ["SpiderFootEvent", "SpiderFootThreadPool", "SpiderFootPlugin", "SpiderFootTarget", "SpiderFootHelpers", "__version__"]
