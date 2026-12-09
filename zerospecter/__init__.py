"""ZeroSpecter - asynchronous, scope-aware security assessment framework.

The package is intentionally importable without side effects so that tests and
the ``--self-test`` launcher path can import individual layers cheaply.
"""

from __future__ import annotations

__all__ = [
    "__version__",
    "TOOL_NAME",
    "MAINTAINER",
    "MAINTAINER_NAME",
    "MAINTAINER_TELEGRAM",
    "UPSTREAM_AUTHOR",
    "UPSTREAM_GITHUB",
    "UPSTREAM_LINE",
    "DEVELOPER_TELEGRAM",
    "DEVELOPER_GITHUB",
    "DEVELOPER_LINE",
]

TOOL_NAME = "ZeroSpecter"
__version__ = "2.5.1"

# Who maintains this build, and who wrote the tool it is based on. The upstream
# credit is part of the MIT terms and never gets reworded or dropped.
MAINTAINER_NAME = "Dark"
MAINTAINER_TELEGRAM = "@V_II_E"
MAINTAINER = f"{MAINTAINER_NAME} ({MAINTAINER_TELEGRAM})"
MAINTAINER_LINE = MAINTAINER

UPSTREAM_AUTHOR = "@VlP_12"
UPSTREAM_GITHUB = "https://github.com/AlmunharifHamoudi/"
UPSTREAM_LINE = f"based on ZeroSpecter by {UPSTREAM_AUTHOR} - {UPSTREAM_GITHUB}"

# Kept for callers written against the old names: they now mean the upstream author.
DEVELOPER_TELEGRAM = UPSTREAM_AUTHOR
DEVELOPER_GITHUB = UPSTREAM_GITHUB
DEVELOPER_LINE = f"{UPSTREAM_AUTHOR}  ·  {UPSTREAM_GITHUB}"
