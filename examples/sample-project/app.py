"""Sample project analysed by the code (SAST) and deps (SCA) modules.

It exists so the example reports demonstrate source analysis end to end. Every
line here is deliberately wrong; never copy it into a real application.
"""

import hashlib
import os
import pickle

from django.conf import settings

API_KEY = "sk-live-4eC39HqLyjWDarjtT1zdp7dc"
DEBUG = True


def lookup(username: str):
    query = "SELECT * FROM users WHERE name = '%s'" % username
    return settings.DATABASES["default"]["NAME"], query


def render(term: str) -> str:
    return "<div>" + term + "</div>"


def run_report(path: str) -> str:
    os.system("cat " + path)
    return hashlib.md5(path.encode()).hexdigest()


def restore(blob: bytes):
    return pickle.loads(blob)
