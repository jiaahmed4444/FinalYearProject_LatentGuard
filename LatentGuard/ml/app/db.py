from __future__ import annotations

import os

from pymongo import MongoClient
from pymongo.collection import Collection
from pymongo.database import Database


_client: MongoClient | None = None


def get_client() -> MongoClient:
    global _client
    if _client is None:
        uri = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
        # tz_aware=True: BSON stores UTC, but pymongo hands back NAIVE datetimes
        # by default. Those serialize to ISO strings with no offset ("...T17:56:24"),
        # and JS parses an offset-less ISO string as LOCAL time -- so a rule created
        # seconds ago rendered as "5 hr ago" for an operator at UTC+5. Keeping the
        # tzinfo makes every timestamp we hand the dashboard self-describing.
        _client = MongoClient(uri, serverSelectionTimeoutMS=2000, tz_aware=True)
    return _client


def get_db() -> Database:
    name = os.environ.get("MONGO_DB", "latentguard")
    return get_client()[name]


def requests_collection() -> Collection:
    return get_db()["requests"]


def rules_collection() -> Collection:
    return get_db()["rules_queue"]


def mining_runs_collection() -> Collection:
    """FR5.1 mining-run history: one doc per miner execution."""
    return get_db()["mining_runs"]


def client_or_none() -> MongoClient | None:
    """get_client() but never raises - returns None if Mongo init fails. Used by
    optional features (e.g. consensus config persistence) that should degrade
    gracefully when storage is unavailable."""
    try:
        return get_client()
    except Exception:
        return None
