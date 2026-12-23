"""Validated low-level Qdrant client adapter used by QdrantVectorStore."""

from __future__ import annotations

import ipaddress
import math
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class QdrantStore:
    def __init__(self, client: Any, collection: str, dimensions: int):
        if not collection or not collection.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Invalid collection name")
        if not isinstance(dimensions, int) or isinstance(dimensions, bool) or dimensions < 1:
            raise ValueError("Vector dimensions must be a positive integer")
        self.client = client
        self.collection = collection
        self.dimensions = dimensions

    @classmethod
    def connect(
        cls,
        *,
        path=None,
        url=None,
        api_key=None,
        collection="shadow313_knowledge",
        dimensions=384,
    ):
        if bool(path) == bool(url):
            raise ValueError("Provide exactly one of path or url")
        if path:
            from qdrant_client import QdrantClient

            client = QdrantClient(path=str(Path(path).expanduser()))
        else:
            parsed = urlparse(url) if isinstance(url, str) else None
            if parsed is None or parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Qdrant URL must be a valid HTTP(S) URL")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("Credentials must be supplied through api_key, not URL userinfo")
            if parsed.query or parsed.fragment:
                raise ValueError("Qdrant URL must not contain a query string or fragment")
            if not isinstance(api_key, str) or not api_key.strip():
                raise ValueError("Qdrant URL connections require an API key")
            if parsed.scheme != "https":
                host = parsed.hostname
                try:
                    is_loopback = ipaddress.ip_address(host).is_loopback
                except ValueError:
                    is_loopback = host.lower() == "localhost"
                if not is_loopback:
                    raise ValueError("Remote Qdrant connections require HTTPS")
            from qdrant_client import QdrantClient

            client = QdrantClient(url=url, api_key=api_key, timeout=10)
        return cls(client, collection, dimensions)

    def ensure_collection(self):
        from qdrant_client.models import Distance, VectorParams

        if self.client.collection_exists(self.collection):
            info = self.client.get_collection(self.collection)
            vectors = info.config.params.vectors
            if (
                isinstance(vectors, dict)
                or vectors.size != self.dimensions
                or vectors.distance != Distance.COSINE
            ):
                raise ValueError(
                    "Existing collection must use the configured dimensions and cosine distance"
                )
            return False
        self.client.create_collection(
            collection_name=self.collection,
            vectors_config=VectorParams(size=self.dimensions, distance=Distance.COSINE),
        )
        return True

    def _vector(self, values):
        if not isinstance(values, (list, tuple)) or len(values) != self.dimensions:
            raise ValueError(f"Expected {self.dimensions} vector elements")
        if any(
            isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x)
            for x in values
        ):
            raise ValueError("Vector elements must be finite numbers")
        if not any(values):
            raise ValueError("Zero vector is not allowed")
        return [float(x) for x in values]

    def upsert(self, records):
        from qdrant_client.models import PointStruct

        points = []
        for record in records:
            if (
                not isinstance(record, dict)
                or not isinstance(record.get("id"), (int, str))
                or isinstance(record.get("id"), bool)
            ):
                raise ValueError("Record requires an integer or UUID string id")
            payload = record.get("payload", {})
            if not isinstance(payload, dict):
                raise ValueError("Payload must be an object")
            points.append(
                PointStruct(
                    id=record["id"],
                    vector=self._vector(record.get("vector")),
                    payload=payload,
                )
            )
        if points:
            self.client.upsert(collection_name=self.collection, points=points, wait=True)
        return len(points)

    def search(self, vector, limit=5, where=None):
        from qdrant_client.models import FieldCondition, Filter, MatchValue

        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Limit must be between 1 and 100")
        query_filter = None
        if where is not None:
            if not isinstance(where, dict):
                raise ValueError("where must be a metadata equality mapping")
            conditions = []
            for key, value in where.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or not isinstance(value, (str, int, float, bool))
                    or isinstance(value, float)
                    and not math.isfinite(value)
                ):
                    raise ValueError("where supports non-empty keys and finite scalar values")
                conditions.append(
                    FieldCondition(key=f"metadata.{key}", match=MatchValue(value=value))
                )
            if conditions:
                query_filter = Filter(must=conditions)
        result = self.client.query_points(
            collection_name=self.collection,
            query=self._vector(vector),
            query_filter=query_filter,
            limit=limit,
            with_payload=True,
        )
        return [
            {"id": point.id, "score": point.score, "payload": point.payload}
            for point in result.points
        ]

    def close(self):
        self.client.close()
