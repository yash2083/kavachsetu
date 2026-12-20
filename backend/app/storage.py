"""Provider-neutral evidence storage adapters (P3-G).

Local deployments keep redacted content in the database by default (`DatabaseEvidenceStore`).
`LocalFileEvidenceStore` writes immutable hashed blobs beneath a confined directory.
`S3EvidenceStore` defines the future AWS boundary without pulling in cloud SDKs locally.
"""

import hashlib
from pathlib import Path
from typing import Protocol

from .config import get_settings


class EvidenceStore(Protocol):
    name: str

    def put(self, evidence_id: str, content: str) -> str:
        """Store already-redacted text and return its storage reference / SHA-256."""
        ...

    def get(self, ref: str) -> str:
        """Retrieve stored text by reference."""
        ...

    def delete(self, ref: str) -> None:
        """Delete content by reference (metadata and hash stay in the database)."""
        ...


def _sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class DatabaseEvidenceStore:
    """Default adapter: evidence text lives in `Evidence.content` inside the database."""

    name = "database"

    def put(self, evidence_id: str, content: str) -> str:
        return _sha256(content)

    def get(self, ref: str) -> str:
        raise NotImplementedError("Database evidence is read directly from the Evidence table")

    def delete(self, ref: str) -> None:
        return None


class LocalFileEvidenceStore:
    """Stores redacted evidence blobs under `root` keyed by SHA-256, rejecting path traversal."""

    name = "local_file"

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, ref: str) -> Path:
        if not ref or len(ref) != 64 or any(ch not in "0123456789abcdef" for ch in ref):
            raise ValueError("Invalid evidence storage reference")
        candidate = (self.root / ref[:2] / ref).resolve()
        if not candidate.is_relative_to(self.root):
            raise ValueError("Evidence path escapes configured storage root")
        return candidate

    def put(self, evidence_id: str, content: str) -> str:
        ref = _sha256(content)
        path = self._path(ref)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(content, encoding="utf-8")
        return ref

    def get(self, ref: str) -> str:
        return self._path(ref).read_text(encoding="utf-8")

    def delete(self, ref: str) -> None:
        path = self._path(ref)
        if path.exists():
            path.unlink()


class S3EvidenceStore:
    """Future AWS adapter boundary. Requires explicit approval, bucket config and boto3."""

    name = "s3"

    def __init__(self, bucket: str, region: str = "ap-south-1", prefix: str = "evidence/") -> None:
        if not bucket:
            raise ValueError("S3 bucket name is required")
        if region != "ap-south-1":
            raise ValueError("AWS resources must reside in ap-south-1 unless an exception is approved")
        self.bucket, self.region, self.prefix = bucket, region, prefix

    def put(self, evidence_id: str, content: str) -> str:
        raise NotImplementedError("S3 storage is not enabled in the local-first release")

    def get(self, ref: str) -> str:
        raise NotImplementedError("S3 storage is not enabled in the local-first release")

    def delete(self, ref: str) -> None:
        raise NotImplementedError("S3 storage is not enabled in the local-first release")


def get_evidence_store() -> EvidenceStore:
    """Return the configured evidence store (`DatabaseEvidenceStore` by default)."""
    settings = get_settings()
    if settings.evidence_storage == "local_file":
        return LocalFileEvidenceStore(settings.resolved_evidence_dir())
    return DatabaseEvidenceStore()
