import os
import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


@dataclass
class FSEvent:
    timestamp: str
    event_type: str
    path: str


@dataclass
class MonitorResult:
    fs_events: list[FSEvent] = field(default_factory=list)
    created_files: list[str] = field(default_factory=list)
    modified_files: list[str] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)
    snapshot_before: dict = field(default_factory=dict)
    snapshot_after: dict = field(default_factory=dict)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return "unreadable"


def snapshot_filesystem(path: str) -> dict:
    snapshot = {}
    if not os.path.exists(path):
        return snapshot
    for root, dirs, files in os.walk(path):
        for f in files:
            fp = os.path.join(root, f)
            snapshot[fp] = sha256_file(fp)
    return snapshot


def diff_snapshots(before: dict, after: dict) -> dict:
    return {
        "created": sorted(set(after.keys()) - set(before.keys())),
        "deleted": sorted(set(before.keys()) - set(after.keys())),
        "modified": sorted(k for k in before if k in after and before[k] != after[k]),
    }


class SandboxMonitor:
    def __init__(self, watch_paths: list[str]):
        self.watch_paths = watch_paths
        self.events: list[FSEvent] = []
        self._before: dict = {}

    def take_before_snapshot(self):
        self._before = {}
        for path in self.watch_paths:
            self._before.update(snapshot_filesystem(path))
        logger.info(f"Before snapshot: {len(self._before)} files")

    def take_after_snapshot(self) -> MonitorResult:
        after = {}
        for path in self.watch_paths:
            after.update(snapshot_filesystem(path))
        logger.info(f"After snapshot: {len(after)} files")

        diff = diff_snapshots(self._before, after)

        return MonitorResult(
            fs_events=self.events,
            created_files=diff["created"],
            modified_files=diff["modified"],
            deleted_files=diff["deleted"],
            snapshot_before=self._before,
            snapshot_after=after,
        )

    def record_event(self, event_type: str, path: str):
        self.events.append(FSEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            path=path,
        ))
