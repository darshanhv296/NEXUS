"""Traffic prioritization and pointer-movement coalescing for NEXUS."""

from __future__ import annotations

import heapq
import queue
import threading
from typing import Any, Callable


PRIORITY_EMERGENCY = 0
PRIORITY_CONTROL_RESPONSE = 1
PRIORITY_TERMINAL_OUTPUT = 2
PRIORITY_SCREEN_FRAME = 3
PRIORITY_TELEMETRY = 4


class PriorityOutboundQueue:
    """Thread-safe bounded priority queue that drops stale screen frames under backpressure.

    Command responses and emergency/disconnect messages are never silently dropped when
    within total capacity; stale screen frames (PRIORITY_SCREEN_FRAME) are bounded
    strictly to `max_screen_frames` (dropping the oldest frame first).
    """

    def __init__(self, maxsize: int = 256, max_screen_frames: int = 2) -> None:
        self._maxsize = max(8, int(maxsize))
        self._max_screen_frames = max(1, int(max_screen_frames))
        self._lock = threading.Lock()
        self._heap: list[tuple[int, int, dict[str, Any]]] = []
        self._seq = 0
        self.dropped_screen_frames: int = 0
        self.evicted_low_priority: int = 0

    def qsize(self) -> int:
        with self._lock:
            return len(self._heap)

    def screen_frame_count(self) -> int:
        """Return the number of distinct screen/video frames currently queued."""
        with self._lock:
            fids: set[Any] = set()
            anon = 0
            for entry in self._heap:
                if entry[0] == PRIORITY_SCREEN_FRAME:
                    fid = entry[2].get("_screen_frame_id")
                    if fid is not None:
                        fids.add(fid)
                    else:
                        anon += 1
            return len(fids) + anon

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "size": len(self._heap),
                "maxsize": self._maxsize,
                "max_screen_frames": self._max_screen_frames,
                "dropped_screen_frames": self.dropped_screen_frames,
                "evicted_low_priority": self.evicted_low_priority,
            }

    def _evict_stale_screen_frames_locked(self, incoming_frame_id: Any = None) -> None:
        if incoming_frame_id is not None:
            frame_min_seq: dict[Any, int] = {}
            for entry in self._heap:
                if entry[0] == PRIORITY_SCREEN_FRAME:
                    fid = entry[2].get("_screen_frame_id")
                    if fid is not None:
                        prev = frame_min_seq.get(fid)
                        if prev is None or entry[1] < prev:
                            frame_min_seq[fid] = entry[1]
            if incoming_frame_id not in frame_min_seq:
                while len(frame_min_seq) >= self._max_screen_frames:
                    oldest_fid = min(frame_min_seq, key=lambda k: frame_min_seq[k])
                    self._heap = [
                        entry
                        for entry in self._heap
                        if not (entry[0] == PRIORITY_SCREEN_FRAME and entry[2].get("_screen_frame_id") == oldest_fid)
                    ]
                    heapq.heapify(self._heap)
                    frame_min_seq.pop(oldest_fid, None)
                    self.dropped_screen_frames += 1
        else:
            screen_indices = [i for i, entry in enumerate(self._heap) if entry[0] == PRIORITY_SCREEN_FRAME]
            while len(screen_indices) >= self._max_screen_frames:
                oldest_idx = min(screen_indices, key=lambda idx: self._heap[idx][1])
                self._heap.pop(oldest_idx)
                heapq.heapify(self._heap)
                self.dropped_screen_frames += 1
                screen_indices = [i for i, entry in enumerate(self._heap) if entry[0] == PRIORITY_SCREEN_FRAME]

    def put_nowait(self, item: dict[str, Any], priority: int = PRIORITY_CONTROL_RESPONSE) -> bool:
        return self.put_group_nowait([item], priority=priority)

    def put_group_nowait(self, items: list[dict[str, Any]], priority: int = PRIORITY_CONTROL_RESPONSE) -> bool:
        """Atomically enqueue one item or a contiguous multi-chunk frame group under lock."""
        if not items:
            return True
        if len(items) > self._maxsize:
            if priority >= PRIORITY_SCREEN_FRAME:
                with self._lock:
                    self.dropped_screen_frames += 1
                return False
            raise queue.Full("Item group exceeds PriorityOutboundQueue maxsize.")

        with self._lock:
            if priority == PRIORITY_SCREEN_FRAME:
                self._evict_stale_screen_frames_locked(items[0].get("_screen_frame_id"))

            if len(self._heap) + len(items) > self._maxsize:
                if priority >= PRIORITY_SCREEN_FRAME:
                    self.dropped_screen_frames += 1
                    return False
                # Check if enough strictly lower-priority items exist to make room atomically
                evictable = [i for i, entry in enumerate(self._heap) if entry[0] > priority]
                needed = (len(self._heap) + len(items)) - self._maxsize
                if len(evictable) < needed:
                    raise queue.Full("PriorityOutboundQueue is full.")
                # Evict worst priorities first (highest numeric priority, oldest seq)
                evictable_sorted = sorted(
                    evictable,
                    key=lambda idx: (-self._heap[idx][0], self._heap[idx][1]),
                )[:needed]
                drop_set = set(evictable_sorted)
                self._heap = [entry for idx, entry in enumerate(self._heap) if idx not in drop_set]
                heapq.heapify(self._heap)
                self.evicted_low_priority += needed

            for item in items:
                self._seq += 1
                heapq.heappush(self._heap, (int(priority), self._seq, item))
            return True

    def remove_where(self, predicate: Callable[[dict[str, Any]], bool]) -> int:
        """Remove queued items matching predicate while preserving heap order for remaining items."""
        with self._lock:
            before = len(self._heap)
            kept = [entry for entry in self._heap if not predicate(entry[2])]
            removed = before - len(kept)
            if removed > 0:
                self._heap = kept
                heapq.heapify(self._heap)
            return removed

    def get_nowait(self) -> dict[str, Any]:
        with self._lock:
            if not self._heap:
                raise queue.Empty()
            _, _, item = heapq.heappop(self._heap)
            return item

    def clear(self) -> None:
        with self._lock:
            self._heap.clear()


class MouseMoveCoalescer:
    """Coalesces bursty pointer move updates while never coalescing button/key events."""

    def __init__(self, move_executor: Callable[[dict[str, Any]], Any]) -> None:
        self._executor = move_executor
        self._lock = threading.Lock()
        self._pending_move: dict[str, Any] | None = None
        self.coalesced_count: int = 0
        self.executed_count: int = 0

    def submit_move(self, params: dict[str, Any]) -> None:
        """Queue a move, coalescing relative (dx, dy) deltas or replacing superseded absolute moves."""
        with self._lock:
            if self._pending_move is not None:
                self.coalesced_count += 1
                # Accumulate relative deltas if both are relative moves
                if (
                    "dx" in params
                    and "dy" in params
                    and "dx" in self._pending_move
                    and "dy" in self._pending_move
                ):
                    merged = dict(params)
                    merged["dx"] = int(self._pending_move["dx"]) + int(params["dx"])
                    merged["dy"] = int(self._pending_move["dy"]) + int(params["dy"])
                    self._pending_move = merged
                    return
            self._pending_move = dict(params)

    def flush_pending(self) -> Any | None:
        """Execute only the latest coalesced move if one is pending."""
        with self._lock:
            pending = self._pending_move
            self._pending_move = None
        if pending is None:
            return None
        self.executed_count += 1
        return self._executor(pending)

    def run_critical_input(self, fn: Callable[[], Any]) -> Any:
        """Flush any latest move first, then execute button/key state change without ever dropping it."""
        self.flush_pending()
        return fn()

    def clear(self) -> None:
        with self._lock:
            self._pending_move = None
