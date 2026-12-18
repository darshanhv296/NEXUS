"""Bounded-queue internal event bus for NEXUS."""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable


@dataclass(frozen=True)
class Event:
    """Internal event emitted by agent components."""

    topic: str
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


EventHandler = Callable[[Event], None]


class EventBus:
    """Lightweight bounded-queue event dispatcher."""

    def __init__(self, maxsize: int = 256) -> None:
        self._queue: queue.Queue[Event] = queue.Queue(maxsize=maxsize)
        self._subscribers: dict[str, list[EventHandler]] = {}
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._logger = logging.getLogger("remote296.event_bus")

    def start(self) -> None:
        """Start background dispatch thread."""
        if self._worker and self._worker.is_alive():
            return
        self._stop_event.clear()
        self._worker = threading.Thread(target=self._run, name="EventBusWorker", daemon=True)
        self._worker.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Stop background dispatch thread gracefully."""
        self._stop_event.set()
        if self._worker and self._worker.is_alive():
            self._worker.join(timeout=timeout)

    def subscribe(self, topic: str, handler: EventHandler) -> None:
        """Register a handler for a specific topic or '*' for all topics."""
        with self._lock:
            handlers = self._subscribers.setdefault(topic, [])
            if handler not in handlers:
                handlers.append(handler)

    def unsubscribe(self, topic: str, handler: EventHandler) -> None:
        """Unregister a previously subscribed event handler cleanly."""
        with self._lock:
            handlers = self._subscribers.get(topic)
            if not handlers:
                return
            try:
                handlers.remove(handler)
            except ValueError:
                pass
            if not handlers:
                self._subscribers.pop(topic, None)

    def publish(self, topic: str, payload: dict[str, Any] | None = None) -> bool:
        """Enqueue an event without blocking; drops oldest/returns False if queue is full."""
        event = Event(topic=topic, payload=payload or {})
        try:
            self._queue.put_nowait(event)
            return True
        except queue.Full:
            self._logger.warning("EventBus queue full; dropping event topic=%s", topic)
            return False

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                event = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self._dispatch(event)
            finally:
                self._queue.task_done()

    def _dispatch(self, event: Event) -> None:
        with self._lock:
            handlers = list(self._subscribers.get(event.topic, [])) + list(self._subscribers.get("*", []))
        for handler in handlers:
            try:
                handler(event)
            except Exception as exc:
                self._logger.exception("Event handler failed for topic=%s: %s", event.topic, exc)
