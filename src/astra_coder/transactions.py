"""Shared SQLite transaction scope for service mutations and durable decisions."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from sqlalchemy.orm import Session, sessionmaker


class TransactionSessions:
    """Nested store/audit operations borrow the enclosing transaction."""

    def __init__(self, factory: sessionmaker[Session]) -> None:
        self.factory = factory
        self.current: ContextVar[Session | None] = ContextVar("transaction", default=None)

    @staticmethod
    def after_commit(session: Session, callback: Callable[[], None]) -> None:
        """Run the callback once, only after the outermost commit succeeds."""
        session.info.setdefault("after_commit", {})[callback] = None

    @contextmanager
    def __call__(self) -> Iterator[Session]:
        existing = self.current.get()
        if existing is not None:
            yield existing
        else:
            with self.factory() as session:
                yield session

    @contextmanager
    def begin(self) -> Iterator[Session]:
        existing = self.current.get()
        if existing is not None:
            yield existing
            existing.flush()
            return
        with self.factory.begin() as session:
            token = self.current.set(session)
            try:
                yield session
                session.flush()
            finally:
                self.current.reset(token)
        for callback in session.info.pop("after_commit", {}):
            callback()
