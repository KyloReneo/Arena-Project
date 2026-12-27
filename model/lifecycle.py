from dataclasses import dataclass
from enum import Enum, auto


class State(Enum):
    FREE = auto()
    ALLOCATED = auto()
    PUBLISHED = auto()
    RETIRING = auto()


class LifecycleError(Exception):
    pass


@dataclass
class Page:
    page_id: int
    state: State = State.FREE
    generation: int = 0
    active_refs: int = 0
    pending_ops: int = 0


class ArenaModel:

    def __init__(self, page_count=4):
        self.pages = {
            i: Page(i) for i in range(page_count)
        }
        self.history = []

    def record(self, operation, page):
        self.history.append({
            "operation": operation,
            "page_id": page.page_id,
            "generation": page.generation,
            "state": page.state.name,
            "active_refs": page.active_refs,
            "pending_ops": page.pending_ops
        })

    def allocate(self, page_id):
        page = self.pages[page_id]

        if page.state != State.FREE:
            raise LifecycleError(
                "Allocation requires FREE state"
            )

        if page.active_refs or page.pending_ops:
            raise LifecycleError(
                "Cannot reuse page with outstanding work"
            )

        page.generation += 1
        page.state = State.ALLOCATED

        self.record("allocate", page)
        return page.generation

    def publish(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.state != State.ALLOCATED:
            raise LifecycleError(
                "Publish requires ALLOCATED state"
            )

        page.state = State.PUBLISHED
        self.record("publish", page)

    def acquire(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.state != State.PUBLISHED:
            raise LifecycleError(
                "Acquire requires PUBLISHED state"
            )

        page.active_refs += 1
        self.record("acquire", page)

    def release(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.active_refs <= 0:
            raise LifecycleError(
                "No active reference to release"
            )

        page.active_refs -= 1
        self.record("release", page)

    def begin_pending(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.state != State.PUBLISHED:
            raise LifecycleError(
                "Pending work requires PUBLISHED state"
            )

        page.pending_ops += 1
        self.record("begin_pending", page)

    def finish_pending(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.pending_ops <= 0:
            raise LifecycleError(
                "No pending operation"
            )

        page.pending_ops -= 1
        self.record("finish_pending", page)

    def retire(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.state not in (
            State.ALLOCATED,
            State.PUBLISHED
        ):
            raise LifecycleError(
                "Invalid retirement state"
            )

        page.state = State.RETIRING
        self.record("retire", page)

    def reclaim(self, page_id, generation):
        page = self.pages[page_id]

        self.check_generation(page, generation)

        if page.state != State.RETIRING:
            raise LifecycleError(
                "Reclaim requires RETIRING state"
            )

        if page.active_refs != 0:
            raise LifecycleError(
                "Outstanding references"
            )

        if page.pending_ops != 0:
            raise LifecycleError(
                "Outstanding pending operations"
            )

        page.state = State.FREE
        self.record("reclaim", page)

    @staticmethod
    def check_generation(page, generation):
        if page.generation != generation:
            raise LifecycleError(
                "Stale generation detected"
            )
