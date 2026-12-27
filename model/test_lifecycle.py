import unittest

from lifecycle import ArenaModel, LifecycleError


class TestArenaLifecycle(unittest.TestCase):

    def setUp(self):
        self.model = ArenaModel(page_count=4)

    def test_normal_lifecycle(self):
        gen = self.model.allocate(0)

        self.model.publish(0, gen)
        self.model.acquire(0, gen)
        self.model.release(0, gen)
        self.model.retire(0, gen)
        self.model.reclaim(0, gen)

        self.assertEqual(
            self.model.pages[0].state.name,
            "FREE"
        )

    def test_double_allocation(self):
        self.model.allocate(0)

        with self.assertRaises(LifecycleError):
            self.model.allocate(0)

    def test_reclaim_with_active_reference(self):
        gen = self.model.allocate(0)

        self.model.publish(0, gen)
        self.model.acquire(0, gen)
        self.model.retire(0, gen)

        with self.assertRaises(LifecycleError):
            self.model.reclaim(0, gen)

    def test_pending_operation_blocks_reclaim(self):
        gen = self.model.allocate(0)

        self.model.publish(0, gen)
        self.model.begin_pending(0, gen)
        self.model.retire(0, gen)

        with self.assertRaises(LifecycleError):
            self.model.reclaim(0, gen)

        self.model.finish_pending(0, gen)
        self.model.reclaim(0, gen)

    def test_stale_generation(self):
        old_gen = self.model.allocate(0)

        self.model.retire(0, old_gen)
        self.model.reclaim(0, old_gen)

        new_gen = self.model.allocate(0)

        self.assertNotEqual(old_gen, new_gen)

        with self.assertRaises(LifecycleError):
            self.model.publish(0, old_gen)

    def test_reuse_after_safe_reclaim(self):
        gen1 = self.model.allocate(0)

        self.model.publish(0, gen1)
        self.model.retire(0, gen1)
        self.model.reclaim(0, gen1)

        gen2 = self.model.allocate(0)

        self.assertEqual(gen2, gen1 + 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
