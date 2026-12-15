"""Batched consumption keeps per-partition order and the durability rules.

The one-record loop handled and committed a single record at a time across
every partition. These tests drive the batched loop through a consumer that
answers ``getmany`` the way aiokafka does: a dict of partition to records.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiokafka.structs import TopicPartition
from app.core.config import settings
from app.workers.consumer import FusionWorker

pytestmark = pytest.mark.asyncio

TOPIC = settings.kafka_topic_raw_events


def _rec(partition: int, offset: int) -> SimpleNamespace:
    return SimpleNamespace(value={"p": partition, "o": offset}, topic=TOPIC, partition=partition, offset=offset)


class _BatchConsumer:
    """Answers ``getmany`` with the given batches, then stops the worker."""

    def __init__(self, worker: FusionWorker, batches: list[dict]):
        self._worker = worker
        self._batches = list(batches)
        self.commits: list[dict] = []

    async def getmany(self, *, timeout_ms: int, max_records: int) -> dict:
        if not self._batches:
            self._worker._stop_event.set()  # noqa: SLF001
            return {}
        return self._batches.pop(0)

    async def commit(self, offsets=None):  # noqa: ANN001, ANN201
        self.commits.append(dict(offsets))


def _worker() -> FusionWorker:
    worker = FusionWorker(engine=SimpleNamespace(process=AsyncMock()))  # type: ignore[arg-type]
    worker._running = True  # noqa: SLF001
    worker._stop_event.clear()  # noqa: SLF001
    return worker


async def test_each_partition_commits_after_its_last_handled_record() -> None:
    worker = _worker()
    p0, p1 = TopicPartition(TOPIC, 0), TopicPartition(TOPIC, 1)
    consumer = _BatchConsumer(worker, [{p0: [_rec(0, 10), _rec(0, 11)], p1: [_rec(1, 5)]}])
    worker._consumer = consumer  # noqa: SLF001
    worker._handle_message = AsyncMock(return_value=True)  # type: ignore[method-assign]  # noqa: SLF001

    await worker._consume_loop()  # noqa: SLF001

    assert consumer.commits == [{p0: 12, p1: 6}]
    assert worker._inflight == 0 and worker._loop_done.is_set()  # noqa: SLF001


async def test_a_failed_record_is_not_committed_past_and_ends_the_loop() -> None:
    worker = _worker()
    p0, p1 = TopicPartition(TOPIC, 0), TopicPartition(TOPIC, 1)
    later = {p0: [_rec(0, 99)]}
    consumer = _BatchConsumer(worker, [{p0: [_rec(0, 10), _rec(0, 11), _rec(0, 12)], p1: [_rec(1, 5)]}, later])
    worker._consumer = consumer  # noqa: SLF001

    async def handle(msg):  # noqa: ANN001, ANN202
        return not (msg.partition == 0 and msg.offset == 11)

    worker._handle_message = AsyncMock(side_effect=handle)  # type: ignore[method-assign]  # noqa: SLF001
    await worker._consume_loop()  # noqa: SLF001

    # p0 stops at the failed record: offset 11 is re-delivered, 12 never ran.
    # p1 finished, so it commits. The second batch is never fetched.
    assert consumer.commits == [{p0: 11, p1: 6}]
    handled = [(c.args[0].partition, c.args[0].offset) for c in worker._handle_message.await_args_list]  # noqa: SLF001
    assert (0, 12) not in handled and (0, 99) not in handled


async def test_a_failure_at_a_partitions_first_record_commits_nothing_for_it() -> None:
    worker = _worker()
    p0 = TopicPartition(TOPIC, 0)
    consumer = _BatchConsumer(worker, [{p0: [_rec(0, 10), _rec(0, 11)]}])
    worker._consumer = consumer  # noqa: SLF001
    worker._handle_message = AsyncMock(return_value=False)  # type: ignore[method-assign]  # noqa: SLF001
    await worker._consume_loop()  # noqa: SLF001
    assert consumer.commits == []


async def test_order_is_kept_within_a_partition_and_partitions_run_concurrently() -> None:
    worker = _worker()
    p0, p1 = TopicPartition(TOPIC, 0), TopicPartition(TOPIC, 1)
    consumer = _BatchConsumer(worker, [{p0: [_rec(0, 1), _rec(0, 2), _rec(0, 3)], p1: [_rec(1, 1)]}])
    worker._consumer = consumer  # noqa: SLF001
    p1_seen = asyncio.Event()
    order: list[tuple[int, int]] = []

    async def handle(msg):  # noqa: ANN001, ANN202
        if msg.partition == 0 and msg.offset == 1:
            # Only finishes once partition 1 has been handled: a loop that
            # serialised partitions would wait here until the timeout.
            await asyncio.wait_for(p1_seen.wait(), timeout=2)
        if msg.partition == 1:
            p1_seen.set()
        order.append((msg.partition, msg.offset))
        return True

    worker._handle_message = AsyncMock(side_effect=handle)  # type: ignore[method-assign]  # noqa: SLF001
    await asyncio.wait_for(worker._consume_loop(), timeout=5)  # noqa: SLF001
    assert [o for p, o in order if p == 0] == [1, 2, 3]
    assert consumer.commits == [{p0: 4, p1: 2}]


async def test_inflight_covers_the_commit() -> None:
    worker = _worker()
    p0 = TopicPartition(TOPIC, 0)
    observed: list[int] = []

    class _Observing(_BatchConsumer):
        async def commit(self, offsets=None):  # noqa: ANN001, ANN201
            observed.append(worker._inflight)  # noqa: SLF001
            await super().commit(offsets)

    consumer = _Observing(worker, [{p0: [_rec(0, 1), _rec(0, 2)]}])
    worker._consumer = consumer  # noqa: SLF001
    worker._handle_message = AsyncMock(return_value=True)  # type: ignore[method-assign]  # noqa: SLF001
    await worker._consume_loop()  # noqa: SLF001
    assert observed == [2] and worker._inflight == 0  # noqa: SLF001


async def test_zero_batch_size_restores_the_one_record_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "consumer_batch_max_records", 0)
    worker = _worker()

    class _Iterating(_BatchConsumer):
        def __init__(self, records):
            super().__init__(worker, [])
            self._records = list(records)

        def __aiter__(self):  # noqa: ANN204
            return self

        async def __anext__(self):  # noqa: ANN204
            if not self._records:
                raise StopAsyncIteration
            return self._records.pop(0)

    consumer = _Iterating([_rec(0, 1)])
    worker._consumer = consumer  # noqa: SLF001
    worker._handle_message = AsyncMock(return_value=True)  # type: ignore[method-assign]  # noqa: SLF001
    await worker._consume_loop()  # noqa: SLF001
    assert consumer.commits == [{TopicPartition(TOPIC, 0): 2}]
