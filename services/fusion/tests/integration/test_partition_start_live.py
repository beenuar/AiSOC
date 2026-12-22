"""A Fusion group can have a valid checkpoint on only some partitions."""

from __future__ import annotations

import asyncio
import os
import uuid
from contextlib import AsyncExitStack
from unittest.mock import Mock

import pytest
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.admin import AIOKafkaAdminClient, NewTopic
from app.core.config import settings
from app.workers.consumer import FusionWorker

BROKER = os.getenv("AISOC_TEST_KAFKA", "").strip()


@pytest.mark.skipif(not BROKER, reason="set AISOC_TEST_KAFKA to a disposable broker")
@pytest.mark.asyncio
async def test_restart_reads_the_first_record_on_a_previously_idle_partition(monkeypatch: pytest.MonkeyPatch) -> None:
    topic = f"fusion-start-{uuid.uuid4().hex}"
    group = f"{topic}-group"
    active, idle = TopicPartition(topic, 0), TopicPartition(topic, 1)
    admin = AIOKafkaAdminClient(bootstrap_servers=BROKER)
    async with AsyncExitStack() as cleanup:
        cleanup.push_async_callback(admin.close)
        await admin.start()
        await admin.create_topics([NewTopic(topic, num_partitions=2, replication_factor=1)])
        cleanup.push_async_callback(admin.delete_topics, [topic])
        async with AIOKafkaProducer(bootstrap_servers=BROKER) as producer:
            await producer.send_and_wait(topic, b'{"seq":0}', partition=0)
            async with AIOKafkaConsumer(bootstrap_servers=BROKER, group_id=group, enable_auto_commit=False) as previous:
                previous.assign([active, idle])
                await previous.commit({active: 1})

            # Both arrive while Fusion is down. Only partition zero has a checkpoint.
            await producer.send_and_wait(topic, b'{"seq":1}', partition=0)
            await producer.send_and_wait(topic, b'{"seq":2}', partition=1)

        monkeypatch.setattr(settings, "kafka_bootstrap_servers", BROKER)
        monkeypatch.setattr(settings, "kafka_consumer_group", group)
        monkeypatch.setattr(settings, "kafka_topic_alerts_raw", topic)
        monkeypatch.setattr(settings, "event_promotion_enabled", False)
        worker = FusionWorker(engine=Mock())

        async def read_backlog() -> None:
            consumer = worker._consumer
            assert consumer is not None
            assert await consumer.position(active) == 1
            assert await consumer.position(idle) == 0
            assert (await consumer.getone(active)).value == {"seq": 1}
            assert (await consumer.getone(idle)).value == {"seq": 2}

        monkeypatch.setattr(worker, "_consume_loop", read_backlog)
        await asyncio.wait_for(worker._attempt_start(), timeout=45)
