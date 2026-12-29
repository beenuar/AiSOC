from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        populate_by_name=True,
        extra="ignore",
    )

    # Service
    service_name: str = "aisoc-fusion"
    http_port: int = Field(default=8003, alias="HTTP_PORT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    environment: str = Field(default="development", alias="ENVIRONMENT")

    # Kafka
    kafka_bootstrap_servers: str = Field(default="localhost:9092", alias="KAFKA_BOOTSTRAP_SERVERS")
    kafka_topic_alerts_raw: str = Field(default="aisoc.alerts.raw", alias="KAFKA_TOPIC_ALERTS_RAW")
    kafka_topic_alerts_fused: str = Field(default="aisoc.alerts.fused", alias="KAFKA_TOPIC_ALERTS_FUSED")
    kafka_consumer_group: str = Field(default="aisoc-fusion-consumer", alias="KAFKA_CONSUMER_GROUP")
    # Phase 3.1 spine bridge — ingest's normalized-event topic. Fusion promotes
    # findings + high/critical telemetry into RawAlerts (app/services/promoter.py).
    kafka_topic_raw_events: str = Field(default="aisoc.raw_events", alias="KAFKA_TOPIC_RAW_EVENTS")
    event_promotion_enabled: bool = Field(default=True, alias="AISOC_EVENT_PROMOTION_ENABLED")
    # Phase 3.1 spine bridge — persist fused (non-duplicate) alerts to the
    # Postgres alert store (app/services/alert_sink.py). Fail-soft by design.
    #
    # Disabling this also disables the durable DLQ (main.py wires PostgresDLQ
    # only when the sink exists) and the session store. The worker then runs
    # in an explicitly persistence-free mode: alerts stream over Kafka but no
    # row is written, and a refused event is only logged. Do not read a
    # committed Kafka offset in that mode as proof of durable capture.
    alert_sink_enabled: bool = Field(default=True, alias="AISOC_ALERT_SINK_ENABLED")
    # Bounded time for one insert/duplicate-verification. A hung connection
    # must surface as a retryable outcome, not stall the partition forever.
    alert_sink_operation_timeout_seconds: float = Field(default=10.0, alias="AISOC_ALERT_SINK_OPERATION_TIMEOUT_SECONDS")

    # Consumer durability. Transient persistence/publish failures are retried
    # with exponential backoff + jitter and the Kafka offset is not committed
    # until the message is durable (or captured by the DLQ). The recovery
    # interval is the long, capped delay used when the primary store *and*
    # the DLQ are both unreachable: the message is held, not dropped.
    consumer_max_retries: int = Field(default=8, alias="AISOC_CONSUMER_MAX_RETRIES")
    consumer_retry_base_seconds: float = Field(default=0.5, alias="AISOC_CONSUMER_RETRY_BASE_SECONDS")
    consumer_retry_max_seconds: float = Field(default=30.0, alias="AISOC_CONSUMER_RETRY_MAX_SECONDS")
    consumer_recovery_retry_seconds: float = Field(default=10.0, alias="AISOC_CONSUMER_RECOVERY_RETRY_SECONDS")
    # End-to-end deadline for one fused-alert delivery: the enqueue *and* the
    # broker acknowledgement. It used to bound the enqueue alone, which is a
    # local memory append and effectively never times out.
    kafka_send_timeout_seconds: float = Field(default=30.0, alias="AISOC_KAFKA_SEND_TIMEOUT_SECONDS")
    # Recovery journal for an alert that is durable in Postgres but whose
    # notification never reached the broker (app/services/alert_outbox.py).
    # The grace period is the head start the consumer's own inline retries
    # get: set it above the retry budget or the relay competes with a retry
    # that is still running and publishes avoidable duplicates.
    alert_outbox_enabled: bool = Field(default=True, alias="AISOC_ALERT_OUTBOX_ENABLED")
    outbox_relay_interval_seconds: float = Field(default=15.0, alias="AISOC_OUTBOX_RELAY_INTERVAL_SECONDS")
    outbox_relay_batch_size: int = Field(default=50, alias="AISOC_OUTBOX_RELAY_BATCH_SIZE")
    outbox_relay_grace_seconds: float = Field(default=120.0, alias="AISOC_OUTBOX_RELAY_GRACE_SECONDS")
    # How long stop() waits for the in-flight message before closing clients.
    # Work that does not finish is left uncommitted, so it is re-delivered.
    shutdown_grace_seconds: float = Field(default=15.0, alias="AISOC_SHUTDOWN_GRACE_SECONDS")
    # Batched consumption. The loop used to handle and commit one record at
    # a time across every partition, so one slow record (an LLM-bound sink, a
    # Postgres stall) stalled every partition behind it. Records are now
    # fetched in batches and each partition's batch is handled in order,
    # partitions concurrently, with one commit per batch. 0 restores the
    # one-record loop.
    consumer_batch_max_records: int = Field(default=500, alias="AISOC_FUSION_BATCH_MAX_RECORDS")
    consumer_batch_timeout_ms: int = Field(default=200, alias="AISOC_FUSION_BATCH_TIMEOUT_MS")

    # Phase A1 — archive every normalized OCSF event into the ClickHouse event
    # lake (app/services/lake_writer.py). Independent of promotion: an event
    # that isn't promoted to an alert must still be queryable via /lake/sql.
    # Fail-soft; disables itself if clickhouse-driver / the server is absent.
    lake_writer_enabled: bool = Field(default=True, alias="AISOC_LAKE_WRITER_ENABLED")
    clickhouse_host: str = Field(default="localhost", alias="CLICKHOUSE_HOST")
    clickhouse_port: int = Field(default=9000, alias="CLICKHOUSE_PORT")
    clickhouse_database: str = Field(default="aisoc", alias="CLICKHOUSE_DATABASE")
    clickhouse_user: str = Field(default="default", alias="CLICKHOUSE_USER")
    clickhouse_password: str = Field(default="", alias="CLICKHOUSE_PASSWORD")
    lake_batch_size: int = Field(default=100, alias="AISOC_LAKE_BATCH_SIZE")
    lake_batch_max_age_seconds: float = Field(default=2.0, alias="AISOC_LAKE_BATCH_MAX_AGE_SECONDS")
    # A failed ClickHouse batch is retained and retried, not dropped. These
    # bound that retention: when the cap is reached the oldest rows are
    # discarded with an explicit counter/log, never silently.
    lake_max_buffer_rows: int = Field(default=10000, alias="AISOC_LAKE_MAX_BUFFER_ROWS")
    # Archival's own durable boundary (app/services/lake_spool.py). A row is
    # on this spool before `write_event` returns True, so the consumer's
    # offset commit no longer rides on an in-memory list.
    #
    # Relative by default so a first run needs no provisioning, but it is
    # only as durable as the filesystem under it: in a container, mount a
    # volume here or a destroyed container loses rows whose Kafka offsets
    # were already committed.
    lake_spool_dir: str = Field(default=".aisoc/lake-spool", alias="AISOC_LAKE_SPOOL_DIR")
    # Back-pressure threshold, not a discard threshold. At the cap the writer
    # refuses events and the consumer holds its Kafka offset, so Kafka's
    # retention becomes the buffer. Raising it is not a durability fix.
    lake_max_spool_bytes: int = Field(default=512 * 1024 * 1024, alias="AISOC_LAKE_MAX_SPOOL_BYTES")
    # Off by default: an un-synced append already survives a process kill,
    # SIGKILL and a container stop, because the bytes are in the kernel page
    # cache. Turn it on to also survive a power loss, at a disk round trip
    # per batch.
    lake_spool_fsync: bool = Field(default=False, alias="AISOC_LAKE_SPOOL_FSYNC")
    # Whether an event that could not be spooled holds the Kafka offset.
    # On (the default) an unusable or full spool applies back-pressure
    # instead of losing the archive silently. Turning it off restores
    # best-effort archival, where a refused event is counted as a reported
    # gap and the alert pipeline keeps moving.
    lake_archive_required: bool = Field(default=True, alias="AISOC_LAKE_ARCHIVE_REQUIRED")
    lake_reconnect_base_seconds: float = Field(default=0.5, alias="AISOC_LAKE_RECONNECT_BASE_SECONDS")
    lake_reconnect_max_seconds: float = Field(default=30.0, alias="AISOC_LAKE_RECONNECT_MAX_SECONDS")
    # A server-side/data error is retried this many times, then the batch is
    # dropped explicitly. Connection errors keep the batch (bounded above)
    # because the store being down is not evidence that the rows are bad.
    lake_max_data_failures: int = Field(default=5, alias="AISOC_LAKE_MAX_DATA_FAILURES")

    # Phase A2 — evaluate the executable native detection corpus against the
    # live event stream (app/services/detection_engine.py). Each firing rule
    # becomes a RawAlert routed through fusion.
    detection_engine_enabled: bool = Field(default=True, alias="AISOC_DETECTION_ENGINE_ENABLED")
    # Stateful / windowed detections (brute force, spray, scans) — Redis-backed
    # sliding-window thresholds evaluated alongside the stateless corpus.
    windowed_detection_enabled: bool = Field(default=True, alias="AISOC_WINDOWED_DETECTION_ENABLED")

    # Wave 2 item 2.2 — distinct source networks per account accumulated over
    # weeks, on the Redis the windowed engine already uses. On by default
    # because the rules that read its derived fields ship enabled, and a rule
    # whose inputs nothing publishes is a rule that cannot fire.
    long_horizon_identity_enabled: bool = Field(default=True, alias="AISOC_LONG_HORIZON_IDENTITY_ENABLED")
    # Wave 2 item 2.3 — several individually unalarming signals becoming one
    # finding. On by default: every signal it reads is already computed by
    # first-seen, the baselines or ingest, so the marginal cost is the
    # accumulation itself, and the threshold is calibrated so no single
    # signal can reach it.
    weak_signal_aggregation_enabled: bool = Field(default=True, alias="AISOC_WEAK_SIGNAL_AGGREGATION_ENABLED")
    # The loop an AI attack agent runs, per actor (app/services/agentic_tempo.py).
    # On by default: it reads only events that are web requests, and its state
    # lives in the Redis fusion already uses.
    agentic_tempo_enabled: bool = Field(default=True, alias="AISOC_AGENTIC_TEMPO_ENABLED")
    # What an agent does once it is in (app/services/agentic_behaviours.py):
    # a web shell's upgrade chain per host, rotating webhook and callback
    # endpoints per source, and a source's first call to a model API.
    agentic_behaviours_enabled: bool = Field(default=True, alias="AISOC_AGENTIC_BEHAVIOURS_ENABLED")
    #: Watch every event for the hostnames planted in the tenant's decoys
    #: (services/honeytokens/app/decoys). Reads the decoys' rows; with no
    #: honeytokens tables there are no markers and nothing is reported.
    decoy_markers_enabled: bool = Field(default=True, alias="AISOC_DECOY_MARKERS_ENABLED")
    # Wave 2 item 2.4 — API behaviour from access logs. Off unless a tenant
    # opts in, which the plan requires and the cost justifies: templating
    # every access-log line is hot-path work, and most deployments ingest no
    # access logs at all. Comma-separated tenant ids.
    api_behaviour_tenants: str = Field(default="", alias="AISOC_API_BEHAVIOUR_TENANTS")

    @property
    def api_behaviour_tenant_set(self) -> frozenset[str]:
        """The opted-in tenants, as the profiler's `enabled_for` wants them."""
        return frozenset(part.strip() for part in self.api_behaviour_tenants.split(",") if part.strip())

    # Phase A4 — consume the UEBA behavioral-anomaly stream and fold each
    # entity's latest anomaly into alert confidence + anomaly score at fuse
    # time (app/services/ueba_signal.py). Completes the three-model story.
    ueba_fusion_enabled: bool = Field(default=True, alias="AISOC_UEBA_FUSION_ENABLED")
    kafka_topic_ueba_anomalies: str = Field(default="ueba.anomalies", alias="KAFKA_TOPIC_UEBA_ANOMALIES")
    ueba_signal_ttl_seconds: int = Field(default=86400, alias="AISOC_UEBA_SIGNAL_TTL_SECONDS")

    # Phase C4 — form/extend attack chains at fuse time so related alerts
    # auto-collapse into one ordered incident (app/services/attack_chain_grouper.py).
    attack_chain_grouping_enabled: bool = Field(default=True, alias="AISOC_ATTACK_CHAIN_GROUPING_ENABLED")
    attack_chain_window_seconds: int = Field(default=3600, alias="AISOC_ATTACK_CHAIN_WINDOW_SECONDS")

    # Redis. Dedup/correlation are hints, not the source of truth (Postgres is),
    # so a Redis outage must degrade rather than raise. Short socket timeouts
    # keep a black-holed Redis from stalling the alert path.
    redis_url: str = Field(default="redis://localhost:6379/2", alias="REDIS_URL")
    redis_socket_timeout_seconds: float = Field(default=5.0, alias="AISOC_REDIS_SOCKET_TIMEOUT_SECONDS")
    redis_connect_timeout_seconds: float = Field(default=5.0, alias="AISOC_REDIS_CONNECT_TIMEOUT_SECONDS")
    dedup_window_seconds: int = Field(default=300, alias="DEDUP_WINDOW_SECONDS")
    correlation_window_seconds: int = Field(default=3600, alias="CORRELATION_WINDOW_SECONDS")

    # Database
    database_url: str = Field(
        default="postgresql+asyncpg://aisoc:aisoc_secret@localhost:5432/aisoc",
        alias="DATABASE_URL",
    )

    # Fusion settings
    max_alerts_per_incident: int = Field(default=500, alias="MAX_ALERTS_PER_INCIDENT")

    # Risk-Based Alerting (RBA) — accumulates signals onto entities (user / host /
    # ip / domain) before promotion. Targets the published 2026 KPI bar of
    # alert-to-incident ratio ≥ 50:1.
    rba_enabled: bool = Field(default=True, alias="AISOC_FEATURE_RBA")
    rba_promotion_threshold: float = Field(default=80.0, alias="RBA_PROMOTION_THRESHOLD")
    rba_window_seconds: int = Field(default=86400, alias="RBA_WINDOW_SECONDS")  # 24h decay window
    rba_decay_half_life_seconds: int = Field(default=14400, alias="RBA_DECAY_HALF_LIFE_SECONDS")  # 4h half-life
    # Severity points contributed by each correlated alert. Keep additive and
    # capped so a single noisy detection can't promote on its own.
    rba_severity_weights_critical: float = Field(default=40.0, alias="RBA_W_CRITICAL")
    rba_severity_weights_high: float = Field(default=20.0, alias="RBA_W_HIGH")
    rba_severity_weights_medium: float = Field(default=8.0, alias="RBA_W_MEDIUM")
    rba_severity_weights_low: float = Field(default=3.0, alias="RBA_W_LOW")
    rba_severity_weights_info: float = Field(default=1.0, alias="RBA_W_INFO")
    rba_max_top_entities: int = Field(default=100, alias="RBA_MAX_TOP_ENTITIES")

    # Detection confidence + explainability — every fused alert carries a
    # high/medium/low label and an evidence chain. Disabled only as a
    # break-glass; the UI degrades gracefully (no chip / no rationale panel).
    confidence_enabled: bool = Field(default=True, alias="AISOC_FEATURE_CONFIDENCE")

    # Vuln↔alert correlation w/ exploit-in-wild boost (Tier 3.5)
    vuln_boost_enabled: bool = Field(default=True, alias="AISOC_VULN_BOOST")

    # Enrichment service
    enrichment_service_url: str = Field(default="http://localhost:8082", alias="ENRICHMENT_SERVICE_URL")
    # Fuse-time streaming enrichment: call the enrichment service for each
    # alert's IOCs and merge TI / vuln matches into fused.enrichments so the
    # confidence threat_intel factor + exploit-in-wild boost actually fire.
    # Best-effort + short timeout; no provider keys => empty result (no fake TI).
    fuse_enrichment_enabled: bool = Field(default=True, alias="AISOC_FUSE_ENRICHMENT")
    fuse_enrichment_timeout_seconds: float = Field(default=3.0, alias="AISOC_FUSE_ENRICHMENT_TIMEOUT")
    fuse_enrichment_risk_floor: float = Field(default=50.0, alias="AISOC_FUSE_ENRICHMENT_RISK_FLOOR")


settings = Settings()
