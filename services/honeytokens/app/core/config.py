from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="HONEYTOKEN_",
        env_file=".env",
        populate_by_name=True,
        extra="ignore",
    )

    # Database.
    #
    # ``env_prefix`` means every other field here is read as
    # ``HONEYTOKEN_<FIELD>``, and this one used to be as well — while
    # ``docker-compose.yml`` set plain ``DATABASE_URL`` on this service, as it
    # does for every other. The variable was therefore inert: the service fell
    # back to the default below, which names the *owner* role, so pointing the
    # deployment at the DML-only runtime role changed nothing here.
    #
    # Both spellings now resolve, unprefixed first, the same convention
    # ``services/ueba`` and ``services/fusion`` already use. The alias replaces
    # the prefix for this field only; the rest of the settings are untouched.
    database_url: str = Field(
        default="postgresql+asyncpg://aisoc:aisoc@localhost:5432/aisoc",
        validation_alias=AliasChoices("DATABASE_URL", "HONEYTOKEN_DATABASE_URL"),
    )

    # Webhook alerting. ``alert_webhook_secret`` previously defaulted to the
    # literal string ``"changeme"`` — anyone running this service with the
    # defaults would sign every outbound honeytoken alert with a public secret,
    # so a downstream verifier couldn't distinguish a real trigger from a
    # forged one. We now default to empty and require operators to wire a
    # real HMAC secret before alerts will be signed.
    alert_webhook_url: str = ""
    alert_webhook_secret: str = ""

    # Token defaults
    token_ttl_days: int = 365

    # OTel
    service_name: str = "aisoc-honeytokens"

    # ── Decoys for AI attack agents (app/decoys) ─────────────────────────
    #: The decoy responder's own listener. A separate process and port from
    #: the token API, because it is reachable by attackers and the API is not.
    decoy_host: str = "0.0.0.0"
    decoy_port: int = 8015
    #: Where the customer's reverse proxy reaches the responder, used only
    #: in the deployment snippet the console shows.
    decoy_upstream: str = "http://honeytokens-decoys:8015"
    #: The domain decoy markers are minted under. `.internal` is reserved for
    #: private use, so a marker can never be someone else's real host. A
    #: tenant can choose a name that matches its own internal naming.
    decoy_marker_domain: str = "corp.internal"
    #: How long one page of an endless decoy listing is held back, and how
    #: many may be held at once before the rest answer immediately: the
    #: tarpit costs an agent time without costing this service its workers.
    decoy_tarpit_seconds: float = 6.0
    decoy_tarpit_max_concurrent: int = 32
    #: How often the responder re-reads which decoys exist.
    decoy_index_refresh_seconds: float = 30.0
    #: One agent hammering one decoy raises one alert per this many seconds;
    #: every touch is still recorded, up to `decoy_max_touches_recorded`.
    decoy_realert_seconds: float = 900.0
    #: Regenerate every decoy's content this often (days; 0 turns it off).
    #: The path stays, so a proxy rule is never touched.
    decoy_rotate_days: float = 30.0
    decoy_max_touches_recorded: int = 200
    #: Peers whose X-Forwarded-For / X-Forwarded-Host are believed: the
    #: customer's reverse proxy. Anyone else's would let an attacker choose
    #: the address recorded against them.
    decoy_trusted_proxies: str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7"

    # API
    host: str = "0.0.0.0"
    port: int = 8005


settings = Settings()
