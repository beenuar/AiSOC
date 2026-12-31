"""
Community ecosystem endpoints — plugin publishing, reviews, and detection catalog.

POST   /community/plugins/publish           – submit plugin tarball (signed)
GET    /community/plugins                   – browse community plugins
GET    /community/plugins/{id}              – get plugin detail + versions
POST   /community/plugins/{id}/install      – install from community to instance
POST   /community/plugins/{id}/rate         – rate a community plugin
PUT    /community/plugins/{id}/review       – admin: approve/reject submission

POST   /community/detections/publish        – submit Sigma detection rule
GET    /community/detections                – paginated Sigma rule catalog
GET    /community/detections/{id}           – get rule detail
POST   /community/detections/{id}/install   – install rule to tenant detection set

POST   /community/playbooks/submit          – submit a playbook
GET    /community/playbooks                 – browse community playbooks
POST   /community/playbooks/{id}/install    – install playbook
PUT    /community/playbooks/{id}/curate     – admin: approve/reject playbook

Authorization
-------------
Every write here either speaks publicly on the tenant's behalf or brings
third-party content into it, and none of them checked anything: the review
and curate routes required `plugins:admin` / `playbooks:admin` while the
routes that *submitted* and *installed* required only a session. A `viewer`
could publish a signed plugin as the tenant, and install one.

The mapping is by content type, matching the permission that governs
authoring that type locally — you should not be able to publish or install
what you could not have written:

* `plugins:admin` for the publisher keys and for plugin publish/install. A
  plugin is code: installing one is an execution surface, and publishing one
  is the tenant signing something. The keys take the same permission because
  a signing key exists only in order to publish, so leaving that surface open
  let an unentitled caller pre-stage a publisher identity for the tenant.
* `rules:write` for detection publish/install — the same permission that
  authors a detection rule.
* `playbooks:write` for playbook submit/install — the same permission that
  authors a playbook. Installing one creates executable automation.

`POST /plugins/{id}/rate` is deliberately **left ungated** and counted in
`scripts/check_route_authz.py`'s ledger. It is the one act here where every
authenticated principal is a legitimate actor, the vocabulary has no
permission for expressing an opinion, and requiring an administrative one
would mean only administrators may rate. The real integrity question is
one-vote-per-user, which the in-memory counter cannot express at all — that
is a storage and product decision, not an authorization gap.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Body,
    Depends,
    HTTPException,
    Query,
    Request,
    status,
)
from pydantic import BaseModel, Field

from app.api.v1.deps import AuthUser, CurrentUser, require_permission
from app.db.rls import TenantDBSession
from app.services import community_store
from app.services.audit import emit_audit
from app.services.marketplace_publishers import (
    PublisherKeyError,
    ensure_publisher,
    keys_for_user,
    parse_public_key,
    register_key,
    revoke_key,
    verify_against,
)

router = APIRouter(prefix="/community", tags=["community"])

# Submissions persist in community_submissions (migration 202) through
# app.services.community_store: a 201 from any publish endpoint means the
# entry is durable before the caller hears "approved" (#2579 is the restart
# that proved the old module-level dicts were not).

# ── Schemas ───────────────────────────────────────────────────────────────────


class PublishStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class CommunityPluginOut(BaseModel):
    id: str
    name: str
    version: str
    plugin_type: str
    description: str
    author: str
    tags: list[str] = []
    status: PublishStatus = PublishStatus.PENDING
    install_count: int = 0
    rating: float = 0.0
    rating_count: int = 0
    verified: bool = False
    submitted_at: str
    approved_at: str | None = None


class CommunityPluginListOut(BaseModel):
    total: int
    items: list[CommunityPluginOut]


class ReviewAction(BaseModel):
    action: str = Field(..., pattern="^(approve|reject)$")
    notes: str | None = None


class RatingIn(BaseModel):
    score: int = Field(..., ge=1, le=5)
    comment: str | None = None


class CommunityDetectionOut(BaseModel):
    id: str
    title: str
    description: str
    author: str
    tags: list[str] = []
    status: PublishStatus = PublishStatus.PENDING
    install_count: int = 0
    logsource: dict[str, Any] = {}
    submitted_at: str
    content: str | None = None


class CommunityPlaybookOut(BaseModel):
    id: str
    name: str
    description: str
    author: str
    tags: list[str] = []
    status: PublishStatus = PublishStatus.PENDING
    install_count: int = 0
    submitted_at: str
    definition: dict[str, Any] | None = None


# ── Publisher identity ────────────────────────────────────────────────────────


class PublisherKeyIn(BaseModel):
    public_key_pem: str = Field(..., description="PEM-encoded Ed25519 public key.")
    label: str = Field(default="", max_length=120, description="Which machine or CI job holds the private half.")
    display_name: str = Field(default="", max_length=200)
    contact_email: str = Field(default="", max_length=320)


class PublisherKeyOut(BaseModel):
    fingerprint: str
    label: str
    publisher_id: uuid.UUID


async def _record_publisher_key(
    db: TenantDBSession, request: Request, user: CurrentUser, action: str, publisher_id: uuid.UUID, key_id: uuid.UUID
) -> None:
    await emit_audit(
        db=db,
        tenant_id=user.tenant_id,
        actor_id=user.user_id,
        actor_email=user.email,
        api_key_prefix=user.api_key_prefix,
        action=action,
        resource="publisher_key",
        resource_id=str(key_id),
        changes={"publisher_id": str(publisher_id)},
        request=request,
    )
    await db.commit()


@router.post("/publishers/keys", response_model=PublisherKeyOut, status_code=201)
async def add_publisher_key(
    request: Request,
    body: PublisherKeyIn,
    current_user: Annotated[AuthUser, Depends(require_permission("plugins:admin"))],
    db: TenantDBSession,
) -> PublisherKeyOut:
    """Register a public key you will sign submissions with.

    Until a key is registered, submissions are accepted and marked
    unverified. Once one is, a submission that does not match it is rejected
    — which is the difference between a signature and a decoration.
    """
    try:
        parse_public_key(body.public_key_pem)
    except PublisherKeyError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    publisher_id = await ensure_publisher(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.user_id,
        display_name=body.display_name or (current_user.email or "Publisher"),
        contact_email=body.contact_email or (current_user.email or ""),
    )
    registered = await register_key(db, publisher_id=publisher_id, public_key_pem=body.public_key_pem, label=body.label)
    if registered is None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cannot register this key. Use a new public key.")
    key, created = registered
    await _record_publisher_key(
        db, request, current_user, "publisher_key.register" if created else "publisher_key.relabel", publisher_id, key.id
    )
    return PublisherKeyOut(fingerprint=key.fingerprint, label=key.label, publisher_id=key.publisher_id)


@router.get("/publishers/keys", response_model=list[PublisherKeyOut])
async def list_publisher_keys(
    current_user: AuthUser,
    db: TenantDBSession,
) -> list[PublisherKeyOut]:
    keys = await keys_for_user(db, tenant_id=current_user.tenant_id, user_id=current_user.user_id)
    return [PublisherKeyOut(fingerprint=k.fingerprint, label=k.label, publisher_id=k.publisher_id) for k in keys]


@router.delete("/publishers/keys/{fingerprint}", status_code=204)
async def revoke_publisher_key(
    request: Request,
    fingerprint: str,
    current_user: Annotated[AuthUser, Depends(require_permission("plugins:admin"))],
    db: TenantDBSession,
) -> None:
    """Revoke a key.

    Recorded as a timestamp, not a delete: "signed by a key we have since
    revoked" is a more useful statement after the fact than "unknown key".
    """
    publisher_id = await ensure_publisher(
        db,
        tenant_id=current_user.tenant_id,
        user_id=current_user.user_id,
        display_name=current_user.email or "Publisher",
        contact_email=current_user.email or "",
    )
    key_id = await revoke_key(db, publisher_id=publisher_id, fingerprint=fingerprint)
    if key_id is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such active key for this publisher")
    await _record_publisher_key(db, request, current_user, "publisher_key.revoke", publisher_id, key_id)


# ── Plugin endpoints ──────────────────────────────────────────────────────────


@router.post("/plugins/publish", status_code=201)
async def publish_plugin(
    request: Request,
    current_user: Annotated[AuthUser, Depends(require_permission("plugins:admin"))],
    db: TenantDBSession,
) -> dict[str, Any]:
    """Submit a signed plugin tarball for community review."""
    sig_b64 = request.headers.get("X-Plugin-Signature")
    manifest_json = request.headers.get("X-Plugin-Manifest")

    if not sig_b64 or not manifest_json:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-Plugin-Signature or X-Plugin-Manifest header",
        )

    tarball = await request.body()
    if not tarball:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty body")

    try:
        manifest = json.loads(manifest_json)
        signature = base64.b64decode(sig_b64)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid signature or manifest: {exc}") from exc

    # Signature verification against this publisher's registered keys.
    #
    # Two outcomes that used to be one. A submission from somebody with no
    # registered key is *unverified* and accepted as such; a submission whose
    # signature does not match a key they do have is *rejected*. Before the
    # publisher tables existed, `_get_registered_pub_key` returned None
    # unconditionally, so the second branch was unreachable and no plugin
    # could ever be rejected for a bad signature.
    verified = False
    signing_fingerprint: str | None = None
    keys = await keys_for_user(db, tenant_id=current_user.tenant_id, user_id=current_user.user_id)
    if keys:
        signing_fingerprint = verify_against(keys, tarball, signature)
        if signing_fingerprint is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Signature does not match any key registered to this publisher. "
                    "Register the key you signed with, or revoke the stale one."
                ),
            )
        verified = True

    plugin_id = manifest.get("id", str(uuid.uuid4()))
    entry = {
        "id": plugin_id,
        "name": manifest.get("name", plugin_id),
        "version": manifest.get("version", "0.0.1"),
        "plugin_type": manifest.get("plugin_type", "enricher"),
        "description": manifest.get("description", ""),
        "author": manifest.get("author", current_user.email),
        "tags": manifest.get("tags", []),
        "status": PublishStatus.PENDING,
        "install_count": 0,
        "rating": 0.0,
        "rating_count": 0,
        "verified": verified,
        "signing_fingerprint": signing_fingerprint,
        "submitted_by": current_user.user_id,
        "submitted_at": datetime.now(UTC).isoformat(),
        "approved_at": None,
        "tarball_sha256": hashlib.sha256(tarball).hexdigest(),
        "_tarball_b64": base64.b64encode(tarball).decode("ascii"),
    }
    await community_store.put_entry("plugin", plugin_id, entry)

    return {"id": plugin_id, "status": "pending", "message": "Plugin submitted for review"}


@router.get("/plugins", response_model=CommunityPluginListOut)
async def list_community_plugins(
    status_filter: str | None = Query(None, alias="status"),
    plugin_type: str | None = Query(None),
    tags: str | None = Query(None, description="Comma-separated tags"),
    sort: str = Query("install_count", pattern="^(install_count|rating|submitted_at|name)$"),
    order: str = Query("desc", pattern="^(asc|desc)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
) -> CommunityPluginListOut:
    """Browse approved community plugins."""
    items = await community_store.list_entries("plugin", statuses=("pending", "approved", "rejected"))

    # Filter
    if status_filter:
        items = [p for p in items if p["status"] == status_filter]
    else:
        items = [p for p in items if p["status"] == PublishStatus.APPROVED]
    if plugin_type:
        items = [p for p in items if p["plugin_type"] == plugin_type]
    if tags:
        tag_list = [t.strip() for t in tags.split(",")]
        items = [p for p in items if any(t in p.get("tags", []) for t in tag_list)]

    # Sort
    reverse = order == "desc"
    items.sort(key=lambda p: p.get(sort, 0), reverse=reverse)

    total = len(items)
    start = (page - 1) * page_size
    page_items = items[start : start + page_size]

    return CommunityPluginListOut(
        total=total,
        items=[CommunityPluginOut(**{k: v for k, v in p.items() if not k.startswith("_tarball")}) for p in page_items],
    )


@router.get("/plugins/{plugin_id}", response_model=CommunityPluginOut)
async def get_community_plugin(plugin_id: str) -> CommunityPluginOut:
    """Get community plugin detail."""
    p = await community_store.get_entry("plugin", plugin_id)
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found")
    return CommunityPluginOut(**{k: v for k, v in p.items() if not k.startswith("_tarball")})


@router.post("/plugins/{plugin_id}/install")
async def install_community_plugin(
    plugin_id: str,
    current_user: Annotated[AuthUser, Depends(require_permission("plugins:admin"))],
) -> dict[str, str]:
    """Install a community plugin to the current instance."""
    p = await community_store.get_entry("plugin", plugin_id)
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found")
    if p["status"] not in (PublishStatus.APPROVED, PublishStatus.APPROVED.value):
        raise HTTPException(status_code=400, detail="Plugin is not approved for installation")

    p = await community_store.mutate_entry("plugin", plugin_id, lambda e: e.update(install_count=e["install_count"] + 1))
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found")
    return {"message": f"Plugin {plugin_id} installed successfully", "version": p["version"]}


@router.post("/plugins/{plugin_id}/rate")
async def rate_community_plugin(
    plugin_id: str,
    rating: RatingIn,
    current_user: AuthUser,
) -> dict[str, Any]:
    """Rate a community plugin."""

    def _apply(e: dict[str, Any]) -> None:
        count = e["rating_count"]
        e["rating"] = round((e["rating"] * count + rating.score) / (count + 1), 2)
        e["rating_count"] = count + 1

    p = await community_store.mutate_entry("plugin", plugin_id, _apply)
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found")

    return {"rating": p["rating"], "rating_count": p["rating_count"]}


@router.put("/plugins/{plugin_id}/review")
async def review_community_plugin(
    plugin_id: str,
    review: ReviewAction,
    current_user: Annotated[CurrentUser, Depends(require_permission("plugins:admin"))],
) -> dict[str, str]:
    """Admin: approve or reject a plugin submission."""

    def _apply(e: dict[str, Any]) -> None:
        if review.action == "approve":
            e["status"] = PublishStatus.APPROVED.value
            e["approved_at"] = datetime.now(UTC).isoformat()
        else:
            e["status"] = PublishStatus.REJECTED.value
            e["review_notes"] = review.notes

    p = await community_store.mutate_entry("plugin", plugin_id, _apply)
    if not p:
        raise HTTPException(status_code=404, detail="Plugin not found")

    return {"id": plugin_id, "status": p["status"]}


# ── Detection endpoints ───────────────────────────────────────────────────────


@router.post("/detections/publish", status_code=201)
async def publish_detection(
    content: str = Body(..., media_type="text/plain"),
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))] = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Submit a Sigma detection rule for community review."""
    import yaml as _yaml

    try:
        rule = _yaml.safe_load(content)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid YAML: {exc}") from exc

    required = ["title", "id", "status", "description", "logsource", "detection"]
    missing = [f for f in required if f not in rule]
    if missing:
        raise HTTPException(status_code=400, detail=f"Missing required Sigma fields: {missing}")

    detection_id = rule.get("id", str(uuid.uuid4()))
    logsource = rule.get("logsource", {})
    entry = {
        "id": detection_id,
        "name": rule.get("title", detection_id),
        "description": rule.get("description", ""),
        "author": rule.get("author", ""),
        "tags": rule.get("tags", []),
        "logsource_category": logsource.get("category", ""),
        "logsource_product": logsource.get("product", ""),
        "level": rule.get("level", "medium"),
        "status": PublishStatus.APPROVED.value,  # auto-approved; durable from this write (#2579)
        "install_count": 0,
        "rating": 0.0,
        "rating_count": 0,
        "submitted_at": datetime.now(UTC).isoformat(),
        "sigma_yaml": content,
    }
    await community_store.put_entry("detection", detection_id, entry)

    return {"id": detection_id, "status": entry["status"]}


@router.get("/detections")
async def list_community_detections(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None),
    logsource_category: str | None = Query(None),
    logsource_product: str | None = Query(None),
    level: str | None = Query(None),
    sort_by: str = Query("install_count", pattern="^(install_count|rating|name)$"),
) -> dict[str, Any]:
    """Browse community Sigma detection rules with pagination and filtering."""
    items = await community_store.list_entries("detection", statuses=("pending", "approved", "rejected"))

    # filter by status — show approved + auto-approved
    items = [d for d in items if d["status"] in (PublishStatus.APPROVED, "approved")]

    if search:
        q = search.lower()
        items = [
            d
            for d in items
            if q in d.get("name", "").lower() or q in d.get("description", "").lower() or any(q in t.lower() for t in d.get("tags", []))
        ]
    if logsource_category:
        items = [d for d in items if d.get("logsource_category") == logsource_category]
    if logsource_product:
        items = [d for d in items if d.get("logsource_product") == logsource_product]
    if level:
        items = [d for d in items if d.get("level") == level]

    # Sort
    if sort_by == "name":
        items.sort(key=lambda d: d.get("name", "").lower())
    else:
        items.sort(key=lambda d: d.get(sort_by, 0), reverse=True)

    total = len(items)
    start = (page - 1) * page_size
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items[start : start + page_size],
    }


@router.get("/detections/{detection_id}")
async def get_community_detection(detection_id: str) -> dict[str, Any]:
    """Get Sigma rule detail including full YAML content (sigma_yaml field)."""
    d = await community_store.get_entry("detection", detection_id)
    if not d:
        raise HTTPException(status_code=404, detail="Detection not found")
    return d


@router.post("/detections/{detection_id}/install")
async def install_community_detection(
    detection_id: str,
    current_user: Annotated[AuthUser, Depends(require_permission("rules:write"))],
) -> dict[str, str]:
    """Install a community detection rule to the tenant."""
    d = await community_store.mutate_entry("detection", detection_id, lambda e: e.update(install_count=e["install_count"] + 1))
    if not d:
        raise HTTPException(status_code=404, detail="Detection not found")
    return {"message": f"Detection {detection_id} installed", "title": d["title"]}


# ── Playbook endpoints ────────────────────────────────────────────────────────


@router.post("/playbooks/submit", status_code=201)
async def submit_playbook(
    definition: dict[str, Any] = Body(...),
    current_user: Annotated[AuthUser, Depends(require_permission("playbooks:write"))] = None,  # type: ignore[assignment]
) -> dict[str, Any]:
    """Submit a community playbook."""
    name = definition.get("name", "")
    if not name:
        raise HTTPException(status_code=400, detail="Playbook must have a name")

    playbook_id = str(uuid.uuid4())
    entry = {
        "id": playbook_id,
        "name": name,
        "description": definition.get("description", ""),
        "author": definition.get("author", ""),
        "tags": definition.get("tags", []),
        "status": PublishStatus.APPROVED.value,  # auto-approved; durable from this write (#2579)
        "install_count": 0,
        "rating": 0.0,
        "rating_count": 0,
        "submitted_at": datetime.now(UTC).isoformat(),
        "definition": definition,
    }
    await community_store.put_entry("playbook", playbook_id, entry)

    return {"id": playbook_id, "status": entry["status"]}


@router.get("/playbooks")
async def list_community_playbooks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None),
    sort_by: str = Query("install_count", pattern="^(install_count|rating|name)$"),
) -> dict[str, Any]:
    """Browse approved community playbooks with optional search and sort."""
    items = await community_store.list_entries("playbook", statuses=("approved",))

    if search:
        q = search.lower()
        items = [
            p
            for p in items
            if q in p.get("name", "").lower() or q in p.get("description", "").lower() or any(q in t.lower() for t in p.get("tags", []))
        ]

    if sort_by == "name":
        items.sort(key=lambda p: p.get("name", "").lower())
    else:
        items.sort(key=lambda p: p.get(sort_by, 0), reverse=True)

    total = len(items)
    start = (page - 1) * page_size
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items[start : start + page_size],
    }


@router.post("/playbooks/{playbook_id}/install")
async def install_community_playbook(
    playbook_id: str,
    current_user: Annotated[AuthUser, Depends(require_permission("playbooks:write"))],
) -> dict[str, str]:
    """Install a community playbook to the tenant."""
    p = await community_store.mutate_entry("playbook", playbook_id, lambda e: e.update(install_count=e["install_count"] + 1))
    if not p:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return {"message": f"Playbook {playbook_id} installed", "name": p["name"]}


@router.put("/playbooks/{playbook_id}/curate")
async def curate_community_playbook(
    playbook_id: str,
    review: ReviewAction,
    current_user: Annotated[CurrentUser, Depends(require_permission("playbooks:admin"))],
) -> dict[str, str]:
    """Admin: approve or reject a playbook submission."""

    def _apply(e: dict[str, Any]) -> None:
        if review.action == "approve":
            e["status"] = PublishStatus.APPROVED.value
        else:
            e["status"] = PublishStatus.REJECTED.value
            e["review_notes"] = review.notes

    p = await community_store.mutate_entry("playbook", playbook_id, _apply)
    if not p:
        raise HTTPException(status_code=404, detail="Playbook not found")

    return {"id": playbook_id, "status": p["status"]}


# ── Helpers ───────────────────────────────────────────────────────────────────


# `_get_registered_pub_key` used to live here, returning None unconditionally
# with the comment "(stub — wire to DB)". It is gone rather than fixed in
# place, because the shape was wrong as well as the body: one key per user
# cannot express a rotation, and a publisher who cannot rotate will not.
# `app.services.marketplace_publishers` owns this now.
