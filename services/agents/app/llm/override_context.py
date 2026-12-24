"""The per-tenant model override bound to the current context.

Kept apart from :mod:`app.llm.factory` so the model-call chokepoint in
:mod:`app.llm.contract` can read it without importing the factory, which
itself imports the contract. :func:`app.llm.factory.llm_override` binds it.
"""

from __future__ import annotations

import contextvars

llm_override_var: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar("aisoc_llm_override", default=None)


def current_override() -> dict[str, str] | None:
    """The per-tenant override bound to this context, if any."""
    return llm_override_var.get()
