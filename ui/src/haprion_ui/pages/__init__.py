"""The interface's pages, one module per area, behind the feature switches."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from haprion_ui.access import hidden_by_a_switch
from haprion_ui.pages import (
    api_tokens,
    backups,
    blocklists,
    certificate_bmc,
    certificates,
    dashboard,
    first_cluster,
    handwritten,
    panel,
    path_lists,
    profiles,
    proxies,
    regenerated,
    settings,
    sign_in,
    tls_profiles,
    traffic,
    virtual_patching,
)


def build_router() -> APIRouter:
    router = APIRouter(dependencies=[Depends(hidden_by_a_switch)])
    router.include_router(certificates.router)
    router.include_router(certificate_bmc.router)
    router.include_router(settings.router)
    router.include_router(blocklists.router)
    router.include_router(virtual_patching.router)
    router.include_router(path_lists.router)
    router.include_router(tls_profiles.router)
    router.include_router(api_tokens.router)
    router.include_router(proxies.router)
    router.include_router(traffic.router)
    router.include_router(profiles.router)
    router.include_router(backups.router)
    router.include_router(sign_in.router)
    router.include_router(first_cluster.router)
    router.include_router(regenerated.router)
    router.include_router(handwritten.router)
    router.include_router(panel.router)
    router.include_router(dashboard.router)
    return router
