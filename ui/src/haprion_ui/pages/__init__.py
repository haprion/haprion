"""The interface's pages, one module per area, behind the feature switches."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from haprion_ui.access import hidden_by_a_switch
from haprion_ui.config import Config
from haprion_ui.pages import (
    api_tokens,
    backups,
    blocklists,
    certificate_bmc,
    certificates,
    dashboard,
    first_cluster,
    handwritten,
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


def build_router(config: Config) -> APIRouter:
    router = APIRouter(dependencies=[Depends(hidden_by_a_switch)])
    router.include_router(certificates.build_router(config))
    router.include_router(certificate_bmc.build_router(config))
    router.include_router(settings.build_router(config))
    router.include_router(blocklists.build_router(config))
    router.include_router(virtual_patching.build_router(config))
    router.include_router(path_lists.build_router(config))
    router.include_router(tls_profiles.build_router(config))
    router.include_router(api_tokens.build_router(config))
    router.include_router(proxies.build_router(config))
    router.include_router(traffic.build_router(config))
    router.include_router(profiles.build_router(config))
    router.include_router(backups.build_router(config))
    router.include_router(sign_in.build_router(config))
    router.include_router(first_cluster.build_router(config))
    router.include_router(regenerated.build_router(config))
    router.include_router(handwritten.build_router(config))
    router.include_router(dashboard.build_router(config))
    return router
