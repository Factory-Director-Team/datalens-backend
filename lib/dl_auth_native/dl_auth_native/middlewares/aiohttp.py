import logging

import aiohttp.typedefs as aiohttp_typedefs
import aiohttp.web as aiohttp_web
import attr

import dl_api_commons.aiohttp.aiohttp_wrappers as dl_api_commons_aiohttp_aiohttp_wrappers
from dl_api_commons.aiohttp.required_resources import (
    RequiredResourceCommon,
    get_required_resources,
)
import dl_api_commons.base_models as dl_api_commons_base_models
import dl_auth_native.middlewares.base as middlewares_base
from dl_auth_native.project import (
    allow_data_request,
    valid_project_headers,
)

LOGGER = logging.getLogger(__name__)


@attr.s
class AioHTTPMiddleware(middlewares_base.BaseMiddleware):
    def get_middleware(self) -> aiohttp_typedefs.Middleware:
        @aiohttp_web.middleware
        @dl_api_commons_aiohttp_aiohttp_wrappers.DLRequestBase.use_dl_request
        async def inner(
            app_request: dl_api_commons_aiohttp_aiohttp_wrappers.DLRequestBase,
            handler: aiohttp_typedefs.Handler,
        ) -> aiohttp_web.StreamResponse:
            request = app_request.request
            required_resources = get_required_resources(app_request)
            if self._multitenancy_enabled:
                if {RequiredResourceCommon.SERVICE_US_MANAGER, RequiredResourceCommon.MASTER_KEY}.intersection(
                    required_resources
                ):
                    raise aiohttp_web.HTTPForbidden()
                if RequiredResourceCommon.SKIP_AUTH in required_resources and request.path.rstrip("/") not in {
                    "/ping",
                    "/ping_ready",
                    "/metrics",
                    "/unistat",
                }:
                    raise aiohttp_web.HTTPForbidden()
            else:
                app_request.replace_temp_rci(
                    app_request.temp_rci.clone(tenant=dl_api_commons_base_models.TenantCommon())
                )

            if RequiredResourceCommon.SKIP_AUTH in required_resources:
                LOGGER.info("Auth was skipped due to SKIP_AUTH flag in target view")
                return await handler(app_request.request)

            user_access_token_header = app_request.get_single_header(self._user_access_header_key)

            try:
                auth_result = self._auth(user_access_token_header)
            except self.UnauthorizedError as exc:
                LOGGER.info("Unauthorized: %s", exc.message)
                raise aiohttp_web.HTTPUnauthorized(reason=exc.message) from exc

            tenant = auth_result.tenant
            if isinstance(tenant, dl_api_commons_base_models.ProjectTenant) and (
                not valid_project_headers(tenant, request.headers)
                or not allow_data_request(tenant, request.method, request.path, request.query)
            ):
                raise aiohttp_web.HTTPForbidden()

            app_request.replace_temp_rci(
                app_request.temp_rci.clone(
                    user_id=auth_result.user_id,
                    tenant=auth_result.tenant,
                    auth_data=auth_result.auth_data,
                )
            )
            return await handler(app_request.request)

        return inner


__all__ = [
    "AioHTTPMiddleware",
]
