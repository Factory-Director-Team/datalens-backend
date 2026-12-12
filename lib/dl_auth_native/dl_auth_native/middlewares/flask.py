import logging

import attr
import flask
import werkzeug.exceptions as werkzeug_exceptions

import dl_api_commons.base_models as dl_api_commons_base_models
import dl_api_commons.flask.middlewares.commit_rci_middleware as dl_api_commons_flask_rci
from dl_api_commons.flask.required_resources import (
    RequiredResourceCommon,
    get_required_resources,
)
import dl_auth_native.middlewares.base as middlewares_base
from dl_auth_native.project import (
    allow_control_request,
    valid_project_headers,
)

LOGGER = logging.getLogger(__name__)


@attr.s()
class FlaskMiddleware(middlewares_base.BaseMiddleware):
    def set_up(self, app: flask.Flask) -> None:
        app.before_request(self.process)

    def process(self) -> None:
        required_resources = get_required_resources()
        if self._multitenancy_enabled:
            private = {
                RequiredResourceCommon.ONLY_SERVICES_ALLOWED,
                RequiredResourceCommon.PRIVATE_US_MANAGER,
                RequiredResourceCommon.US_HEADERS_TOKEN,
            }
            if private.intersection(required_resources):
                raise werkzeug_exceptions.Forbidden()
            if RequiredResourceCommon.SKIP_AUTH in required_resources and flask.request.path.rstrip("/") not in {
                "/api/v1/ping",
                "/api/v1/unistat",
                "/api/v1/metrics",
            }:
                raise werkzeug_exceptions.Forbidden()
        else:
            temp_rci = dl_api_commons_flask_rci.ReqCtxInfoMiddleware.get_temp_rci()
            dl_api_commons_flask_rci.ReqCtxInfoMiddleware.replace_temp_rci(
                temp_rci.clone(
                    tenant=dl_api_commons_base_models.TenantCommon(is_data_export_enabled=True),
                )
            )

        if RequiredResourceCommon.SKIP_AUTH in required_resources:
            LOGGER.info("Auth was skipped due to SKIP_AUTH flag in target view")
            return

        if RequiredResourceCommon.ONLY_SERVICES_ALLOWED in required_resources:
            LOGGER.info("Using service auth flow due to ONLY_SERVICES_ALLOWED flag in target view")
            service_token_header = flask.request.headers.get(self._service_auth_header_key)

            try:
                self._service_auth(service_token_header)
            except self.UnauthorizedError as exc:
                LOGGER.warning("Service auth unauthorized: %s", exc.message)
                raise werkzeug_exceptions.Unauthorized(description=exc.message) from exc
            except self.ForbiddenError as exc:
                LOGGER.warning("Service auth forbidden: %s", exc.message)
                raise werkzeug_exceptions.Forbidden(description=exc.message) from exc

            return

        user_access_token_header = flask.request.headers.get(self._user_access_header_key)

        try:
            auth_result = self._auth(user_access_token_header)
        except self.UnauthorizedError as exc:
            LOGGER.info("Unauthorized: %s", exc.message)
            raise werkzeug_exceptions.Unauthorized(description=exc.message) from exc

        tenant = auth_result.tenant
        if isinstance(tenant, dl_api_commons_base_models.ProjectTenant) and (
            not valid_project_headers(tenant, flask.request.headers)
            or not allow_control_request(tenant, flask.request.method, flask.request.path, flask.request.args)
        ):
            raise werkzeug_exceptions.Forbidden()

        temp_rci = dl_api_commons_flask_rci.ReqCtxInfoMiddleware.get_temp_rci()
        dl_api_commons_flask_rci.ReqCtxInfoMiddleware.replace_temp_rci(
            temp_rci.clone(
                user_id=auth_result.user_id,
                tenant=auth_result.tenant,
                auth_data=auth_result.auth_data,
            )
        )

        return


__all__ = [
    "FlaskMiddleware",
]
