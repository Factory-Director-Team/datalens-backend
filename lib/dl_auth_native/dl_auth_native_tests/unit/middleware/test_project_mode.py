"""One real signed principal can open several projects and HR embeds in separate tabs."""

import time
from typing import Any

from aiohttp import web
from aiohttp.pytest_plugin import AiohttpClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import flask
from flask.views import MethodView
import jwt
import pytest

import dl_api_commons.aio.middlewares as aio_middlewares
from dl_api_commons.base_models import RequestContextInfo
import dl_api_commons.flask.middlewares as flask_middlewares
from dl_api_commons.flask.middlewares.commit_rci_middleware import ReqCtxInfoMiddleware
from dl_api_commons.flask.required_resources import RequiredResourceCommon
import dl_auth_native
from dl_constants import DLHeadersCommon

EMBED = {
    "id": "hr",
    "mode": "embed",
    "workbookId": "book000000001",
    "entryIds": ["dash000000001", "dataset000001", "connect000001"],
}
DIRECT = {"id": "metrics", "mode": "direct"}
VIEWER = "datalens.viewer"
EDITOR = "datalens.editor"
ADMIN = "datalens.admin"


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def settings(key: rsa.RSAPrivateKey) -> dl_auth_native.MiddlewareSettings:
    return dl_auth_native.MiddlewareSettings(
        decoder_key=key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode(),
        decoder_algorithms=["PS256"],
        master_token="service",
        multitenancy_enabled=True,
    )


def sign(key: rsa.RSAPrivateKey, **claims: Any) -> dict[str, str]:
    payload = {
        "type": "user",
        "userId": "person0000001",
        "sessionId": "session",
        "exp": int(time.time()) + 60,
        "project": EMBED,
        "roles": [VIEWER],
        **claims,
    }
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return {"Authorization": "Bearer " + jwt.encode(payload, pem, algorithm="PS256")}


def describe(context: RequestContextInfo) -> dict[str, Any]:
    assert context.tenant is not None
    assert context.auth_data is not None
    assert context.user_id == "person0000001"
    assert context.auth_data.get_headers()[DLHeadersCommon.AUTHORIZATION_TOKEN].startswith("Bearer ")
    headers = context.tenant.get_outbound_tenancy_headers()
    assert headers[DLHeadersCommon.TENANT_ID] == context.tenant.get_tenant_id()
    return {
        "project": context.tenant.get_tenant_id(),
        "workbook": headers.get(DLHeadersCommon.WORKBOOK_ID),
        "export": context.tenant.is_data_export_enabled,
    }


@pytest.fixture
def control(settings: dl_auth_native.MiddlewareSettings) -> flask.Flask:
    app = flask.Flask(__name__)
    flask_middlewares.ContextVarMiddleware().wrap_flask_app(app)
    flask_middlewares.RequestLoggingContextControllerMiddleWare().set_up(app)
    flask_middlewares.RequestIDService(append_local_req_id=False, request_id_app_prefix=None).set_up(app)
    dl_auth_native.FlaskMiddleware.from_settings(settings).set_up(app)
    ReqCtxInfoMiddleware().set_up(app)

    @app.route("/api/v1/<path:target>", methods=["GET", "POST", "PUT", "DELETE"])
    def handler(target: str) -> flask.Response:
        return flask.jsonify(describe(ReqCtxInfoMiddleware.get_request_context_info()))

    class PrivateView(MethodView):
        REQUIRED_RESOURCES = frozenset({RequiredResourceCommon.SKIP_AUTH, RequiredResourceCommon.US_HEADERS_TOKEN})

        def get(self) -> flask.Response:
            pytest.fail("Legacy service endpoint should never run")

    app.add_url_rule("/private", view_func=PrivateView.as_view("private"))
    return app


@pytest.mark.parametrize(
    "claims",
    [
        {"sessionId": ""},
        {"type": "service"},
        {"userId": ""},
        {"project": {**EMBED, "entryIds": ["dataset000001", "dataset000001"]}},
        {"project": None},
        {"project": {"id": "common", "mode": "direct"}},
        {"project": {"id": "hr/app", "mode": "direct"}},
        {"project": {"id": "hr", "mode": "embed"}},
        {"project": {**EMBED, "entryIds": []}},
        {"project": {**EMBED, "entryIds": ["*"]}},
        {"project": {**EMBED, "mode": "direct"}},
        {"roles": [ADMIN]},
        {"roles": [EDITOR]},
        {"roles": [VIEWER, ADMIN]},
        {"roles": ["other"]},
        {"exp": 1},
    ],
)
def test_missing_or_untrusted_claims(control: flask.Flask, key: rsa.RSAPrivateKey, claims: dict[str, Any]) -> None:
    with control.test_client() as client:
        response = client.get("/api/v1/datasets/dataset000001/fields", headers=sign(key, **claims))
        assert response.status_code == 401


def test_independent_scopes(control: flask.Flask, key: rsa.RSAPrivateKey) -> None:
    embedded = sign(key)
    editor = sign(key, project=DIRECT, roles=[EDITOR])
    with control.test_client() as client:
        assert client.get("/api/v1/datasets/dataset000001/fields", headers=embedded).json == {
            "project": "hr",
            "workbook": "book000000001",
            "export": False,
        }
        assert client.post("/api/v1/datasets/", headers=editor).json == {
            "project": "metrics",
            "workbook": None,
            "export": False,
        }
        assert client.get("/api/v1/datasets/other/fields", headers=embedded).status_code == 403
        assert client.post("/api/v1/datasets/", headers=embedded).status_code == 403
        assert client.post("/api/v1/datasets/", headers=sign(key, project=DIRECT)).status_code == 403
        assert client.post("/api/v1/connections/test_connection_params", headers=editor).status_code == 403
        assert client.post("/api/v1/connections/", headers=sign(key, project=DIRECT, roles=[ADMIN])).status_code == 200
        assert client.get("/private", headers={"X-US-Master-Token": "service"}).status_code == 403
        again = client.get("/api/v1/datasets/dataset000001/fields", headers=embedded).json
        assert again is not None
        assert again["project"] == "hr"


@pytest.mark.parametrize(
    ("header", "value"),
    [
        ("X-US-Master-Token", "service"),
        ("X-DL-TenantId", "other"),
        ("X-DL-WorkbookId", "other"),
        ("X-DL-Audit-Mode", "true"),
        ("X-DL-Sudo", "1"),
        ("X-DL-Allow-Superuser", "1"),
        ("X-DL-Embed-Token", "public"),
    ],
)
def test_reject_context_overrides(control: flask.Flask, key: rsa.RSAPrivateKey, header: str, value: str) -> None:
    with control.test_client() as client:
        result = client.get("/api/v1/datasets/dataset000001/fields", headers={**sign(key), header: value})
        assert result.status_code == 403


@pytest.mark.asyncio
async def test_data_api_restricted_to_published_dataset(
    aiohttp_client: AiohttpClient, settings: dl_auth_native.MiddlewareSettings, key: rsa.RSAPrivateKey
) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.json_response(describe(request["bi_request_context_info_temp"]))

    app = web.Application(
        middlewares=[
            aio_middlewares.RequestBootstrap(req_id_service=aio_middlewares.RequestId()).middleware,
            dl_auth_native.AioHTTPMiddleware.from_settings(settings).get_middleware(),
        ]
    )
    app.router.add_route("*", "/api/data/{rest:.*}", handler)
    client = await aiohttp_client(app)
    prefix = "/api/data/v2/"
    embedded = sign(key)
    for path in ["result", "pivot", "result-preflight", "values/distinct", "values/range"]:
        response = await client.post(prefix + "datasets/dataset000001/" + path, headers=embedded)
        assert response.status == 200
        assert (await response.json())["workbook"] == "book000000001"
    for path in [
        "datasets/other/result",
        "datasets/dataset000001/preview",
        "datasets/dataset000001/export",
        "connections/connect000001/dashsql",
        "connections/connect000001/typed_query",
        "datasets/dataset000001/result?rev_id=other",
        "datasets/dataset000001/cache_invalidation_test",
    ]:
        response = await client.post(prefix + path, headers=embedded)
        assert response.status == 403
    for version in ("v1", "v2"):
        response = await client.get(f"/api/data/{version}/datasets/dataset000001/fields", headers=embedded)
        assert response.status == 200
    response = await client.post(
        prefix + "datasets/dataset000001/result", headers={**embedded, "X-DL-TenantId": "other"}
    )
    assert response.status == 403
    response = await client.post(
        prefix + "datasets/dataset000001/result", headers=sign(key, project=DIRECT, roles=[EDITOR])
    )
    assert (await response.json())["project"] == "metrics"
