from typing import Any
from unittest.mock import (
    AsyncMock,
    Mock,
)

import pytest
import responses

from dl_api_commons.base_models import (
    ProjectTenant,
    RequestContextInfo,
)
import dl_auth
from dl_configs.crypto_keys import get_dummy_crypto_keys_config
from dl_constants import (
    DLHeadersCommon,
    USEntryBranch,
)
from dl_core.exc import SourceAccessDeniedError
from dl_core.services_registry.top_level import DummyServiceRegistry
from dl_core.united_storage_client import USAuthContextMaster
from dl_core.us_manager.factory import USMFactory
from dl_core.us_manager.us_manager_async import AsyncUSManager
from dl_core.us_manager.us_manager_sync import SyncUSManager
import dl_retrier


@pytest.fixture
def scope() -> RequestContextInfo:
    auth = Mock(spec=dl_auth.AuthData)
    auth.get_headers.return_value = {DLHeadersCommon.AUTHORIZATION_TOKEN: "Bearer scoped"}
    auth.get_cookies.return_value = {}
    return RequestContextInfo(
        tenant=ProjectTenant(
            project_id="hr", workbook_id="book", entry_ids=frozenset({"dataset", "connection"}), role="datalens.viewer"
        ),
        user_id="person",
        auth_data=auth,
    )


def kwargs(scope: RequestContextInfo) -> dict[str, Any]:
    return {
        "us_auth_context": USMFactory.get_regular_us_auth_ctx_from_rci(scope),
        "bi_context": scope,
        "services_registry": DummyServiceRegistry(rci=scope),
        "us_base_url": "http://us.example.com",
        "crypto_keys_config": get_dummy_crypto_keys_config(),
        "retry_policy_factory": dl_retrier.DefaultRetryPolicyFactory(),
    }


def test_legacy_master_auth_rejected_for_project(scope: RequestContextInfo) -> None:
    options = kwargs(scope)
    options["us_auth_context"] = USAuthContextMaster(us_master_token="master")
    with pytest.raises(SourceAccessDeniedError):
        SyncUSManager(**options)


PUBLISHED = {
    "tenantId": "hr",
    "entryId": "dataset",
    "workbookId": "book",
    "revId": "published",
    "publishedId": "published",
}


@responses.activate
def test_forward_personal_grant_and_use_published_branch(
    scope: RequestContextInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    manager = SyncUSManager(**kwargs(scope))
    monkeypatch.setattr(manager, "_migrate_response", lambda data: data)
    responses.add(responses.GET, "http://us.example.com/v1/entries/dataset", json=PUBLISHED)
    try:
        assert manager.get_migrated_entry("dataset", branch=USEntryBranch.saved) == PUBLISHED
        request = responses.calls[0].request
        assert request.headers["Authorization"] == "Bearer scoped"
        assert request.headers["X-DL-TenantId"] == "hr"
        assert request.headers["X-DL-WorkbookId"] == "book"
        assert "X-US-Master-Token" not in request.headers
        assert "branch=published" in request.url
        with pytest.raises(SourceAccessDeniedError):
            manager.get_migrated_entry("outside")
        with pytest.raises(SourceAccessDeniedError):
            manager.get_migrated_entry("dataset", params={"revId": "draft"})
        assert len(responses.calls) == 1
    finally:
        manager.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"tenantId": "sales"},
        {"tenantId": None},
        {"entryId": "connection"},
        {"workbookId": "other"},
        {"revId": "draft"},
        {"publishedId": None},
    ],
)
async def test_reject_unexpected_us_response_before_deserialization(
    scope: RequestContextInfo, root_certificates: bytes, monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    manager = AsyncUSManager(ca_data=root_certificates, **kwargs(scope))
    fetch = AsyncMock(return_value={**PUBLISHED, **change})
    monkeypatch.setattr(manager._us_client, "get_entry", fetch)
    try:
        with pytest.raises(SourceAccessDeniedError):
            await manager.get_migrated_entry("dataset")
        with pytest.raises(SourceAccessDeniedError):
            await manager.get_migrated_entry("unlisted_connection")
        fetch.assert_awaited_once()
    finally:
        await manager.close()
