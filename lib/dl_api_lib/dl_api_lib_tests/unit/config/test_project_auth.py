from unittest.mock import Mock

from aiohttp import web
import pytest

from dl_api_commons.base_models import (
    ProjectTenant,
    TenantCommon,
)
from dl_api_lib.app.data_api.resources.dataset.base import DatasetDataBaseView
from dl_api_lib.app_settings import (
    AppSettingsOS,
    ControlApiAppSettingsOS,
    DataApiAppSettingsOS,
)
from dl_api_lib.common_models.data_export import DataExportConnInfo
from dl_api_lib.request_model.data import (
    AddUpdateSourceAction,
    DataRequestModel,
    FieldAction,
    PreviewDataRequestModel,
)


@pytest.mark.parametrize("settings", [ControlApiAppSettingsOS, DataApiAppSettingsOS])
def test_require_native_project_auth(settings: type[AppSettingsOS], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MULTITENANCY_ENABLED", raising=False)
    assert not settings().MULTITENANCY_ENABLED
    monkeypatch.setenv("MULTITENANCY_ENABLED", "true")
    monkeypatch.setenv("AUTH__TYPE", "NONE")
    with pytest.raises(ValueError, match="native authentication"):
        settings()
    monkeypatch.setenv("AUTH__TYPE", "NATIVE")
    monkeypatch.setenv("AUTH__JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("AUTH__JWT_KEY", "synthetic")
    with pytest.raises(ValueError, match="native authentication"):
        settings()
    monkeypatch.setenv("AUTH__JWT_ALGORITHM", "PS256")
    assert settings().MULTITENANCY_ENABLED


def test_viewer_rejects_source_changes_but_supports_chart_fields() -> None:
    view = Mock(spec=DatasetDataBaseView)
    view.dl_request.rci.tenant = ProjectTenant(project_id="hr", role="datalens.viewer")
    view._updates_only_fields = DatasetDataBaseView._updates_only_fields
    DatasetDataBaseView._check_project_updates(view, DataRequestModel(updates=[Mock(spec=FieldAction)]))
    with pytest.raises(web.HTTPForbidden):
        DatasetDataBaseView._check_project_updates(view, DataRequestModel(updates=[Mock(spec=AddUpdateSourceAction)]))
    with pytest.raises(web.HTTPForbidden):
        DatasetDataBaseView._check_project_updates(view, PreviewDataRequestModel(dataset={"sources": []}))


@pytest.mark.parametrize("project", [True, False])
def test_export_flags_for_old_and_new_chart_clients(project: bool) -> None:
    tenant = ProjectTenant(project_id="hr", role="datalens.viewer") if project else TenantCommon()
    view = Mock(spec=DatasetDataBaseView)
    view.dl_request.rci.tenant = tenant
    view.allow_notifications = False
    view.dataset = Mock(data_export_forbidden=True)
    view.get_data_export_info_for_connection.return_value = DataExportConnInfo(enabled_in_conn=True)
    view.get_data_export_info.return_value = DatasetDataBaseView.get_data_export_info(view)
    stream = Mock()
    stream.rows = []
    stream.legend_item_ids = []
    stream.legend.items = []
    stream.meta.blocks = [Mock(block_id=0, debug_query=None)]
    v1 = DatasetDataBaseView._make_response_v1(view, DataRequestModel(), stream)
    v2 = DatasetDataBaseView._make_response_v2(view, stream)
    for response, legacy in ((v1, v1["result"]), (v2, v2)):
        assert response["data_export"]["basic"]["allowed"] is False
        # The legacy installation intentionally retains its connection-only flag.
        assert legacy["data_export_forbidden"] is project
