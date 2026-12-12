from unittest.mock import Mock

from aiohttp import web
import pytest

from dl_api_commons.base_models import ProjectTenant
from dl_api_lib.app.data_api.resources.dataset.base import DatasetDataBaseView
from dl_api_lib.app_settings import (
    AppSettingsOS,
    ControlApiAppSettingsOS,
    DataApiAppSettingsOS,
)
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
