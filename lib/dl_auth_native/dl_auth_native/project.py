"""Access envelope for a single, gateway-selected project in native authentication."""

from collections.abc import Mapping
import re
from typing import (
    Annotated,
    Literal,
    Self,
)

import pydantic

from dl_api_commons.base_models import ProjectTenant
from dl_constants import DLHeadersCommon

EntryId = Annotated[str, pydantic.Field(pattern=r"^[a-z0-9]{13}$")]


class ProjectClaim(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(extra="forbid", strict=True)
    id: str = pydantic.Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")
    mode: Literal["direct", "embed"]
    workbook_id: EntryId | None = pydantic.Field(default=None, alias="workbookId")
    entry_ids: list[EntryId] | None = pydantic.Field(default=None, alias="entryIds", max_length=64)


class ProjectGrant(pydantic.BaseModel):
    """Validated *after* verifying the gateway signature. Never constructed from request headers."""

    model_config = pydantic.ConfigDict(strict=True)
    type: Literal["user"]
    user_id: EntryId = pydantic.Field(alias="userId")
    session_id: str = pydantic.Field(alias="sessionId", pattern=r"^\S+$", repr=False)
    roles: list[Literal["datalens.viewer", "datalens.editor", "datalens.admin"]] = pydantic.Field(
        min_length=1, max_length=1
    )
    project: ProjectClaim

    @pydantic.model_validator(mode="after")
    def check_scope(self) -> Self:
        if self.project.id == "common":
            raise ValueError("The legacy project is reserved")
        if self.project.mode == "embed":
            if (
                self.roles != ["datalens.viewer"]
                or not self.project.workbook_id
                or not self.project.entry_ids
                or len(self.project.entry_ids) != len(set(self.project.entry_ids))
            ):
                raise ValueError("Embedded access requires a viewer publication")
        elif self.project.workbook_id is not None or self.project.entry_ids is not None:
            raise ValueError("Direct grants cannot carry a publication")
        return self

    def tenant(self) -> ProjectTenant:
        return ProjectTenant(
            project_id=self.project.id,
            role=self.roles[0],
            workbook_id=self.project.workbook_id,
            entry_ids=frozenset(self.project.entry_ids or ()),
        )


# The user JWT is the only credential allowed on the path from the UI to US.
_PRIVILEGED_HEADERS = (
    DLHeadersCommon.SUDO,
    DLHeadersCommon.ALLOW_SUPERUSER,
    DLHeadersCommon.US_MASTER_TOKEN,
    DLHeadersCommon.US_DYNAMIC_MASTER_TOKEN,
    DLHeadersCommon.US_PUBLIC_TOKEN,
    DLHeadersCommon.PUBLIC_API_KEY,
    DLHeadersCommon.EMBED_TOKEN,
    DLHeadersCommon.AUDIT_MODE,
)


def valid_project_headers(tenant: ProjectTenant, headers: Mapping[str, str]) -> bool:
    # Both Flask and aiohttp supply case-insensitive header mappings.
    if any(key.value in headers for key in _PRIVILEGED_HEADERS):
        return False
    if headers.get(DLHeadersCommon.TENANT_ID.value, tenant.project_id) != tenant.project_id:
        return False
    workbook_id = headers.get(DLHeadersCommon.WORKBOOK_ID.value)
    return tenant.workbook_id is None or workbook_id is None or workbook_id == tenant.workbook_id


# Legacy data/v1 URLs contain "versions/draft" even when reading the published entry.
# Reject preview, SQL, arbitrary connection requests and revision overrides for read-only access.
_DATA_ROUTE = re.compile(
    r"/api/(?:data/)?v(?:1|1\.5|2)/datasets/([a-zA-Z0-9_-]+)/(?:versions/draft/)?"
    r"(result|result-preflight|pivot|values/distinct|values/range|fields)"
)
_FIELDS_ROUTE = re.compile(r"/api/v1/datasets/([a-zA-Z0-9_-]+)/fields/?")


def allow_data_request(tenant: ProjectTenant, method: str, path: str, query: Mapping[str, str]) -> bool:
    if not tenant.read_only:
        return True
    match = _DATA_ROUTE.fullmatch(path)
    return (
        match is not None
        and tenant.allows_entry(match[1])
        and method == ("GET" if match[2] == "fields" else "POST")
        and "rev_id" not in query
    )


def allow_control_request(tenant: ProjectTenant, method: str, path: str, query: Mapping[str, str]) -> bool:
    if tenant.read_only:
        if method != "GET" or "rev_id" in query:
            return False
        match = _FIELDS_ROUTE.fullmatch(path)
        if tenant.workbook_id is not None:
            return match is not None and tenant.allows_entry(match[1])
        return path.startswith(("/api/v1/datasets/", "/api/v1/info/"))

    # Analysts may design datasets using existing, project-scoped connections.
    # Only the administrator provisions or tests credentials and endpoints.
    if tenant.role == "datalens.editor" and path.startswith("/api/v1/connections"):
        return method == "GET" or (
            method == "POST"
            and re.fullmatch(r"/api/v1/connections/[a-zA-Z0-9_-]+/info/source/schema/?", path) is not None
        )
    return True
