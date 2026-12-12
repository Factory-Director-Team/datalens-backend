# dl_auth_native

## Project mode

The default configuration continues to use the native DataLens user and the
`common` tenant. Set `MULTITENANCY_ENABLED=true` on both the control and data API
only for a deployment with a project-aware gateway, UI and United Storage.
Keep the APIs on a private network. Use `AUTH__TYPE=NATIVE`,
`AUTH__JWT_ALGORITHM=PS256` and the gateway verification key in `AUTH__JWT_KEY`.
Data API requires `CACHES_ON=0`, `MUTATIONS_CACHES_ON=0`, `RQE_CACHES_ON=0`,
`RQE_FORCE_OFF=1` and disabled cache invalidation.

The gateway signs a short-lived personal access token with `type=user`, a
13-character DataLens user ID in `userId`, `sessionId`, `exp`, exactly one
effective project role in `roles`, and the following `project` claim.

| Mode | Project fields | Access |
| --- | --- | --- |
| `direct` | `id`, `mode` | `datalens.viewer`, `datalens.editor` or `datalens.admin` for the selected project |
| `embed` | `id`, `mode`, `workbookId`, `entryIds` | `datalens.viewer` for one published report and its explicit dependencies |

The gateway must resolve project membership and recheck the application
session and data profile for each request. Preserve the verified bearer
token through UI, control API, data API and US. Project mode rejects service
credentials on user routes. A data request is bound to the signed project and
an embedded request is additionally bound to a single workbook and up to 64
encoded IDs including all datasets and connections. No tenant is chosen from a
browser header. An empty or invalid project claim fails authentication.

Use published datasets for embedded reports. Read-only requests support dataset
fields, results, pivots, distinct values, ranges and result preflight. Direct SQL,
preview, alternate revisions and replacement data sources are disabled for
viewers. Data export is disabled in this mode. Analysts build on provisioned
connections. Only administrators can provision connection credentials through
the control API.

Each connection must use a read-only database role restricted to the approved
views. A project grant selects objects and cannot substitute for row-level
data permissions. Keep different data profiles in separate projects if the
underlying datasets and credentials cannot be shared with every editor.
