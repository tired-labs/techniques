# Data from Information Repositories (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR0000 |
| External IDs | [T1213] |
| Tactics | Collection |
| Platforms | ServiceNow |
| Contributors | Jordan Anderson (@keepwatch) |

### Scope Statement

This report covers the collection of structured table records and unstructured
file attachments from a ServiceNow instance through ServiceNow's native APIs,
legacy URL processors, Service Portal endpoints, SOAP web services, reporting
tables, and server-side scripting interfaces. Obtaining valid credentials or
hijacked browser session cookies, escalating privileges within ServiceNow,
extracting data from a MID Server host operating system, and transferring
collected data to external infrastructure outside ServiceNow are out of scope.

Empirical telemetry observations in this report were validated against a
ServiceNow Brazil release instance under default instance logging settings.

## Technique Overview

ServiceNow is a sprawling, deeply integrated [Trusted Service Infrastructure
(TSI)][tsi-ref] platform used by [approximately 85% of Fortune 500
companies][snow-about] to run core workflows across IT service management,
knowledge bases, human-resources case management, configuration management
databases (CMDB), security incident response, and custom enterprise apps. Its
breadth and administrative complexity concentrate vast institutional knowledge
inside a single SaaS control plane.

Adversaries target ServiceNow instances to steal and exfiltrate sensitive
enterprise data, often as a high-value objective that requires no endpoint or
workstation compromise—only a stolen browser session cookie, compromised
credentials, an API key, or a misconfigured public Service Portal widget. As
documented in ServiceNow architecture guides and red team research such as
[MDSec's ServiceNow study][mdsec-snow], adversaries querying ServiceNow tables
and attachments can harvest internal runbooks, network and architecture
diagrams, troubleshooting credentials pasted into tickets and work notes,
incident post-mortems, CMDB infrastructure inventories, employee PII and HR
case files, and uploaded policy or onboarding documents.

Because ServiceNow exposes these repositories through multiple distinct
interfaces—REST APIs, GraphQL, legacy URL export processors, Service Portal
widgets, Direct SOAP web services, reporting tables, and server-side
scripts—adversaries can traverse different authentication gates,
access-control layers, and logging pipelines, producing materially different
telemetry footprints across ServiceNow's native log tables. Because these same
interfaces serve routine business, portal, and integration workflows across the
platform, individual unauthorized read and download transactions are often
structurally indistinguishable from normal operational access.

## Technical Background

### Repository Data Architecture

ServiceNow stores enterprise data inside a relational database exposed through
tables identified by unique 32-character `sys_id` values:

- **Structured tables**: Knowledge articles (`kb_knowledge`), IT and security
  tickets (`incident`, `task`, `sc_req_item`, `sn_si_incident`), HR cases
  (`sn_hr_core_case`), user directories (`sys_user`), CMDB records (`cmdb_ci`),
  and platform properties (`sys_properties`).
- **Unstructured file attachments**: Uploaded files are split across two
  tables. `sys_attachment` stores file metadata (`file_name`, `content_type`,
  `size_bytes`, `table_name`, `table_sys_id`), while `sys_attachment_doc`
  stores the binary file contents as sequential 4 KB Base64-encoded chunks
  (`sys_attachment`, `position`, `data`).

### Authentication and Access Control Boundaries

ServiceNow enforces separate authorization layers depending on the interface
invoked:

- **Table and Field Access Control Lists (`sys_security_acl`)**: Evaluated for
  UI requests, REST Table API, Batch API, GraphQL, URL processors, and Direct
  SOAP web services. Server-side scripts using `GlideRecord` bypass ACL
  evaluation, whereas `GlideRecordSecure` enforces it.
- **REST API Access Policies (`sys_api_access_policy`)**: Govern `/api/*`
  REST endpoints and bind Inbound Authentication Profiles. Token-based
  authentication (`x-sn-apikey`) cannot be attached to the Global REST API
  Policy; it must be bound per API using unversioned `api_path` values (for
  example, `now/table`, `now/batch`, `now/graphql`, `now/attachment`,
  `now/sp`). Legacy `*.do` processors and Direct SOAP endpoints reject
  `x-sn-apikey` and instead authenticate via browser session cookies, Basic
  Authentication, or WS-Security.
- **Service Portal widget visibility**: Widgets in `sp_widget` carry a `public`
  flag. Widgets marked `public=true` (such as `widget-simple-list`) accept
  unauthenticated requests as `guest` unless restricted by server-script logic
  or ACLs.

### Native Telemetry Surfaces

ServiceNow exposes several native tables relevant to data collection activity:

- **`syslog_transaction`**: Records inbound HTTP transactions (`url`,
  `sys_created_by`, `remote_ip`, `type`, `output_length`, `response_time`,
  `session`). Distinct execution surfaces emit distinct `type` values (`rest`,
  `batch_rest`, `json`, `export`, `soap`, `form`, `other`). JSON and XML
  request bodies are not recorded. Query strings are stripped from `url` for
  tables listed in the default `glide.parameter.dump.table_denylist` property
  (approximately 140 sensitive tables including `kb_knowledge`,
  `sys_attachment`, `sys_attachment_doc`, `sys_user`, `discovery_credentials`,
  and `sn_hr_core_*`), whereas non-denylisted tables (verified with `incident`)
  retain full query strings. Legacy `/sys_attachment.do` downloads do not write
  `syslog_transaction` records.
- **`sysevent`**: Asynchronous platform event queue (`name`, `table`,
  `instance`, `parm1`, `parm2`, `user_name`). Records `attachment.read` for
  legacy `/sys_attachment.do` downloads, but does not emit `attachment.read`
  for REST Attachment API (`/api/now/attachment/{id}/file`) or direct
  `sys_attachment_doc` Table API reads under default configuration.
- **`kb_use` and `ts_query_kb`**: Knowledge Management view and Zing search
  logs. Direct Table API, Batch API, GraphQL, URL export processors, SOAP, and
  server-side `GlideRecord` scripts bypass both tables.
- **`sys_audit`**: Write-only field-level audit table. Stateless record reads
  and attachment downloads produce zero `sys_audit` entries; write-backed
  staging objects such as `sys_report` records generate `sys_audit` rows.
- **`syslog` and `sys_script_execution_history`**: Record privileged background
  script execution (`sys.scripts.do`), including the full submitted script body
  (`source=ScriptBackgroundCheck` in `syslog`, plus `script`, `result`, and
  `transaction` reference in `sys_script_execution_history`).

### Default vs. Opt-In Telemetry Behavior

ServiceNow also provides opt-in diagnostic properties and configuration
controls whose empirical behavior on Brazil differs sharply between database
tables (`syslog`, `syslog_transaction`, `sysevent`) and per-node JVM logs
(`localhost_log`):

- **`glide.parameter.dump.table_denylist`**: Governs whether inbound URL query
  strings and form-encoded `POST` parameters are redacted from
  `syslog_transaction.url` (`List of tables, comma separated, to be redacted
  when logging`). By default, roughly 140 sensitive tables (`kb_knowledge`,
  `sys_attachment_doc`, `sys_user`, `discovery_credentials`, `sn_hr_core_*`)
  are denylisted to prevent confidential form values and search predicates from
  appearing in plaintext logs, whereas non-denylisted tables (such as
  `incident`) retain full query strings (for example,
  `/api/now/table/incident?sysparm_query=active=true&sysparm_limit=1`). Because
  this mechanism operates as a whole-table switch rather than field-level
  redaction or hashing in a log-processing pipeline, it simultaneously strips
  non-sensitive structural metadata (`sysparm_fields`, `sysparm_limit`, target
  attachment `sys_id` values, and export format flags) from the highest-value
  repository tables.
- **`glide.processor.debug.SOAPProcessor` (`true`)**: When enabled, writes the
  complete incoming SOAP XML envelope—including the action (`getRecords`) and
  query filters—directly into the database `syslog` table
  (`source=SOAPProcessor`, `sys_created_by=<user>`). When absent or `false`
  (default), `syslog` records nothing for SOAP calls.
- **`glide.rest.debug`, `glide.graphql.debug`, and `glide.sp.debug` (`true`)**:
  Empirical testing with all three enabled simultaneously produced **zero**
  additional REST, Batch, GraphQL, Service Portal, or Attachment debug entries
  in database tables (`syslog`, `syslog_transaction`, `sysevent`). These flags
  write verbose traces only to per-node JVM application logs (`localhost_log`),
  which are not queryable via standard database tables and require Application
  Node Log access or Log Export Service (LES) streaming alongside significant
  performance overhead.

### DDM Color Legend

All Detection Data Models in this report follow a consistent color convention:

- **Blue border, yellow fill**: Primary observable operation recorded in native
  ServiceNow telemetry.
- **Blue border, white fill**: Secondary observable authentication, policy, or
  auxiliary operation.
- **Grey border, grey fill**: Essential operation with a confirmed native
  observability gap under default configuration.
- **Black border, white fill**: Final collection outcome.

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR0000.SNOW.A | REST Table API Collection | Collection |
| TRR0000.SNOW.B | REST Batch API Encapsulated Collection | Collection |
| TRR0000.SNOW.C | GraphQL API Query Collection | Collection |
| TRR0000.SNOW.D | Direct URL Export Processor Collection | Collection |
| TRR0000.SNOW.E | Service Portal Page and Widget Collection | Collection |
| TRR0000.SNOW.F | Attachment REST API Download | Collection |
| TRR0000.SNOW.G | Legacy UI Attachment Processor Download | Collection |
| TRR0000.SNOW.H | Direct SOAP Web Service Collection | Collection |
| TRR0000.SNOW.I | Report Definition Staging and Extraction | Collection |
| TRR0000.SNOW.J | Server-Side Scripted Table Extraction | Collection |

### Procedure A: REST Table API Collection (`TRR0000.SNOW.A`)

An adversary with valid REST credentials (`x-sn-apikey`, OAuth token, Basic
Authentication, or session cookie) queries structured repository tables via
`GET /api/now/table/{table}` using pagination and filter parameters
(`sysparm_query`, `sysparm_fields`, `sysparm_limit`, `sysparm_offset`). Any
client tool (`curl`, Python, PowerShell, or custom scripts) calling this
endpoint follows the same procedure. Domain-specific REST read endpoints such
as `/api/now/v1/knowledge/search/facets` traverse the same `rest` transaction
logging path with zero `kb_use` or `ts_query_kb` entries.

This procedure also encompasses direct attachment extraction via
`GET /api/now/table/sys_attachment_doc`. In validation on ServiceNow Brazil, an
account holding standard `itil` privileges successfully queried Base64-encoded
4 KB file chunks directly from `sys_attachment_doc` via the Table API,
reconstructing attachment binaries without calling `/api/now/attachment` or
`/sys_attachment.do` and without triggering `sysevent` (`attachment.read`).

Empirical validation confirmed that `syslog_transaction` logs `type=rest`,
`sys_created_by`, `remote_ip`, `output_length`, and
`url=/api/now/table/{table}`. Query-parameter visibility depends on
`glide.parameter.dump.table_denylist`: tables on the default denylist
(`kb_knowledge`, `sys_attachment_doc`, `sys_user`, `sn_hr_core_*`) strip
`sysparm_query`, `sysparm_fields`, and target attachment `sys_id` values from
`url`, whereas non-denylisted tables (verified with `incident`) preserve the
full query string. Enabling `glide.rest.debug` does not write REST payloads or
stripped query strings to database tables (`syslog` or `syslog_transaction`);
neither `kb_use`, `sysevent`, nor `sys_audit` records entries for these reads.

#### Detection Data Model

![DDM for TRR0000.SNOW.A](ddms/trr0000_snow_a.png)

The DDM highlights `syslog_transaction` (`type=rest`,
`url=/api/now/table/{table}`) as the sole native observable chokepoint, while
marking ACL evaluation, stripped query parameters, and response payload
delivery as native observability gaps. Source JSON:
[`trr0000_snow_a.json`][ddm-a].

### Procedure B: REST Batch API Encapsulated Collection (`TRR0000.SNOW.B`)

An adversary submits a `POST /api/now/v1/batch` request containing a JSON
`rest_requests` array that wraps one or more `GET /api/now/table/{table}` (or
other REST) sub-requests inside the request body. When authorized against both
the Batch API policy (`api_path=now/batch`) and the inner REST API policy, the
platform executes each sub-request internally and returns all responses inside
`serviced_requests[]`.

Empirical testing proved that this execution path diverges sharply from
Procedure A in telemetry: ServiceNow writes a single outer
`syslog_transaction` row with a distinct transaction type (`type=batch_rest`),
`url=/api/now/v1/batch?`, and combined `output_length`. Zero child
`syslog_transaction` records are emitted for the encapsulated
`/api/now/table/{table}` queries, concealing the target table names from
transaction URL logs. Re-testing with `glide.rest.debug=true` produced no
additional `syslog` or `syslog_transaction` rows; inner batch sub-requests
remain invisible in database tables and require application node-log streaming
(LES) or an external TLS-inspecting proxy to observe.

#### Detection Data Model

![DDM for TRR0000.SNOW.B](ddms/trr0000_snow_b.png)

The DDM shows `syslog_transaction` capturing only the outer `batch_rest`
dispatch envelope (`/api/now/v1/batch?`), with the inner table sub-requests
forming an unlogged execution gap. Source JSON:
[`trr0000_snow_b.json`][ddm-b].

### Procedure C: GraphQL API Query Collection (`TRR0000.SNOW.C`)

An adversary with access to ServiceNow's GraphQL endpoint submits a
`POST /api/now/graphql` request carrying a GraphQL query (such as a
`GlideRecord_Query` selection targeting `kb_knowledge` or another permitted
table) inside the JSON request body. In testing on ServiceNow Brazil, an
`itil`-role account retrieved live `kb_knowledge` fields via
`GlideRecord_Query` using an API key bound to `now/graphql`.

ServiceNow records only a generic `syslog_transaction` entry (`type=rest`,
`url=/api/now/graphql?`, `output_length`). Neither the GraphQL query string,
the queried table name, nor the requested field names appear in
`syslog_transaction`, `kb_use`, or `syslog`. Re-testing with both
`glide.graphql.debug=true` and `glide.rest.debug=true` yielded zero additional
GraphQL records in database tables; GraphQL debug output is confined to
per-node JVM logs (`localhost_log`).

#### Detection Data Model

![DDM for TRR0000.SNOW.C](ddms/trr0000_snow_c.png)

The DDM captures the `/api/now/graphql?` transaction node as the only native
observable operation, while GraphQL query resolution and target table identity
remain unlogged. Source JSON: [`trr0000_snow_c.json`][ddm-c].

### Procedure D: Direct URL Export Processor Collection (`TRR0000.SNOW.D`)

An adversary holding an authenticated UI session cookie (or Basic
Authentication where permitted) invokes ServiceNow's legacy list export URL
processors directly via `GET /{table}_list.do?JSONv2`, `?CSV`, `?XML`,
`?EXCEL`, or `?PDF` with optional `sysparm_query` and `sysparm_record_count`
parameters. Because these endpoints are handled by legacy UI servlets rather
than the `/api/*` REST router, they reject `x-sn-apikey` and bypass REST API
Access Policies.

Empirical validation across `?JSONv2`, `?CSV`, and `?XML` confirmed that all
three variants strip query parameters in `syslog_transaction.url`, logging only
`/{table}_list.do`, and produce zero entries in `sys_export_set_log`, `kb_use`,
and `sys_audit`. Within `syslog_transaction`, `?JSONv2` emits `type=json`
whereas `?CSV` and `?XML` emit `type=export`.

#### Detection Data Model

![DDM for TRR0000.SNOW.D](ddms/trr0000_snow_d.png)

The DDM illustrates the legacy URL processor chokepoint in `syslog_transaction`
(`type=json` or `type=export`, `url=/{table}_list.do`) and notes the absence of
`sys_export_set_log` and query-parameter telemetry. Source JSON:
[`trr0000_snow_d.json`][ddm-d].

### Procedure E: Service Portal Page and Widget Collection (`TRR0000.SNOW.E`)

An adversary leverages ServiceNow's Service Portal REST endpoints
(`GET /api/now/sp/page?id=list&table={table}` or
`POST /api/now/sp/widget/{widget_sys_id}`) to execute server-side widget code
that queries repository tables and returns serialized JSON. As documented in
public `widget-simple-list` research, widgets marked `public=true` in
`sp_widget` accept unauthenticated `POST` requests as `guest`, and widgets
using `GlideRecord` rather than `GlideRecordSecure` bypass table ACLs.

Empirical testing on ServiceNow Brazil showed two notable telemetry differences
relative to Procedure A: `syslog_transaction` (`type=rest`) preserves the query
string in `url` (for example, `/api/now/sp/page?id=list&table=kb_knowledge` and
`/api/now/sp/widget/{sys_id}?t=kb_knowledge`), and calling portal page/widget
endpoints without a `portalId` generates `syslog` entries from
`com.glide.ui.ServletErrorListener`. Unauthenticated widget calls log with
`sys_created_by=guest`.

#### Detection Data Model

![DDM for TRR0000.SNOW.E](ddms/trr0000_snow_e.png)

The DDM shows `syslog_transaction` (with preserved query parameters) and
auxiliary `syslog` (`ServletErrorListener`) telemetry on the Service Portal
execution node, with internal widget script logic remaining opaque. Source
JSON: [`trr0000_snow_e.json`][ddm-e].

### Procedure F: Attachment REST API Download (`TRR0000.SNOW.F`)

An adversary enumerates attachment metadata in `sys_attachment` (or obtains an
attachment `sys_id`) and downloads the binary file via
`GET /api/now/attachment/{sys_id}/file` using REST authentication
(`x-sn-apikey`, OAuth, Basic, or cookie). ServiceNow enforces Read ACLs on
`sys_attachment`, `sys_attachment_doc`, and the parent record before streaming
the binary bytes.

Empirical testing on ServiceNow Brazil revealed a critical asymmetry with
Procedure G: downloading a 106,879-byte attachment through
`/api/now/attachment/{sys_id}/file` wrote one `syslog_transaction` record
(`type=rest`, `url=/api/now/attachment/{sys_id}/file?`, `output_length=106879`)
and **zero** `sysevent` (`attachment.read`) or `sys_audit` records.

#### Detection Data Model

![DDM for TRR0000.SNOW.F](ddms/trr0000_snow_f.png)

The DDM highlights `syslog_transaction` as the sole observable surface for REST
Attachment API downloads and explicitly documents the default absence of
`sysevent` (`attachment.read`). Source JSON: [`trr0000_snow_f.json`][ddm-f].

### Procedure G: Legacy UI Attachment Processor Download (`TRR0000.SNOW.G`)

An adversary holding an authenticated browser session cookie (or Basic
Authentication) downloads an attachment binary directly through the legacy UI
attachment processor via `GET /sys_attachment.do?sys_id={sys_id}`. As a legacy
`*.do` processor, this endpoint rejects `x-sn-apikey` and bypasses REST API
Access Policies.

Empirical testing against the exact same attachment used in Procedure F proved
that `/sys_attachment.do` produces the **exact inverse telemetry** of the REST
Attachment API: ServiceNow emits a rich `sysevent` record
(`name=attachment.read`, `table=sys_attachment`, `instance={sys_id}`,
`parm1={file_name}`, `parm2={parent_table}`, `user_name={user}`) while writing
**zero** rows to `syslog_transaction` and `sys_audit`.

#### Detection Data Model

![DDM for TRR0000.SNOW.G](ddms/trr0000_snow_g.png)

The DDM marks the `/sys_attachment.do` HTTP request itself as unlogged in
`syslog_transaction` and identifies `sysevent` (`name=attachment.read`) as the
primary observable operation. Source JSON: [`trr0000_snow_g.json`][ddm-g].

### Procedure H: Direct SOAP Web Service Collection (`TRR0000.SNOW.H`)

An adversary queries repository tables through ServiceNow's legacy Direct SOAP
Web Service servlet (`POST /{table}.do?SOAP`) using a `<getRecords>` XML
envelope and `SOAPAction` header. The same underlying SOAP interface also
powers the ServiceNow ODBC driver.

Empirical validation on ServiceNow Brazil confirmed that a hijacked browser
session cookie (`JSESSIONID`) for an account holding `soap_query` and table
read permissions authenticates `POST /{table}.do?SOAP` directly without Basic
Authentication or WS-Security, while `x-sn-apikey` is rejected. Under default
settings, `syslog_transaction` records a distinct transaction type
(`type=soap`) with `url=/{table}.do` (`?SOAP` stripped) and `output_length`,
while omitting the `SOAPAction` and XML filter predicates. When the opt-in
property `glide.processor.debug.SOAPProcessor=true` is enabled, ServiceNow
writes the complete incoming SOAP XML envelope directly to `syslog`
(`source=SOAPProcessor`, `sys_created_by=<user>`).

#### Detection Data Model

![DDM for TRR0000.SNOW.H](ddms/trr0000_snow_h.png)

The DDM captures the SOAP servlet dispatch in `syslog_transaction`
(`type=soap`, `url=/{table}.do`) and identifies the unlogged SOAP XML request
body as an observability gap. Source JSON: [`trr0000_snow_h.json`][ddm-h].

### Procedure I: Report Definition Staging and Extraction (`TRR0000.SNOW.I`)

An adversary with reporting or administrative privileges (`report_admin` or
`admin`) creates or modifies a persistent report definition in `sys_report`
(or an Export Set in `sys_export_set` / `sys_export_definition`) targeting a
sensitive table, then runs or schedules it to collect or deliver bulk records
via UI export, email attachment, or MID Server.

Unlike stateless read procedures (Procedures A through H), report staging
modifies audited platform metadata. Empirical testing confirmed that creating
and deleting a `sys_report` record via `POST` / `DELETE
/api/now/table/sys_report` writes field-level `sys_audit` rows
(`tablename=sys_report`, `fieldname=name`, and `DELETED` upon cleanup) in
addition to `syslog_transaction` (`type=rest`). On ServiceNow Brazil, report
and export execution tables are named `report_stats`,
`report_stats_executions`, and `sys_export_set_log`.

#### Detection Data Model

![DDM for TRR0000.SNOW.I](ddms/trr0000_snow_i.png)

The DDM highlights the write-backed `Create Report Definition` node emitting
both `syslog_transaction` and `sys_audit` (`tablename=sys_report`),
distinguishing this staged collection path from stateless reads. Source JSON:
[`trr0000_snow_i.json`][ddm-i].

### Procedure J: Server-Side Scripted Table Extraction (`TRR0000.SNOW.J`)

A privileged adversary (`admin` or delegated script-execution role) executes
server-side JavaScript using `GlideRecord` (or `GlideSysAttachment`) via
Background Scripts (`POST /sys.scripts.do`)—or via Fix Scripts
(`sys_script_fix`) and Scheduled Script Executions (`sysauto_script`)—to query
arbitrary tables directly in the Rhino/Java engine. Using `GlideRecord`
bypasses table ACLs and `kb_use` tracking completely.

Empirical validation of `sys.scripts.do` on ServiceNow Brazil disproved common
assumptions that background script source code goes unlogged by default.
Running a `GlideRecord('kb_knowledge')` query generated three rich native
telemetry records containing the **verbatim script body**:

1. `syslog_transaction`: `type=other` and `url=/sys.scripts.do?...` carrying
   `runscript=Run script`, a partially redacted `sysparm_ck`, and the full
   `script=` parameter body.
2. `syslog`: `source=ScriptBackgroundCheck` containing the executing username,
   application node, and full verbatim script body (plus `source=*** Script`
   for any `gs.info()` output).
3. `sys_script_execution_history`: records `executed_by`, `started`,
   `finished`, verbatim `script`, script `result`, and a foreign-key
   `transaction` reference linking directly to the `syslog_transaction` record.

#### Detection Data Model

![DDM for TRR0000.SNOW.J](ddms/trr0000_snow_j.png)

The DDM depicts both the `syslog_transaction` submission node (`type=other`)
and the server-side execution node emitting verbatim script telemetry to
`syslog` (`ScriptBackgroundCheck`) and `sys_script_execution_history`. Source
JSON: [`trr0000_snow_j.json`][ddm-j].

## Available Emulation Tests

| ID | Link |
| --- | --- |
| TRR0000.SNOW.A | [ART T1213][art-t1213] |
| TRR0000.SNOW.B | [ART T1213][art-t1213] |
| TRR0000.SNOW.C | [ART T1213][art-t1213] |
| TRR0000.SNOW.D | [ART T1213][art-t1213] |
| TRR0000.SNOW.E | [ART T1213][art-t1213] |
| TRR0000.SNOW.F | [ART T1213][art-t1213] |
| TRR0000.SNOW.G | [ART T1213][art-t1213] |
| TRR0000.SNOW.H | [ART T1213][art-t1213] |
| TRR0000.SNOW.I | [ART T1213][art-t1213] |
| TRR0000.SNOW.J | [ART T1213][art-t1213] |

## References

- [MITRE ATT&CK T1213: Data from Information Repositories][T1213]
- [Thriving Defense: Trusted Service Infrastructure (TSI)][tsi-ref]
- [Thriving Defense: Writing TRRs for TSI][tsi-trrs]
- [ServiceNow: About ServiceNow (Fortune 500 adoption)][snow-about]
- [MDSec: When it Snows it Pours - Anatomy of a ServiceNow Red Team][mdsec-snow]
- [ServiceNow Documentation: Table API][snow-table-api]
- [ServiceNow Documentation: Batch API][snow-batch-api]
- [ServiceNow Documentation: Attachment API][snow-attachment-api]
- [ServiceNow Documentation: GraphQL API][snow-graphql-api]
- [ServiceNow Documentation: Direct Web Services (SOAP)][snow-soap]
- [ServiceNow Documentation: URL Data Export][snow-export]
- [ServiceNow Documentation: REST API Access Policies][snow-api-policy]

[T1213]: https://attack.mitre.org/techniques/T1213/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[tsi-trrs]: https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI
[snow-about]: https://www.servicenow.com/company.html
[mdsec-snow]: https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/
[snow-table-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html
[snow-batch-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/batch-api.html
[snow-attachment-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_AttachmentAPI.html
[snow-graphql-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/graphql/concept/graphql-api.html
[snow-soap]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-soap/concept/c_DirectWebServices.html
[snow-export]: https://docs.servicenow.com/bundle/xanadu-platform-administration/page/administer/exporting-data/concept/c_ExportingData.html
[snow-api-policy]: https://docs.servicenow.com/bundle/xanadu-platform-security/page/integrate/inbound-rest/concept/rest-api-access-policies.html
[art-t1213]: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1213/T1213.yaml
[ddm-a]: ddms/trr0000_snow_a.json
[ddm-b]: ddms/trr0000_snow_b.json
[ddm-c]: ddms/trr0000_snow_c.json
[ddm-d]: ddms/trr0000_snow_d.json
[ddm-e]: ddms/trr0000_snow_e.json
[ddm-f]: ddms/trr0000_snow_f.json
[ddm-g]: ddms/trr0000_snow_g.json
[ddm-h]: ddms/trr0000_snow_h.json
[ddm-i]: ddms/trr0000_snow_i.json
[ddm-j]: ddms/trr0000_snow_j.json
