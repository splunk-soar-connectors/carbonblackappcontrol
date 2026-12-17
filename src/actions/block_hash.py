# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..app import Asset, app
from ..consts import ADDED_BY_PHANTOM, FILE_RULE_ENDPOINT, FILE_STATE_BANNED, FILE_STATE_UNAPPROVED
from ..helper import get_rules_for_hash, make_request, preserve_action_failure, response_rows
from ..views import hash_view


class BlockHashParams(Params):
    hash: str = Param(description="File Hash to block/ban", required=True, primary=True, cef_types=["hash", "sha256", "sha1", "md5"])
    comment: str | None = Param(description="Description to add to the block rule", required=False)


class BlockHashOutput(PermissiveActionOutput):
    clversion: int | None = OutputField(alias="clVersion")
    createdby: str | None = OutputField(alias="createdBy")
    createdbyuserid: int | None = OutputField(alias="createdByUserId")
    datecreated: str | None = OutputField(alias="dateCreated")
    datemodified: str | None = OutputField(alias="dateModified")
    description: str | None = None
    filecatalogid: int | None = OutputField(alias="fileCatalogId")
    filename: str | None = OutputField(alias="fileName")
    fileruletype: str | None = OutputField(alias="fileRuleType", example_values=["Ban"])
    filestate: int | None = OutputField(alias="fileState")
    forceinstaller: bool | None = OutputField(alias="forceInstaller")
    forcenotinstaller: bool | None = OutputField(alias="forceNotInstaller")
    hash: str | None = None
    id: int | None = None
    idunique: str | None = OutputField(alias="idUnique", example_values=["7bea0dcd-585e-413d-8559-4d4a2a4c3b3a"])
    lazyapproval: bool | None = OutputField(alias="lazyApproval", example_values=[True, False])
    modifiedby: str | None = OutputField(alias="modifiedBy")
    modifiedbyuserid: int | None = OutputField(alias="modifiedByUserId")
    name: str | None = None
    origidunique: str | None = OutputField(alias="origIdUnique")
    platformflags: int | None = OutputField(alias="platformFlags", example_values=[0])
    policyflags: str | None = OutputField(alias="policyFlags")
    policyids: str | None = OutputField(alias="policyIds")
    reportonly: bool | None = OutputField(alias="reportOnly")
    reputationapprovalsenabled: bool | None = OutputField(alias="reputationApprovalsEnabled")
    sourceid: int | None = OutputField(alias="sourceId")
    sourcetype: int | None = OutputField(alias="sourceType")
    unifiedflag: str | None = OutputField(alias="unifiedFlag")
    unifiedsource: str | None = OutputField(alias="unifiedSource")
    version: int | None = OutputField(example_values=[183563])
    visible: bool | None = OutputField(example_values=[True, False])
    view_hash: str | None = None
    view_message: str | None = None


@app.action(
    name="block hash",
    identifier="_block_hash",
    description="Ban the file hash",
    verbose="This action requires the following permissions: <ul><li>View files</li><li>Manage files</li></ul>Sets the global state of the file hash to <b>ban</b> by adding or updating a <i>file rule</i>. If a file is found in the catalog, the action will use the catalog id in the rule. The action appends the connector's legacy ownership marker to the rule description. If the action finds the current state of the file as <i>banned</i> it does not attempt to set the state, this also results in the description of the rule remaining unchanged.",
    action_type="contain",
    read_only=False,
    params_class=BlockHashParams,
    output_class=BlockHashOutput,
    view_handler=hash_view,
)
@preserve_action_failure(show_hash=True)
def block_hash(params: BlockHashParams, soar: SOARClient, asset: Asset) -> list[BlockHashOutput]:
    """Ban the file hash"""
    file_hash = params.hash
    rules, catalog = get_rules_for_hash(asset, file_hash)
    if len(rules) > 1:
        raise ActionFailure("More than one rule matched for the hash. This is treated as an Error.")
    rule = dict(rules[0]) if rules else {}
    if catalog and rule.get("fileCatalogId", 0) == 0:
        rule["fileCatalogId"] = catalog.get("id")
    if str(rule.get("fileState", FILE_STATE_UNAPPROVED)) == FILE_STATE_BANNED:
        records = [rule]
        message = "State of file same as required"
    else:
        rule["hash"] = file_hash
        rule.setdefault("fileCatalogId", 0)
        rule["policyIds"] = 0
        comment = params.comment
        rule["description"] = f"{comment} - {ADDED_BY_PHANTOM}" if comment else ADDED_BY_PHANTOM
        rule["fileState"] = FILE_STATE_BANNED
        response = make_request(asset, FILE_RULE_ENDPOINT, method="POST", data=rule)
        records = response_rows(response)
        message = "Created/Updated rule successfully"

    soar.set_message(message)
    return [BlockHashOutput(**{**record, "view_hash": file_hash, "view_message": message}) for record in (records or [{}])]
