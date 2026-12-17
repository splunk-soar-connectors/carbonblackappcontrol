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
from ..consts import ADDED_BY_PHANTOM, FILE_RULE_ENDPOINT, FILE_STATE_BANNED, UNBLOCK_STATE_MAP
from ..helper import get_rules_for_hash, make_request, preserve_action_failure, response_rows
from ..views import hash_view


class UnblockHashParams(Params):
    hash: str = Param(description="File Hash to unblock", required=True, primary=True, cef_types=["hash", "sha256", "sha1", "md5"])
    file_state: str = Param(description="File state to set", required=False, default="unapproved", value_list=["unapproved", "approved"])


class UnblockHashOutput(PermissiveActionOutput):
    clversion: int | None = OutputField(alias="clVersion")
    createdby: str | None = OutputField(alias="createdBy")
    createdbyuserid: int | None = OutputField(alias="createdByUserId")
    datecreated: str | None = OutputField(alias="dateCreated")
    datemodified: str | None = OutputField(alias="dateModified")
    description: str | None = None
    filecatalogid: int | None = OutputField(alias="fileCatalogId")
    filename: str | None = OutputField(alias="fileName")
    fileruletype: str | None = OutputField(alias="fileRuleType", example_values=["Unapproved"])
    filestate: int | None = OutputField(alias="fileState")
    forceinstaller: bool | None = OutputField(alias="forceInstaller")
    forcenotinstaller: bool | None = OutputField(alias="forceNotInstaller")
    hash: str | None = None
    id: int | None = None
    idunique: str | None = OutputField(alias="idUnique", example_values=["502b2e2d-570f-4917-acc8-8f7083edfe66"])
    lazyapproval: bool | None = OutputField(alias="lazyApproval", example_values=[True, False])
    modifiedby: str | None = OutputField(alias="modifiedBy")
    modifiedbyuserid: int | None = OutputField(alias="modifiedByUserId")
    name: str | None = None
    origidunique: str | None = OutputField(alias="origIdUnique")
    platformflags: int | None = OutputField(alias="platformFlags", example_values=[0])
    policyids: str | None = OutputField(alias="policyIds")
    reportonly: bool | None = OutputField(alias="reportOnly")
    reputationapprovalsenabled: bool | None = OutputField(alias="reputationApprovalsEnabled")
    sourceid: int | None = OutputField(alias="sourceId")
    sourcetype: int | None = OutputField(alias="sourceType")
    unifiedflag: str | None = OutputField(alias="unifiedFlag")
    unifiedsource: str | None = OutputField(alias="unifiedSource")
    version: int | None = OutputField(example_values=[184467])
    visible: bool | None = OutputField(example_values=[True, False])
    view_hash: str | None = None
    view_message: str | None = None


@app.action(
    name="unblock hash",
    identifier="_unblock_hash",
    description="Unblocks a particular hash",
    verbose="This action requires the following permissions: <ul><li>View files</li><li>Manage files</li></ul>Sets the global state of the hash to either <b>approved</b> or <b>unapproved</b> by updating the file rule. If the action does not find a rule for the hash, it will return an error. If the hash rule found by the action does not contain a description containing the connector's legacy ownership marker, it will return an error status without changing the state of the rule. The marker is shared by installations of this connector.",
    action_type="correct",
    read_only=False,
    params_class=UnblockHashParams,
    output_class=UnblockHashOutput,
    view_handler=hash_view,
)
@preserve_action_failure(show_hash=True)
def unblock_hash(params: UnblockHashParams, soar: SOARClient, asset: Asset) -> list[UnblockHashOutput]:
    """Unblocks a particular hash"""
    file_hash = params.hash
    rules, catalog = get_rules_for_hash(asset, file_hash)
    if not rules:
        raise ActionFailure("No matching rules for the hash were found.")
    if len(rules) > 1:
        raise ActionFailure("More than one rule matched for the hash. This is treated as an Error.")
    rule = dict(rules[0])
    description = rule.get("description")
    if not description:
        raise ActionFailure("Did not find a rule with Phantom tagged description to unblock")
    if ADDED_BY_PHANTOM.lower() not in description.lower():
        raise ActionFailure("The rule for the given hash was not created by Phantom, cannot unblock the hash.")
    file_state = rule.get("fileState", FILE_STATE_BANNED)
    try:
        unblock_state = UNBLOCK_STATE_MAP[params.file_state]
    except KeyError as exc:
        raise ActionFailure("Invalid file state provided") from exc
    if str(file_state) == unblock_state:
        records = [rule]
        message = "State of file same as required"
    else:
        if catalog and rule.get("fileCatalogId", 0) == 0:
            rule["fileCatalogId"] = catalog.get("id")
        rule.setdefault("fileCatalogId", 0)
        rule.update({"hash": file_hash, "policyIds": 0, "description": description, "fileState": unblock_state})
        response = make_request(asset, FILE_RULE_ENDPOINT, method="POST", data=rule)
        records = response_rows(response)
        message = "Updated rule successfully"

    soar.set_message(message)
    return [UnblockHashOutput(**{**record, "view_hash": file_hash, "view_message": message}) for record in (records or [{}])]
