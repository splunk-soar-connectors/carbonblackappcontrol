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
from ..consts import FILE_INSTANCE_ENDPOINT, LOCAL_STATE_UNAPPROVED, UNBLOCK_LOCAL_STATE_MAP
from ..helper import make_request, preserve_action_failure, response_rows, validate_integer


class UpdateFileinstanceParams(Params):
    instance_id: int = Param(description="File Instance Id", required=True, primary=True)
    local_state: str = Param(description="Local state to set", required=True, value_list=["unapproved", "approved"])


class UpdateFileinstanceOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black fileinstance id"], column_name="File Instance ID")
    filecatalogid: int | None = OutputField(alias="fileCatalogId", cef_types=["carbon black filecatalog id"], column_name="File Catalog ID")
    computerid: int | None = OutputField(alias="computerId", cef_types=["carbon black computer id"], column_name="Computer ID")
    filename: str | None = OutputField(alias="fileName", column_name="File Name")
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    certificateid: int | None = OutputField(alias="certificateId", example_values=[153])
    datecreated: str | None = OutputField(alias="dateCreated", example_values=["2016-06-24T22:04:17Z"])
    detachedcertificateid: str | None = OutputField(alias="detachedCertificateId")
    detachedpublisherid: str | None = OutputField(alias="detachedPublisherId")
    detailedlocalstate: int | None = OutputField(alias="detailedLocalState", example_values=[4])
    executed: bool | None = OutputField(example_values=[True, False])
    fileinstancegroupid: int | None = OutputField(alias="fileInstanceGroupId", example_values=[31])
    initialized: bool | None = OutputField(example_values=[True, False])
    localstate: int | None = OutputField(alias="localState")
    pathname: str | None = OutputField(alias="pathName")
    policyid: int | None = OutputField(alias="policyId", example_values=[5])
    toplevel: bool | None = OutputField(alias="topLevel", example_values=[True, False])
    unifiedsource: str | None = OutputField(alias="unifiedSource")


@app.action(
    name="update file instance",
    identifier="update_fileinstance",
    description="Change local file instance state",
    verbose="This action requires the following permission:<ul><li>View files</li><li>Change local state</li></ul><p>Note that changed local state might not be reflected in the object immediately, but only after agent reports new state.</p>",
    action_type="generic",
    read_only=False,
    params_class=UpdateFileinstanceParams,
    output_class=UpdateFileinstanceOutput,
    render_as="table",
)
@preserve_action_failure()
def update_fileinstance(params: UpdateFileinstanceParams, soar: SOARClient, asset: Asset) -> list[UpdateFileinstanceOutput]:
    """Change local file instance state"""
    instance_id = validate_integer(params.instance_id, "FileInstance ID")
    if params.local_state not in UNBLOCK_LOCAL_STATE_MAP:
        raise ActionFailure("Invalid local state provided")
    endpoint = f"{FILE_INSTANCE_ENDPOINT}/{instance_id}"
    instances = response_rows(make_request(asset, endpoint))
    if not instances or not instances[0]:
        raise ActionFailure("No matching instance for the ID was found")
    if len(instances) > 1:
        raise ActionFailure("More than one file instance matched for the ID")
    instance = instances[0]
    state = UNBLOCK_LOCAL_STATE_MAP[params.local_state]
    if str(instance.get("localState", LOCAL_STATE_UNAPPROVED)) != state:
        instance["localState"] = state
        response = make_request(asset, endpoint, method="PUT", data=instance)
        records = response_rows(response)
        message = "Local state of file instance updated successfully"
    else:
        message = "Local state of file instance same as required"
        records = [instance]

    soar.set_message(message)
    return [UpdateFileinstanceOutput(**{**record, "sdk_status_column": "success"}) for record in records]
