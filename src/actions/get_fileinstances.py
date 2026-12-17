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
from soar_sdk.params import Param, Params

from ..app import Asset, app
from ..consts import FILE_INSTANCE_ENDPOINT
from ..helper import make_request, preserve_action_failure, response_rows, validate_integer


class GetFileinstancesParams(Params):
    filecatalog_id: int = Param(
        description="Id of fileCatalog associated with this file instance",
        required=True,
        primary=True,
        cef_types=["carbon black filecatalog id"],
    )
    computer_id: int = Param(
        description="Id of computer associated with this file instance", required=True, primary=True, cef_types=["carbon black computer id"]
    )


class GetFileinstancesOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black fileinstance id"], column_name="File Instance ID")
    filecatalogid: int | None = OutputField(alias="fileCatalogId", cef_types=["carbon black filecatalog id"], column_name="File Catalog ID")
    computerid: int | None = OutputField(alias="computerId", cef_types=["carbon black computer id"], column_name="Computer ID")
    filename: str | None = OutputField(alias="fileName", column_name="File Name")
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    certificateid: int | None = OutputField(alias="certificateId")
    datecreated: str | None = OutputField(alias="dateCreated", example_values=["2017-04-11T20:28:45Z"])
    detachedcertificateid: str | None = OutputField(alias="detachedCertificateId")
    detachedpublisherid: str | None = OutputField(alias="detachedPublisherId")
    detailedlocalstate: int | None = OutputField(alias="detailedLocalState", example_values=[14])
    executed: bool | None = OutputField(example_values=[True, False])
    fileinstancegroupid: int | None = OutputField(alias="fileInstanceGroupId", example_values=[433])
    initialized: bool | None = OutputField(example_values=[True, False])
    localstate: int | None = OutputField(alias="localState")
    pathname: str | None = OutputField(alias="pathName")
    policyid: int | None = OutputField(alias="policyId", example_values=[1])
    toplevel: bool | None = OutputField(alias="topLevel", example_values=[True, False])
    unifiedsource: str | None = OutputField(alias="unifiedSource")


@app.action(
    name="get file instances",
    identifier="get_fileinstances",
    description="Searches for file instances",
    verbose="This action requires the following permission: <ul><li>View files</li></ul>",
    action_type="generic",
    read_only=True,
    params_class=GetFileinstancesParams,
    output_class=GetFileinstancesOutput,
    render_as="table",
)
@preserve_action_failure()
def get_fileinstances(params: GetFileinstancesParams, soar: SOARClient, asset: Asset) -> list[GetFileinstancesOutput]:
    """Searches for file instances"""
    catalog_id = validate_integer(params.filecatalog_id, "FileCatalog ID")
    computer_id = validate_integer(params.computer_id, "Computer ID")
    response = make_request(
        asset,
        FILE_INSTANCE_ENDPOINT,
        params={"q": [f"computerId:{computer_id}", f"fileCatalogId:{catalog_id}"]},
    )
    records = response_rows(response, allow_object=False)
    soar.set_message("Fetched file instance successfully")
    return [GetFileinstancesOutput(**{**record, "sdk_status_column": "success"}) for record in records]
