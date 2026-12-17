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
from ..consts import ANALYSIS_STATUS_DESCS, FILE_ANALYSIS_ENDPOINT
from ..helper import make_request, preserve_action_failure, response_rows, validate_integer


class AnalyzeFileParams(Params):
    file_id: int = Param(description="File ID", required=True, primary=True, cef_types=["carbon black file id"], column_name="File ID")
    computer_id: int = Param(
        description="Computer ID", required=True, primary=True, cef_types=["carbon black computer id"], column_name="Computer ID"
    )
    connector_id: int = Param(description="Connector ID", required=True, primary=True, default=1, cef_types=["carbon black connector id"])
    target_type: str = Param(
        description="Analysis Target", required=True, primary=True, default="win7x64-sp1", cef_types=["carbon black analysis target"]
    )
    priority: int = Param(description="Priority", required=False, default=0, value_list=[-2, -1, 0, 1, 2])


class AnalyzeFileOutput(PermissiveActionOutput):
    analysisresult: int | None = OutputField(alias="analysisResult", example_values=[0])
    analysisstatus: int | None = OutputField(alias="analysisStatus", example_values=[0])
    analysistarget: str | None = OutputField(alias="analysisTarget", example_values=["win7x64-sp1"])
    computerid: int | None = OutputField(alias="computerId", example_values=[1])
    connectorid: int | None = OutputField(alias="connectorId", example_values=[1])
    createdby: str | None = OutputField(alias="createdBy", example_values=["admin"])
    createdbyuserid: int | None = OutputField(alias="createdByUserId", example_values=[0])
    datecreated: str | None = OutputField(alias="dateCreated", example_values=["2021-08-10T07:16:35.177Z"])
    datemodified: str | None = OutputField(alias="dateModified", example_values=["2021-08-10T07:16:35.19Z"])
    filecatalogid: int | None = OutputField(alias="fileCatalogId", example_values=[91])
    filename: str | None = OutputField(alias="fileName", example_values=["4b1f58.rbf"])
    id: int | None = OutputField(example_values=[12])
    pathname: str | None = OutputField(alias="pathName", cef_types=["file path"], example_values=["c:\\config.msi"])
    priority: int | None = OutputField(example_values=[0])


class AnalyzeFileSummary(PermissiveActionOutput):
    analysis_status_desc: str | None = OutputField(example_values=["Scheduled"], column_name="Analysis Status")
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    analysis_status: int | None = OutputField(example_values=[0])


@app.action(
    identifier="analyze_file",
    description="Analyze a file on a computer",
    verbose="This action requires the following permissions: <ul><li>View files</li><li>Submit files for analysis</li></ul>",
    action_type="investigate",
    read_only=False,
    params_class=AnalyzeFileParams,
    output_class=AnalyzeFileOutput,
    summary_type=AnalyzeFileSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def analyze_file(params: AnalyzeFileParams, soar: SOARClient, asset: Asset) -> list[AnalyzeFileOutput]:
    """Analyze a file on a computer"""
    computer_id = validate_integer(params.computer_id, "Computer ID")
    file_id = validate_integer(params.file_id, "File ID")
    connector_id = validate_integer(params.connector_id, "Connector ID")
    response = make_request(
        asset,
        FILE_ANALYSIS_ENDPOINT,
        method="POST",
        data={
            "computerId": computer_id,
            "fileCatalogId": file_id,
            "connectorId": connector_id,
            "priority": params.priority,
            "analysisTarget": params.target_type,
        },
    )
    if response is None:
        raise ActionFailure("File ID not found. Please provide a correct file ID")
    records = response_rows(response)
    analysis_status = records[0].get("analysisStatus") if records else None
    if analysis_status is None:
        soar.set_message("Action completed successfully")
        soar.set_summary(AnalyzeFileSummary(sdk_status_column="success"))
    else:
        description = ANALYSIS_STATUS_DESCS.get(str(analysis_status), f"Unknown ({analysis_status})")
        soar.set_message(f"Analysis status: {description}")
        soar.set_summary(AnalyzeFileSummary(sdk_status_column="success", analysis_status=analysis_status, analysis_status_desc=description))
    return [AnalyzeFileOutput(**record) for record in records]
