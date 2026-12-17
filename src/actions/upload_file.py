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
from soar_sdk.action_results import ActionResult, OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..app import Asset, app
from ..consts import FILE_UPLOAD_ENDPOINT, UPLOAD_STATUS_DESCS
from ..helper import make_request, preserve_action_failure, response_rows, validate_integer


class UploadFileParams(Params):
    file_id: int = Param(description="File ID", required=True, primary=True, cef_types=["carbon black file id"], column_name="File ID")
    computer_id: int = Param(
        description="Computer ID", required=True, primary=True, cef_types=["carbon black computer id"], column_name="Computer ID"
    )
    priority: int = Param(description="Priority", required=False, default=0, value_list=[-2, -1, 0, 1, 2])


class UploadFileOutput(PermissiveActionOutput):
    computerid: int | None = OutputField(alias="computerId", cef_types=["carbon black computer id"])
    createdby: str | None = OutputField(alias="createdBy")
    createdbyuserid: int | None = OutputField(alias="createdByUserId")
    datecreated: str | None = OutputField(alias="dateCreated")
    datemodified: str | None = OutputField(alias="dateModified", example_values=["2017-05-28T00:05:07.213Z"])
    filecatalogid: int | None = OutputField(alias="fileCatalogId")
    filename: str | None = OutputField(alias="fileName")
    id: int | None = None
    pathname: str | None = OutputField(alias="pathName", cef_types=["file path"])
    priority: int | None = None
    uploadpath: str | None = OutputField(alias="uploadPath")
    uploadstatus: int | None = OutputField(alias="uploadStatus")
    uploadedfilesize: int | None = OutputField(alias="uploadedFileSize", example_values=[0])


class UploadFileSummary(PermissiveActionOutput):
    upload_status_desc: str | None = OutputField(column_name="Upload Status")
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    upload_status: int | None = None


@app.action(
    identifier="upload_file",
    description="Upload a file to a computer",
    verbose="This action requires the following permissions: <ul><li>View file uploads</li><li>Manage uploads of inventoried files</li></ul>It has been noticed that the default <b>admin</b> account does <i>not</i> have the required permissions to execute this action. Please create a new user with the required permissions for this app.",
    action_type="generic",
    read_only=False,
    params_class=UploadFileParams,
    output_class=UploadFileOutput,
    summary_type=UploadFileSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def upload_file(params: UploadFileParams, soar: SOARClient, asset: Asset):
    """Upload a file to a computer"""
    computer_id = validate_integer(params.computer_id, "Computer ID", allow_zero=True)
    file_id = validate_integer(params.file_id, "File ID")
    response = make_request(
        asset,
        FILE_UPLOAD_ENDPOINT,
        method="POST",
        data={"computerId": computer_id, "fileCatalogId": file_id, "priority": params.priority},
    )
    if response is None:
        raise ActionFailure("File ID not found. Please provide a correct file ID")
    records = response_rows(response)
    if not isinstance(response, dict):
        raise ActionFailure("App Control returned an invalid upload record")

    summary = {"sdk_status_column": "success"}
    upload_status = response.get("uploadStatus")
    if upload_status is not None:
        summary["upload_status"] = upload_status
        description = UPLOAD_STATUS_DESCS.get(str(upload_status))
        if description is None:
            result = ActionResult(
                status=False,
                message=f"App Control accepted the upload request but returned an unknown status: {upload_status}",
                param=params.model_dump(by_alias=True, exclude_none=True),
            )
            result.add_data(UploadFileOutput(**response).model_dump(by_alias=True))
            result.set_summary({**summary, "sdk_status_column": "failed"})
            return result
        summary["upload_status_desc"] = description

    soar.set_message("File status is changed to upload state successfully")
    soar.set_summary(UploadFileSummary(**summary))
    return [UploadFileOutput(**record) for record in records]
