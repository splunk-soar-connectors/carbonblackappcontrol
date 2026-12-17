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
from ..consts import FILE_UPLOAD_ENDPOINT
from ..helper import make_request, preserve_action_failure, response_count, response_rows, validate_integer


class ListFilesParams(Params):
    limit: int | None = Param(description="Number of records to fetch in each response", required=False)


class ListFilesOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black file id"], example_values=[61], column_name="File ID")
    filename: str | None = OutputField(alias="fileName", example_values=["agent disabled.msi.tmp"], column_name="File Name")
    uploadstatus: int | None = OutputField(alias="uploadStatus", example_values=[4], column_name="Upload Status")
    computerid: int | None = OutputField(alias="computerId", example_values=[1])
    count: int | None = OutputField(example_values=[10])
    createdby: str | None = OutputField(alias="createdBy", example_values=["apiuser"])
    createdbyuserid: int | None = OutputField(alias="createdByUserId", example_values=[1])
    datecreated: str | None = OutputField(alias="dateCreated", example_values=["2017-05-28T00:05:07.213Z"])
    datemodified: str | None = OutputField(alias="dateModified", example_values=["2017-05-28T00:05:07.213Z"])
    filecatalogid: int | None = OutputField(alias="fileCatalogId", example_values=[77575])
    pathname: str | None = OutputField(alias="pathName", example_values=["c:\\program files (x86)\\bit9\\parity server\\hostpkg"])
    priority: int | None = OutputField(example_values=[0])
    uploadpath: str | None = OutputField(alias="uploadPath", example_values=["/upload/path"])
    uploadedfilesize: int | None = OutputField(alias="uploadedFileSize", example_values=[0])


class ListFilesSummary(PermissiveActionOutput):
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    num_files: int | None = OutputField(example_values=[10])
    total: int | None = OutputField(example_values=[10])


@app.action(
    identifier="list_files",
    description="List the files available on the controller",
    verbose="When provided -1 in limit parameter, it will return the count of the number of files available.",
    action_type="investigate",
    read_only=True,
    params_class=ListFilesParams,
    output_class=ListFilesOutput,
    summary_type=ListFilesSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def list_files(params: ListFilesParams, soar: SOARClient, asset: Asset) -> list[ListFilesOutput]:
    """List the files available on the controller"""
    limit = validate_integer(params.limit if params.limit is not None else 100, "Limit", allow_minus_one_limit=True)
    response = make_request(asset, FILE_UPLOAD_ENDPOINT, params={"limit": limit})
    if limit == -1:
        total = response_count(response)
        soar.set_message(f"Total: {total}")
        soar.set_summary(ListFilesSummary(sdk_status_column="success", total=total))
        return [ListFilesOutput(count=total)]

    records = response_rows(response, allow_object=False)
    soar.set_message(f"Number of files returned: {len(records)}")
    soar.set_summary(ListFilesSummary(sdk_status_column="success", num_files=len(records)))
    return [ListFilesOutput(**record) for record in records]
