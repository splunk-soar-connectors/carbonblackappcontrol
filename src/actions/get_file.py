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
from http import HTTPStatus

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..app import Asset, app
from ..consts import FILE_UPLOAD_ENDPOINT
from ..helper import make_request, preserve_action_failure, validate_integer


class GetFileParams(Params):
    file_id: int = Param(description="File ID", required=True, primary=True, cef_types=["carbon black file id"], column_name="File ID")


class GetFileOutput(PermissiveActionOutput):
    vault_id: str | None = OutputField(
        cef_types=["sha1", "vault id"], example_values=["g23959171fbf8e5ff48d8eff7c0f456345d2444"], column_name="Vault ID"
    )
    file_name: str | None = OutputField(example_values=["ReporterLog-test.log"], column_name="File Name")


class GetFileSummary(PermissiveActionOutput):
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    vault_id: str | None = OutputField(cef_types=["sha1", "vault id"], example_values=["g23959171fbf8e5ff48d8eff7c0f456345d2444"])


@app.action(
    identifier="get_file",
    description="Get the file from the controller and add it to the vault",
    verbose="This will only add the file in vault, whose <b>uploadStatus</b> is 3 (Completed).",
    action_type="investigate",
    read_only=True,
    params_class=GetFileParams,
    output_class=GetFileOutput,
    summary_type=GetFileSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def get_file(params: GetFileParams, soar: SOARClient, asset: Asset) -> list[GetFileOutput]:
    """Get the file from the controller and add it to the vault"""
    file_id = validate_integer(params.file_id, "File ID")
    endpoint = f"{FILE_UPLOAD_ENDPOINT}/{file_id}"
    info = make_request(asset, endpoint)
    if not isinstance(info, dict) or not info.get("fileName"):
        raise ActionFailure("File metadata did not include a file name")

    download = make_request(asset, endpoint, params={"downloadFile": True}, raw_response=True)
    media_type = download.headers.get("content-type", "").partition(";")[0].strip().lower()
    if download.status_code != HTTPStatus.OK or media_type not in {"application/octet-stream", "application/zip"}:
        raise ActionFailure("App Control did not return a complete binary file for download")
    file_name = info["fileName"]
    vault_id = soar.vault.create_attachment(
        container_id=soar.get_executing_container_id(),
        file_content=download.content,
        file_name=file_name,
    )
    soar.set_message(f"Successfully added file to vault. Vault ID: {vault_id}")
    soar.set_summary(GetFileSummary(sdk_status_column="success", vault_id=vault_id))
    return [GetFileOutput(vault_id=vault_id, file_name=file_name)]
