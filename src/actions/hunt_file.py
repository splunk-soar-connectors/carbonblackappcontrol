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
from ..helper import get_file_catalog, preserve_action_failure


class HuntFileParams(Params):
    hash: str = Param(description="Hash value of the file", required=True, primary=True, cef_types=["hash", "sha256", "sha1", "md5"])


class HuntFileOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black filecatalog id"], column_name="File Catalog ID")
    prevalence: int | None = OutputField(column_name="Prevalence")
    computerid: int | None = OutputField(alias="computerId", cef_types=["carbon black computer id"], column_name="Computer ID")
    filename: str | None = OutputField(alias="fileName", column_name="File Name")
    company: str | None = OutputField(column_name="Company")
    acknowledged: bool | None = OutputField(example_values=[True])
    approvedbyreputation: bool | None = OutputField(alias="approvedByReputation")
    category: str | None = None
    certificateid: int | None = OutputField(alias="certificateId")
    certificatestate: int | None = OutputField(alias="certificateState")
    clversion: int | None = OutputField(alias="clVersion", example_values=[1301])
    datecreated: str | None = OutputField(alias="dateCreated")
    datemodified: str | None = OutputField(alias="dateModified", example_values=["2022-03-15T05:47:21.997Z"])
    description: str | None = OutputField(example_values=["Test Malware Protection Signature Update Stub"])
    dirtyprevalence: str | None = OutputField(alias="dirtyPrevalence")
    effectivestate: str | None = OutputField(alias="effectiveState")
    fileextension: str | None = OutputField(alias="fileExtension")
    fileflags: int | None = OutputField(alias="fileFlags")
    filesize: int | None = OutputField(alias="fileSize")
    filestate: int | None = OutputField(alias="fileState")
    filetype: str | None = OutputField(alias="fileType")
    globalstatedetails: str | None = OutputField(alias="globalStateDetails")
    initialized: bool | None = OutputField(example_values=[False])
    installedprogramname: str | None = OutputField(alias="installedProgramName")
    md5: str | None = None
    nodetype: int | None = OutputField(alias="nodeType", example_values=[2])
    pathname: str | None = OutputField(alias="pathName")
    productname: str | None = OutputField(alias="productName")
    productversion: str | None = OutputField(alias="productVersion")
    publisher: str | None = None
    publisherid: int | None = OutputField(alias="publisherId")
    publisherorcompany: str | None = OutputField(alias="publisherOrCompany")
    publisherstate: int | None = OutputField(alias="publisherState")
    reputationavailable: bool | None = OutputField(alias="reputationAvailable")
    reputationenabled: bool | None = OutputField(alias="reputationEnabled")
    sha1: str | None = None
    sha256: str | None = None
    sha256hashtype: int | None = OutputField(alias="sha256HashType")
    statesource: str | None = OutputField(alias="stateSource")
    threat: int | None = None
    transactionid: str | None = OutputField(alias="transactionId")
    trust: int | None = None
    trustmessages: str | None = OutputField(alias="trustMessages")
    unifiedsource: str | None = OutputField(alias="unifiedSource")
    verdict: str | None = None


class HuntFileSummary(PermissiveActionOutput):
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    prevalence: int | None = None


@app.action(
    identifier="hunt_file",
    description="Searches for a particular file across all the endpoints",
    verbose="This action requires the following permission: <ul><li>View files</li></ul>",
    action_type="investigate",
    read_only=True,
    params_class=HuntFileParams,
    output_class=HuntFileOutput,
    summary_type=HuntFileSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def hunt_file(params: HuntFileParams, soar: SOARClient, asset: Asset) -> list[HuntFileOutput]:
    """Searches for a particular file across all the endpoints"""
    catalog = get_file_catalog(asset, params.hash)
    if not catalog or not catalog.get("id"):
        soar.set_message("File not present in the catalog. Possibly not present in Enterprise.")
        soar.set_summary(HuntFileSummary(sdk_status_column="success", prevalence=0))
        return []

    soar.set_message("Fetched file details successfully")
    soar.set_summary(HuntFileSummary(sdk_status_column="success", prevalence=catalog.get("prevalence", 0)))
    return [HuntFileOutput(**catalog)]
