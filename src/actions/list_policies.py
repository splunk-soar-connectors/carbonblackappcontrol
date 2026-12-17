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
from ..consts import POLICY_OBJECT_ENDPOINT
from ..helper import make_request, preserve_action_failure, response_count, response_rows, validate_integer


class ListPoliciesParams(Params):
    limit: int | None = Param(description="Number of records to fetch in each response", required=False)
    offset: int = Param(description="Offset in query results", required=False, default=0)


class ListPoliciesOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black policy id"], example_values=[1], column_name="Policy ID")
    name: str | None = OutputField(example_values=["Test Policy"], column_name="Policy Name")
    connectedcomputers: int | None = OutputField(
        alias="connectedComputers", cef_types=["carbon black computer id"], column_name="Connected Computer"
    )
    allowagentupgrades: bool | None = OutputField(alias="allowAgentUpgrades", example_values=[True, False])
    atenforcementcomputers: int | None = OutputField(alias="atEnforcementComputers")
    automatic: bool | None = OutputField(example_values=[True, False])
    automaticapprovalsontransition: bool | None = OutputField(alias="automaticApprovalsOnTransition", example_values=[True, False])
    clversionmax: int | None = OutputField(alias="clVersionMax")
    computerid: int | None = OutputField(alias="computerId", example_values=[1])
    createdbyuserid: int | None = OutputField(alias="createdByUserId")
    customlogo: bool | None = OutputField(alias="customLogo", example_values=[True, False])
    datecreated: str | None = OutputField(alias="dateCreated", example_values=["2022-02-04T12:10:48.643Z"])
    datemodified: str | None = OutputField(alias="dateModified", example_values=["2022-11-15T02:13:12.76Z"])
    description: str | None = OutputField(example_values=["This is test policy"])
    disconnectedenforcementlevel: int | None = OutputField(alias="disconnectedEnforcementLevel", example_values=[60])
    enforcementlevel: int | None = OutputField(alias="enforcementLevel", example_values=[60])
    filetrackingenabled: bool | None = OutputField(alias="fileTrackingEnabled", example_values=[True, False])
    helpdeskurl: str | None = OutputField(alias="helpDeskUrl")
    hidden: bool | None = OutputField(example_values=[True, False])
    imageurl: str | None = OutputField(alias="imageUrl")
    loadagentinsafemode: bool | None = OutputField(alias="loadAgentInSafeMode", example_values=[True, False])
    modifiedbyuserid: int | None = OutputField(alias="modifiedByUserId")
    packagename: str | None = OutputField(alias="packageName")
    readonly: bool | None = OutputField(alias="readOnly", example_values=[True, False])
    reputationenabled: bool | None = OutputField(alias="reputationEnabled", example_values=[True, False])
    totalcomputers: int | None = OutputField(alias="totalComputers")


class ListPoliciesSummary(PermissiveActionOutput):
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    num_policies: int | None = OutputField(example_values=[10])
    total: int | None = OutputField(example_values=[10])


@app.action(
    identifier="list_policies",
    description="List the policies",
    verbose="This action requires the following permissions: <ul><li>View policies</li></ul><p>Omit <b>limit</b> to use the server default, use '0' to request all policies, or use '-1' to return only the count.</p>",
    action_type="investigate",
    read_only=True,
    params_class=ListPoliciesParams,
    output_class=ListPoliciesOutput,
    summary_type=ListPoliciesSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def list_policies(params: ListPoliciesParams, soar: SOARClient, asset: Asset) -> list[ListPoliciesOutput]:
    """List the policies"""
    limit = validate_integer(params.limit, "Limit", allow_zero=True, allow_minus_one_limit=True)
    offset = validate_integer(params.offset, "Offset", allow_zero=True)
    query = {"limit": limit, "offset": offset}
    response = make_request(asset, POLICY_OBJECT_ENDPOINT, params={key: value for key, value in query.items() if value is not None})
    if limit == -1:
        total = response_count(response)
        soar.set_message(f"Total: {total}")
        soar.set_summary(ListPoliciesSummary(sdk_status_column="success", total=total))
        return []

    records = response_rows(response, allow_object=False)
    soar.set_message(f"Number of policies returned: {len(records)}")
    soar.set_summary(ListPoliciesSummary(sdk_status_column="success", num_policies=len(records)))
    return [ListPoliciesOutput(**record) for record in records]
