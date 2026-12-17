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
from ..consts import COMPUTER_OBJECT_ENDPOINT, POLICY_OBJECT_ENDPOINT
from ..helper import make_request, preserve_action_failure, response_rows, validate_integer


class UpdateComputerParams(Params):
    computer_id: int = Param(description="Computer Object Id", required=True, primary=True, cef_types=["carbon black computer id"])
    prioritized: bool | None = Param(description="Priority of computer", required=False)
    description: str | None = Param(description="Description about computer", required=False)
    computer_tag: str | None = Param(description="Tags for computer", required=False)
    policy_id: str | None = Param(
        description="New Id of policy for this computer", required=False, primary=True, cef_types=["carbon black policy id"]
    )


class UpdateComputerOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black computer id"], column_name="COMPUTER ID")
    name: str | None = OutputField(column_name="Computer Name")
    prioritized: bool | None = OutputField(column_name="Prioritized")
    description: str | None = OutputField(column_name="Description")
    enforcementlevel: int | None = OutputField(alias="enforcementLevel", column_name="Enforcement Level")
    computertag: str | None = OutputField(alias="computerTag", column_name="Computer Tag")
    policyid: int | None = OutputField(alias="policyId", example_values=[2], column_name="Policy ID")
    policyname: str | None = OutputField(alias="policyName", example_values=["Test Policy"], column_name="Policy Name")
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    clipassword: str | None = OutputField(alias="CLIPassword")
    scepstatus: int | None = OutputField(alias="SCEPStatus", example_values=[0])
    activedebugflags: int | None = OutputField(alias="activeDebugFlags", example_values=[16])
    activedebuglevel: int | None = OutputField(alias="activeDebugLevel", example_values=[0])
    activekerneldebuglevel: int | None = OutputField(alias="activeKernelDebugLevel", example_values=[2])
    agentcachesize: int | None = OutputField(alias="agentCacheSize", example_values=[35486])
    agentmemorydumps: int | None = OutputField(alias="agentMemoryDumps", example_values=[0])
    agentqueuesize: int | None = OutputField(alias="agentQueueSize", example_values=[0])
    agentversion: str | None = OutputField(alias="agentVersion", example_values=["7.2.2.1119"])
    automaticpolicy: bool | None = OutputField(alias="automaticPolicy", example_values=[True, False])
    cbsensorflags: int | None = OutputField(alias="cbSensorFlags", example_values=[0])
    cbsensorid: int | None = OutputField(alias="cbSensorId", example_values=[0])
    cbsensorversion: str | None = OutputField(alias="cbSensorVersion")
    ccflags: int | None = OutputField(alias="ccFlags", example_values=[0])
    cclevel: int | None = OutputField(alias="ccLevel", example_values=[0])
    clversion: int | None = OutputField(alias="clVersion", example_values=[1767])
    connected: bool | None = OutputField(example_values=[True, False])
    datecreated: str | None = OutputField(alias="dateCreated", example_values=["2016-06-24T22:01:59.563Z"])
    daysoffline: int | None = OutputField(alias="daysOffline", example_values=[1493])
    debugduration: int | None = OutputField(alias="debugDuration", example_values=[0])
    debugflags: int | None = OutputField(alias="debugFlags", example_values=[0])
    debuglevel: int | None = OutputField(alias="debugLevel", example_values=[-1])
    deleted: bool | None = OutputField(example_values=[True, False])
    disconnectedenforcementlevel: int | None = OutputField(alias="disconnectedEnforcementLevel", example_values=[60])
    forceupgrade: bool | None = OutputField(alias="forceUpgrade", example_values=[True, False])
    hasduplicates: bool | None = OutputField(alias="hasDuplicates", example_values=[True, False])
    hashealthcheckerrors: bool | None = OutputField(alias="hasHealthCheckErrors", example_values=[True, False])
    initpercent: int | None = OutputField(alias="initPercent", example_values=[100])
    initializing: bool | None = OutputField(example_values=[True, False])
    ipaddress: str | None = OutputField(alias="ipAddress", example_values=["10.16.0.171"])
    isactive: bool | None = OutputField(alias="isActive", example_values=[True, False])
    kerneldebuglevel: int | None = OutputField(alias="kernelDebugLevel", example_values=[0])
    lastpolldate: str | None = OutputField(alias="lastPollDate", example_values=["2018-05-23T22:33:46.303Z"])
    lastregisterdate: str | None = OutputField(alias="lastRegisterDate", example_values=["2018-05-23T22:33:08.987Z"])
    localapproval: bool | None = OutputField(alias="localApproval", example_values=[True, False])
    macaddress: str | None = OutputField(alias="macAddress", example_values=["00:50:56:86:D9:3E"])
    machinemodel: str | None = OutputField(alias="machineModel", example_values=["VMware Virtual Platform"])
    memorysize: int | None = OutputField(alias="memorySize", example_values=[4096])
    osname: str | None = OutputField(alias="osName", example_values=["Test Server 2008 R2 x64 Server Standard Service Pack 1 (6.1.7601)"])
    osshortname: str | None = OutputField(alias="osShortName", example_values=["Windows Server 2008"])
    platformid: int | None = OutputField(alias="platformId", example_values=[1])
    policystatus: str | None = OutputField(alias="policyStatus", example_values=["Approvals out of date"])
    policystatusdetails: str | None = OutputField(alias="policyStatusDetails", example_values=["Agent did not receive all the rules yet"])
    previouspolicyid: int | None = OutputField(alias="previousPolicyId", example_values=[6])
    processorcount: int | None = OutputField(alias="processorCount", example_values=[2])
    processormodel: str | None = OutputField(alias="processorModel", example_values=["Intel(R) Xeon(R) Silver 4116 CPU @ 2.10GHz"])
    processorspeed: int | None = OutputField(alias="processorSpeed", example_values=[2100])
    refreshflags: int | None = OutputField(alias="refreshFlags", example_values=[0])
    supportedkernel: bool | None = OutputField(alias="supportedKernel", example_values=[True, False])
    syncflags: int | None = OutputField(alias="syncFlags", example_values=[136])
    syncpercent: int | None = OutputField(alias="syncPercent", example_values=[100])
    systemmemorydumps: int | None = OutputField(alias="systemMemoryDumps", example_values=[0])
    tamperprotectionactive: bool | None = OutputField(alias="tamperProtectionActive", example_values=[True, False])
    tdcount: int | None = OutputField(alias="tdCount", example_values=[0])
    template: bool | None = OutputField(example_values=[True, False])
    templateclonecleanupmode: str | None = OutputField(alias="templateCloneCleanupMode")
    templateclonecleanuptime: str | None = OutputField(alias="templateCloneCleanupTime")
    templateclonecleanuptimescale: str | None = OutputField(alias="templateCloneCleanupTimeScale")
    templatecomputerid: int | None = OutputField(alias="templateComputerId", example_values=[0])
    templatedate: str | None = OutputField(alias="templateDate")
    templatetrackmodsonly: bool | None = OutputField(alias="templateTrackModsOnly", example_values=[True, False])
    uninstalled: bool | None = OutputField(example_values=[True, False])
    upgradeerror: str | None = OutputField(alias="upgradeError")
    upgradeerrorcount: int | None = OutputField(alias="upgradeErrorCount", example_values=[0])
    upgradeerrortime: str | None = OutputField(alias="upgradeErrorTime")
    upgradestatus: str | None = OutputField(alias="upgradeStatus", example_values=["Up to date"])
    users: str | None = None
    virtualplatform: str | None = OutputField(alias="virtualPlatform", example_values=["VMware"])
    virtualized: str | None = OutputField(example_values=["Yes"])


@app.action(
    identifier="update_computer",
    description="Change computer object details",
    verbose="This action requires the following permission:<ul><li>View Computers</li><li>Manage Computers</li></ul>The policyID is ignored if either localApproval is True or automaticPolicy is True.",
    action_type="generic",
    read_only=False,
    params_class=UpdateComputerParams,
    output_class=UpdateComputerOutput,
    render_as="table",
)
@preserve_action_failure()
def update_computer(params: UpdateComputerParams, soar: SOARClient, asset: Asset) -> list[UpdateComputerOutput]:
    """Change computer object details"""
    computer_id = validate_integer(params.computer_id, "Computer ID")
    endpoint = f"{COMPUTER_OBJECT_ENDPOINT}/{computer_id}"
    computer = make_request(asset, endpoint)
    if not isinstance(computer, dict):
        raise ActionFailure(f"Unable to find computer object with id {computer_id}")

    updates = params.model_dump(exclude_none=True)
    computer["prioritized"] = updates.get("prioritized", computer.get("prioritized", False))
    computer["computerTag"] = updates.get("computer_tag", computer.get("computerTag", ""))
    computer["description"] = updates.get("description", computer.get("description", ""))
    policy_id = updates.get("policy_id", computer.get("policyId"))
    computer["policyId"] = policy_id
    policy = make_request(asset, f"{POLICY_OBJECT_ENDPOINT}/{policy_id}")
    if not policy:
        raise ActionFailure(f"Unable to find policy object with id {policy_id}")
    if params.policy_id and computer.get("automaticPolicy"):
        raise ActionFailure(f"Can't update policy on computer {computer_id} if automaticPolicy set to True")  # noqa: S608
    if params.policy_id and computer.get("localApproval"):
        raise ActionFailure(f"Can't update policy on computer {computer_id} if localApproval set to True")  # noqa: S608

    updated = make_request(asset, endpoint, method="PUT", data=computer)
    records = response_rows(updated)
    soar.set_message("Computer object updated successfully")
    return [UpdateComputerOutput(**{**record, "sdk_status_column": "success"}) for record in records]
