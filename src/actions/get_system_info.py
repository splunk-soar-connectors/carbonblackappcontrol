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
import ipaddress

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..app import Asset, app
from ..consts import COMPUTER_OBJECT_ENDPOINT
from ..helper import make_request, preserve_action_failure, response_rows


class GetSystemInfoParams(Params):
    ip_hostname: str | None = Param(
        description="Hostname/IP address to get info of", required=False, primary=True, cef_types=["ip", "host name"]
    )
    id: int | None = Param(description="Computer id", required=False, primary=True, cef_types=["carbon black computer id"])


class GetSystemInfoOutput(PermissiveActionOutput):
    id: int | None = OutputField(cef_types=["carbon black computer id"], column_name="ID")
    name: str | None = OutputField(column_name="Name")
    ipaddress: str | None = OutputField(alias="ipAddress", cef_types=["ip"], column_name="IP Address")
    macaddress: str | None = OutputField(alias="macAddress", column_name="MAC Address")
    isactive: bool | None = OutputField(alias="isActive", column_name="Is Active")
    osname: str | None = OutputField(alias="osName", column_name="OS Name")
    clipassword: str | None = OutputField(alias="CLIPassword")
    scepstatus: int | None = OutputField(alias="SCEPStatus")
    activedebugflags: int | None = OutputField(alias="activeDebugFlags")
    activedebuglevel: int | None = OutputField(alias="activeDebugLevel")
    activekerneldebuglevel: int | None = OutputField(alias="activeKernelDebugLevel")
    agentcachesize: int | None = OutputField(alias="agentCacheSize")
    agentmemorydumps: int | None = OutputField(alias="agentMemoryDumps")
    agentqueuesize: int | None = OutputField(alias="agentQueueSize")
    agentversion: str | None = OutputField(alias="agentVersion")
    automaticpolicy: bool | None = OutputField(alias="automaticPolicy")
    cbsensorflags: int | None = OutputField(alias="cbSensorFlags")
    cbsensorid: int | None = OutputField(alias="cbSensorId")
    cbsensorversion: str | None = OutputField(alias="cbSensorVersion", example_values=["5.1.1.60603"])
    ccflags: int | None = OutputField(alias="ccFlags")
    cclevel: int | None = OutputField(alias="ccLevel")
    clversion: int | None = OutputField(alias="clVersion")
    computertag: str | None = OutputField(alias="computerTag")
    connected: bool | None = None
    datecreated: str | None = OutputField(alias="dateCreated")
    daysoffline: int | None = OutputField(alias="daysOffline")
    debugduration: int | None = OutputField(alias="debugDuration")
    debugflags: int | None = OutputField(alias="debugFlags")
    debuglevel: int | None = OutputField(alias="debugLevel")
    deleted: bool | None = None
    description: str | None = None
    disconnectedenforcementlevel: int | None = OutputField(alias="disconnectedEnforcementLevel")
    enforcementlevel: int | None = OutputField(alias="enforcementLevel")
    forceupgrade: bool | None = OutputField(alias="forceUpgrade")
    hasduplicates: bool | None = OutputField(alias="hasDuplicates")
    hashealthcheckerrors: bool | None = OutputField(alias="hasHealthCheckErrors")
    initpercent: int | None = OutputField(alias="initPercent")
    initializing: bool | None = None
    kerneldebuglevel: int | None = OutputField(alias="kernelDebugLevel")
    lastpolldate: str | None = OutputField(alias="lastPollDate")
    lastregisterdate: str | None = OutputField(alias="lastRegisterDate")
    localapproval: bool | None = OutputField(alias="localApproval")
    machinemodel: str | None = OutputField(alias="machineModel")
    memorysize: int | None = OutputField(alias="memorySize")
    osshortname: str | None = OutputField(alias="osShortName")
    platformid: int | None = OutputField(alias="platformId")
    policyid: int | None = OutputField(alias="policyId")
    policyname: str | None = OutputField(alias="policyName")
    policystatus: str | None = OutputField(alias="policyStatus")
    policystatusdetails: str | None = OutputField(alias="policyStatusDetails")
    previouspolicyid: int | None = OutputField(alias="previousPolicyId")
    prioritized: bool | None = None
    processorcount: int | None = OutputField(alias="processorCount")
    processormodel: str | None = OutputField(alias="processorModel")
    processorspeed: int | None = OutputField(alias="processorSpeed")
    refreshflags: int | None = OutputField(alias="refreshFlags")
    supportedkernel: bool | None = OutputField(alias="supportedKernel")
    syncflags: int | None = OutputField(alias="syncFlags")
    syncpercent: int | None = OutputField(alias="syncPercent")
    systemmemorydumps: int | None = OutputField(alias="systemMemoryDumps")
    tamperprotectionactive: bool | None = OutputField(alias="tamperProtectionActive")
    tdcount: int | None = OutputField(alias="tdCount")
    template: bool | None = None
    templateclonecleanupmode: str | None = OutputField(alias="templateCloneCleanupMode")
    templateclonecleanuptime: int | None = OutputField(alias="templateCloneCleanupTime")
    templateclonecleanuptimescale: int | None = OutputField(alias="templateCloneCleanupTimeScale")
    templatecomputerid: int | None = OutputField(alias="templateComputerId")
    templatedate: str | None = OutputField(alias="templateDate")
    templatetrackmodsonly: bool | None = OutputField(alias="templateTrackModsOnly")
    uninstalled: bool | None = None
    upgradeerror: str | None = OutputField(alias="upgradeError")
    upgradeerrorcount: int | None = OutputField(alias="upgradeErrorCount")
    upgradeerrortime: str | None = OutputField(alias="upgradeErrorTime")
    upgradestatus: str | None = OutputField(alias="upgradeStatus")
    users: str | None = None
    virtualplatform: str | None = OutputField(alias="virtualPlatform")
    virtualized: str | None = None


class GetSystemInfoSummary(PermissiveActionOutput):
    sdk_status_column: str | None = OutputField(example_values=["success", "failed"], column_name="Status")
    total_endpoints: int | None = None


@app.action(
    identifier="get_system_info",
    description="Get information about an endpoint",
    verbose="This action requires the following permission: <ul><li>View computers</li></ul>",
    action_type="investigate",
    read_only=True,
    params_class=GetSystemInfoParams,
    output_class=GetSystemInfoOutput,
    summary_type=GetSystemInfoSummary,
    render_as="table",
)
@preserve_action_failure(status_summary=True)
def get_system_info(params: GetSystemInfoParams, soar: SOARClient, asset: Asset) -> list[GetSystemInfoOutput]:
    """Get information about an endpoint"""
    ip_hostname = params.ip_hostname
    computer_id = params.id
    if not computer_id and not ip_hostname:
        raise ActionFailure("Neither ip_hostname nor id specified. Please specify at-least one of them")
    query = None
    endpoint = COMPUTER_OBJECT_ENDPOINT
    if computer_id:
        endpoint += f"/{computer_id}"
    else:
        try:
            ipaddress.ip_address(ip_hostname)
            query = {"q": f"ipAddress:*{ip_hostname}*"}
        except ValueError:
            query = {"q": f"name:*{ip_hostname}*"}
    records = response_rows(make_request(asset, endpoint, params=query))
    soar.set_message(f"Total endpoints: {len(records)}")
    soar.set_summary(GetSystemInfoSummary(sdk_status_column="success", total_endpoints=len(records)))
    return [GetSystemInfoOutput(**record) for record in records]
