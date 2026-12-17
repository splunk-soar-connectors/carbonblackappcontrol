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
import re
from typing import Any

import httpx2 as httpx
from pydantic import create_model

from soar_sdk.action_results import ActionOutput, ActionResult, OutputField, PermissiveActionOutput
from soar_sdk.auth import StaticTokenAuth
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from .consts import (
    ADDED_BY_PHANTOM,
    ANALYSIS_STATUS_DESCS,
    COMPUTER_OBJECT_ENDPOINT,
    DEFAULT_TIMEOUT,
    DEFAULT_UNBLOCK_STATE,
    FILE_ANALYSIS_ENDPOINT,
    FILE_CATALOG_ENDPOINT,
    FILE_INSTANCE_ENDPOINT,
    FILE_RULE_ENDPOINT,
    FILE_STATE_BANNED,
    FILE_STATE_UNAPPROVED,
    FILE_UPLOAD_ENDPOINT,
    LOCAL_STATE_UNAPPROVED,
    POLICY_OBJECT_ENDPOINT,
    UNBLOCK_LOCAL_STATE_MAP,
    UNBLOCK_STATE_MAP,
    UPLOAD_STATUS_DESCS,
    API_URI,
)

HTTP_SUCCESS_MIN = 200
HTTP_SUCCESS_MAX = 299
HTTP_UNAUTHORIZED = 401


def make_params_model(name: str, fields: list[dict[str, Any]]) -> type[Params]:
    """Create a Params model from manifest metadata kept alongside an action."""
    model_fields = {}
    for item in fields:
        field_type = {"string": str, "numeric": int, "boolean": bool, "password": str}[item["data_type"]]
        kwargs = {
            "description": item.get("description"),
            "required": item.get("required", False),
            "primary": item.get("primary", False),
            "default": item.get("default"),
            "value_list": item.get("value_list"),
            "cef_types": item.get("contains"),
            "column_name": item.get("column_name"),
            "alias": item.get("alias"),
        }
        is_optional = not item.get("required", False) and item.get("default") is None
        annotation = field_type | None if is_optional else field_type
        model_fields[item["field_name"]] = (annotation, Param(**kwargs))
    return create_model(name, __base__=Params, **model_fields)


def make_output_model(name: str, fields: list[dict[str, Any]]) -> type[ActionOutput]:
    """Create a permissive output model with converted manifest field metadata."""
    model_fields = {}
    used_names = set()
    for item in fields:
        if item["field_name"] in used_names:
            continue
        used_names.add(item["field_name"])
        field_type = {"string": str, "numeric": int, "boolean": bool, "password": str}.get(item["data_type"], str)
        kwargs = {
            "alias": item.get("alias"),
            "cef_types": item.get("contains"),
            "example_values": item.get("example_values"),
            "column_name": item.get("column_name"),
        }
        model_fields[item["field_name"]] = (field_type | None, OutputField(**kwargs))
    return create_model(name, __base__=PermissiveActionOutput, **model_fields)


def request_response(  # noqa: PLR0913
    asset: Any,
    endpoint: str,
    *,
    method: str = "GET",
    params: str | dict[str, Any] | None = None,
    data: Any = None,
    headers: dict[str, str] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    verify: bool | None = None,
) -> httpx.Response:
    """Send an authenticated request to the configured server."""
    try:
        base_url = httpx.URL(asset.base_url.rstrip("/"))
    except httpx.InvalidURL as exc:
        raise ActionFailure("The asset URL is invalid") from exc
    if base_url.scheme not in {"http", "https"} or not base_url.host or base_url.userinfo or base_url.query or base_url.fragment:
        raise ActionFailure("Enter an HTTP or HTTPS asset URL without credentials, a query string, or a fragment")
    url = f"{str(base_url).rstrip('/')}{API_URI}{endpoint}"
    origin = (base_url.scheme, base_url.host, base_url.port)

    def check_origin(request: httpx.Request) -> None:
        if (request.url.scheme, request.url.host, request.url.port) != origin:
            raise ActionFailure("The App Control server redirected the request to a different origin")

    auth = StaticTokenAuth(asset.api_token, token_type="", header_name="X-Auth-Token")
    request_headers = httpx.Headers({"Content-Type": "application/json"})
    request_headers.update(headers or {})
    try:
        with httpx.Client(
            auth=auth,
            verify=asset.verify_server_cert if verify is None else verify,
            timeout=timeout,
            follow_redirects=True,
            event_hooks={"request": [check_origin]},
        ) as client:
            return client.request(method, url, params=params, json=data, headers=request_headers)
    except httpx.TimeoutException as exc:
        raise ActionFailure("The App Control request timed out") from exc
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise ActionFailure(f"Connection to App Control failed ({type(exc).__name__})") from exc


def make_request(  # noqa: PLR0913
    asset: Any,
    endpoint: str,
    *,
    method: str = "GET",
    params: dict[str, Any] | None = None,
    data: Any = None,
    download: bool = False,
) -> Any:
    """Call the Carbon Black App Control API and parse the response."""
    response = request_response(asset, endpoint, method=method, params=params, data=data)
    if not HTTP_SUCCESS_MIN <= response.status_code <= HTTP_SUCCESS_MAX:
        detail = response.text.replace(asset.api_token, "[redacted]") if asset.api_token else response.text
        detail = detail[:1000]
        if response.status_code == HTTP_UNAUTHORIZED:
            detail += ". Please verify the user has been configured with the required permissions as mentioned in the action documentation."
        raise ActionFailure(f"API failed, Status code: {response.status_code}, Detail: {detail}")

    if download:
        return response.content
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type and response.content:
        try:
            return response.json()
        except ValueError as exc:
            raise ActionFailure("Unable to parse the App Control reply as JSON") from exc
    return response.text or None


def validate_integer(value: int | None, name: str, *, allow_zero: bool = False, allow_minus_one_limit: bool = False) -> int | None:
    """Apply the legacy bounds to integer values parsed by the SDK."""
    if value is None or (allow_minus_one_limit and value == -1):
        return value
    if value < 0:
        raise ActionFailure(f"Please provide a valid non-negative integer value in the {name}")
    if not allow_zero and value == 0:
        raise ActionFailure(f"Please provide a non-zero positive integer in the {name}")
    return value


def hash_type(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    if re.fullmatch(r"[a-fA-F0-9]{32}", value):
        return "md5"
    if re.fullmatch(r"[a-fA-F0-9]{40}", value):
        return "sha1"
    if re.fullmatch(r"[a-fA-F0-9]{64}", value):
        return "sha256"
    return None


def get_file_catalog(asset: Any, file_hash: str) -> dict[str, Any] | None:
    kind = hash_type(file_hash)
    if not kind:
        raise ActionFailure("Unable to detect hash type")
    response = make_request(asset, FILE_CATALOG_ENDPOINT, params={"q": f"{kind.upper()}:{file_hash}"})
    records = _response_rows(response, allow_object=False)
    return records[0] if records else None


def get_rules_for_hash(asset: Any, file_hash: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    catalog = get_file_catalog(asset, file_hash)
    rules = _response_rows(make_request(asset, FILE_RULE_ENDPOINT, params={"q": f"hash:{file_hash}"}), allow_object=False)
    if rules:
        return rules, catalog
    if not catalog or not catalog.get("id"):
        return [], catalog
    rules = _response_rows(make_request(asset, FILE_RULE_ENDPOINT, params={"q": f"fileCatalogId:{catalog['id']}"}), allow_object=False)
    return rules, catalog


def _set_result(
    soar: Any,
    message: str,
    summary_cls: type[ActionOutput] | None,
    summary: dict[str, Any],
) -> None:
    soar.set_message(message)
    if summary_cls is not None:
        soar.set_summary(summary_cls(sdk_status_column="success", **summary))


def _response_rows(response: Any, *, allow_object: bool = True) -> list[dict[str, Any]]:
    if response is None:
        return []
    if allow_object and isinstance(response, dict):
        return [response]
    if isinstance(response, list) and all(isinstance(row, dict) for row in response):
        return response
    expected = "an object or a list of objects" if allow_object else "a list of objects"
    raise ActionFailure(f"App Control returned an unexpected response. Expected {expected}.")


def _response_count(response: Any) -> int:
    if not isinstance(response, dict) or type(response.get("count")) is not int or response["count"] < 0:
        raise ActionFailure("App Control did not return a valid result count")
    return response["count"]


def execute_action(  # noqa: PLR0913
    action_id: str,
    params: Params,
    soar: Any,
    asset: Any,
    output_cls: type[ActionOutput],
    summary_cls: type[ActionOutput] | None,
) -> list[ActionOutput] | ActionResult:
    """Keep validated action inputs attached to expected failures."""
    values = params.model_dump(by_alias=True, exclude_none=True)
    try:
        return _execute_action(action_id, values, soar, asset, output_cls, summary_cls)
    except ActionFailure as exc:
        result = ActionResult(status=False, message=exc.message, param=values)
        if summary_cls is not None:
            result.set_summary({"sdk_status_column": "failed"})
        if action_id in {"_block_hash", "_unblock_hash"} and hash_type(values["hash"]):
            result.add_data({"view_hash": values["hash"], "view_message": exc.message})
        return result


def _execute_action(  # noqa: PLR0912, PLR0913, PLR0915
    action_id: str,
    values: dict[str, Any],
    soar: Any,
    asset: Any,
    output_cls: type[ActionOutput],
    summary_cls: type[ActionOutput] | None,
) -> list[ActionOutput] | ActionResult:
    message = "Action completed successfully"
    summary: dict[str, Any] = {}
    records: list[dict[str, Any]] = []

    if action_id == "hunt_file":
        file_hash = values["hash"]
        catalog = get_file_catalog(asset, file_hash)
        summary["prevalence"] = 0
        if not catalog or not catalog.get("id"):
            message = "File not present in the catalog. Possibly not present in Enterprise."
        else:
            summary["prevalence"] = catalog.get("prevalence", 0)
            records = [catalog]
            message = "Fetched file details successfully"

    elif action_id == "_unblock_hash":
        file_hash = values["hash"]
        rules, catalog = get_rules_for_hash(asset, file_hash)
        if not rules:
            raise ActionFailure("No matching rules for the hash were found.")
        if len(rules) > 1:
            raise ActionFailure("More than one rule matched for the hash. This is treated as an Error.")
        rule = dict(rules[0])
        description = rule.get("description")
        if not description:
            raise ActionFailure("Did not find a rule with Phantom tagged description to unblock")
        if ADDED_BY_PHANTOM.lower() not in description.lower():
            raise ActionFailure("The rule for the given hash was not created by Phantom, cannot unblock the hash.")
        file_state = rule.get("fileState", FILE_STATE_BANNED)
        requested_state = values.get("file_state", DEFAULT_UNBLOCK_STATE)
        try:
            unblock_state = UNBLOCK_STATE_MAP[requested_state]
        except KeyError as exc:
            raise ActionFailure("Invalid file state provided") from exc
        if str(file_state) == unblock_state:
            records = [rule]
            message = "State of file same as required"
        else:
            if catalog and rule.get("fileCatalogId", 0) == 0:
                rule["fileCatalogId"] = catalog.get("id")
            rule.setdefault("fileCatalogId", 0)
            rule.update({"hash": file_hash, "policyIds": 0, "description": description, "fileState": unblock_state})
            response = make_request(asset, FILE_RULE_ENDPOINT, method="POST", data=rule)
            records = _response_rows(response)
            message = "Updated rule successfully"

    elif action_id == "_block_hash":
        file_hash = values["hash"]
        rules, catalog = get_rules_for_hash(asset, file_hash)
        if len(rules) > 1:
            raise ActionFailure("More than one rule matched for the hash. This is treated as an Error.")
        rule = dict(rules[0]) if rules else {}
        if catalog and rule.get("fileCatalogId", 0) == 0:
            rule["fileCatalogId"] = catalog.get("id")
        if str(rule.get("fileState", FILE_STATE_UNAPPROVED)) == FILE_STATE_BANNED:
            records = [rule]
            message = "State of file same as required"
        else:
            rule["hash"] = file_hash
            rule.setdefault("fileCatalogId", 0)
            rule["policyIds"] = 0
            comment = values.get("comment")
            rule["description"] = f"{comment} - {ADDED_BY_PHANTOM}" if comment else ADDED_BY_PHANTOM
            rule["fileState"] = FILE_STATE_BANNED
            response = make_request(asset, FILE_RULE_ENDPOINT, method="POST", data=rule)
            records = _response_rows(response)
            message = "Created/Updated rule successfully"

    elif action_id == "upload_file":
        comp_id = validate_integer(values["computer_id"], "Computer ID", allow_zero=True)
        file_id = validate_integer(values["file_id"], "File ID")
        response = make_request(
            asset,
            FILE_UPLOAD_ENDPOINT,
            method="POST",
            data={"computerId": comp_id, "fileCatalogId": file_id, "priority": values.get("priority", 0)},
        )
        if response is None:
            raise ActionFailure("File ID not found. Please provide a correct file ID")
        records = _response_rows(response)
        if not isinstance(response, dict):
            raise ActionFailure("App Control returned an invalid upload record")
        upload_status = response.get("uploadStatus")
        if upload_status is not None:
            summary["upload_status"] = upload_status
            status_desc = UPLOAD_STATUS_DESCS.get(str(upload_status))
            if status_desc is None:
                result = ActionResult(
                    status=False,
                    message=f"App Control accepted the upload request but returned an unknown status: {upload_status}",
                    param=values,
                )
                result.add_data(output_cls(**response).model_dump(by_alias=True))
                result.set_summary({"sdk_status_column": "failed", **summary})
                return result
            summary["upload_status_desc"] = status_desc
        message = "File status is changed to upload state successfully"

    elif action_id == "list_files":
        limit = validate_integer(values.get("limit", 100), "Limit", allow_minus_one_limit=True)
        response = make_request(asset, FILE_UPLOAD_ENDPOINT, params={"limit": limit})
        if limit == -1:
            total = _response_count(response)
            summary["total"] = total
            message = f"Total: {total}"
            records = [{"count": total}]
        else:
            records = _response_rows(response, allow_object=False)
            summary["num_files"] = len(records)
            message = f"Number of files returned: {len(records)}"

    elif action_id == "get_file":
        file_id = validate_integer(values["file_id"], "File ID")
        endpoint = f"{FILE_UPLOAD_ENDPOINT}/{file_id}"
        info = make_request(asset, endpoint)
        if not isinstance(info, dict) or not info.get("fileName"):
            raise ActionFailure("File metadata did not include a file name")
        content = make_request(asset, endpoint, params={"downloadFile": True}, download=True)
        vault_id = soar.vault.create_attachment(
            container_id=soar.get_executing_container_id(),
            file_content=content,
            file_name=info["fileName"],
        )
        records = [{"vault_id": vault_id, "file_name": info["fileName"]}]
        summary["vault_id"] = vault_id
        message = f"Successfully added file to vault. Vault ID: {vault_id}"

    elif action_id == "analyze_file":
        comp_id = validate_integer(values["computer_id"], "Computer ID")
        file_id = validate_integer(values["file_id"], "File ID")
        connector_id = validate_integer(values["connector_id"], "Connector ID")
        response = make_request(
            asset,
            FILE_ANALYSIS_ENDPOINT,
            method="POST",
            data={
                "computerId": comp_id,
                "fileCatalogId": file_id,
                "connectorId": connector_id,
                "priority": values.get("priority", 0),
                "analysisTarget": values["target_type"],
            },
        )
        if response is None:
            raise ActionFailure("File ID not found. Please provide a correct file ID")
        records = _response_rows(response)
        if records and records[0].get("analysisStatus") is not None:
            analysis_status = records[0]["analysisStatus"]
            summary["analysis_status"] = analysis_status
            summary["analysis_status_desc"] = ANALYSIS_STATUS_DESCS.get(str(analysis_status), f"Unknown ({analysis_status})")
            message = f"Analysis status: {summary['analysis_status_desc']}"

    elif action_id == "get_system_info":
        ip_hostname = values.get("ip_hostname")
        comp_id = values.get("id")
        if not comp_id and not ip_hostname:
            raise ActionFailure("Neither ip_hostname nor id specified. Please specify at-least one of them")
        params_q = None
        endpoint = COMPUTER_OBJECT_ENDPOINT
        if comp_id:
            endpoint += f"/{comp_id}"
        else:
            try:
                ipaddress.ip_address(ip_hostname)
                params_q = {"q": f"ipAddress:*{ip_hostname}*"}
            except ValueError:
                params_q = {"q": f"name:*{ip_hostname}*"}
        response = make_request(asset, endpoint, params=params_q)
        records = _response_rows(response)
        summary["total_endpoints"] = len(records)
        message = f"Total endpoints: {len(records)}"

    elif action_id == "get_fileinstances":
        catalog_id = validate_integer(values["filecatalog_id"], "FileCatalog ID")
        computer_id = validate_integer(values["computer_id"], "Computer ID")
        response = make_request(
            asset,
            FILE_INSTANCE_ENDPOINT,
            params={"q": [f"computerId:{computer_id}", f"fileCatalogId:{catalog_id}"]},
        )
        records = _response_rows(response, allow_object=False)
        message = "Fetched file instance successfully"

    elif action_id == "update_fileinstance":
        instance_id = validate_integer(values["instance_id"], "FileInstance ID")
        local_state_name = values["local_state"]
        if local_state_name not in UNBLOCK_LOCAL_STATE_MAP:
            raise ActionFailure("Invalid local state provided")
        endpoint = f"{FILE_INSTANCE_ENDPOINT}/{instance_id}"
        instances = _response_rows(make_request(asset, endpoint))
        if not instances or not instances[0]:
            raise ActionFailure("No matching instance for the ID was found")
        if len(instances) > 1:
            raise ActionFailure("More than one file instance matched for the ID")
        instance = instances[0]
        state = UNBLOCK_LOCAL_STATE_MAP[local_state_name]
        if str(instance.get("localState", LOCAL_STATE_UNAPPROVED)) != state:
            instance["localState"] = state
            response = make_request(asset, endpoint, method="PUT", data=instance)
            records = _response_rows(response)
            message = "Local state of file instance updated successfully"
        else:
            message = "Local state of file instance same as required"
            records = [instance]

    elif action_id == "update_computer":
        computer_id = validate_integer(values["computer_id"], "Computer ID")
        endpoint = f"{COMPUTER_OBJECT_ENDPOINT}/{computer_id}"
        computer = make_request(asset, endpoint)
        if not isinstance(computer, dict):
            raise ActionFailure(f"Unable to find computer object with id {computer_id}")
        computer["prioritized"] = values.get("prioritized", computer.get("prioritized", False))
        computer["computerTag"] = values.get("computer_tag", computer.get("computerTag", ""))
        computer["description"] = values.get("description", computer.get("description", ""))
        policy_id = values.get("policy_id", computer.get("policyId"))
        computer["policyId"] = policy_id
        policy = make_request(asset, f"{POLICY_OBJECT_ENDPOINT}/{policy_id}")
        if not policy:
            raise ActionFailure(f"Unable to find policy object with id {policy_id}")
        if values.get("policy_id") and computer.get("automaticPolicy"):
            raise ActionFailure(f"Can't update policy on computer {computer_id} if automaticPolicy set to True")  # noqa: S608
        if values.get("policy_id") and computer.get("localApproval"):
            raise ActionFailure(f"Can't update policy on computer {computer_id} if localApproval set to True")  # noqa: S608
        updated = make_request(asset, endpoint, method="PUT", data=computer)
        records = _response_rows(updated)
        message = "Computer object updated successfully"

    elif action_id == "list_policies":
        limit = validate_integer(values.get("limit"), "Limit", allow_zero=True, allow_minus_one_limit=True)
        offset = validate_integer(values.get("offset", 0), "Offset", allow_zero=True)
        query_params = {"limit": limit, "offset": offset}
        response = make_request(
            asset,
            POLICY_OBJECT_ENDPOINT,
            params={key: value for key, value in query_params.items() if value is not None},
        )
        if limit == -1:
            total = _response_count(response)
            summary["total"] = total
            message = f"Total: {total}"
        else:
            records = _response_rows(response, allow_object=False)
            summary["num_policies"] = len(records)
            message = f"Number of policies returned: {len(records)}"

    else:
        raise ActionFailure(f"Unsupported action identifier: {action_id}")

    _set_result(soar, message, summary_cls, summary)
    if action_id in {"_block_hash", "_unblock_hash"}:
        return [output_cls(**{**record, "view_hash": values["hash"], "view_message": message}) for record in (records or [{}])]
    if "sdk_status_column" in output_cls.model_fields:
        return [output_cls(**{**record, "sdk_status_column": "success"}) for record in records]
    return [output_cls(**record) for record in records]
