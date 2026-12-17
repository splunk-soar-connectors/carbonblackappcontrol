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
from __future__ import annotations

import re
from collections.abc import Callable
from functools import wraps
from typing import TYPE_CHECKING, Any

import httpx2 as httpx

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionResult
from soar_sdk.auth import StaticTokenAuth
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Params

from .consts import API_URI, DEFAULT_TIMEOUT, FILE_CATALOG_ENDPOINT, FILE_RULE_ENDPOINT

if TYPE_CHECKING:
    from .app import Asset


HTTP_SUCCESS_MIN = 200
HTTP_SUCCESS_MAX = 299
HTTP_UNAUTHORIZED = 401


def request_response(  # noqa: PLR0913
    asset: Any,
    endpoint: str,
    *,
    method: str = "GET",
    params: str | dict[str, Any] | httpx.QueryParams | None = None,
    data: Any = None,
    content: str | None = None,
    headers: httpx.Headers | None = None,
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
            return client.request(method, url, params=params, json=data, content=content, headers=request_headers)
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
    raw_response: bool = False,
) -> Any:
    """Call the Carbon Black App Control API and parse the response."""
    response = request_response(asset, endpoint, method=method, params=params, data=data)
    if not HTTP_SUCCESS_MIN <= response.status_code <= HTTP_SUCCESS_MAX:
        detail = response.text.replace(asset.api_token, "[redacted]") if asset.api_token else response.text
        detail = detail[:1000]
        if response.status_code == HTTP_UNAUTHORIZED:
            detail += ". Please verify the user has been configured with the required permissions as mentioned in the action documentation."
        raise ActionFailure(f"API failed, Status code: {response.status_code}, Detail: {detail}")

    if raw_response:
        return response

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
    records = response_rows(response, allow_object=False)
    return records[0] if records else None


def get_rules_for_hash(asset: Any, file_hash: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    catalog = get_file_catalog(asset, file_hash)
    rules = response_rows(make_request(asset, FILE_RULE_ENDPOINT, params={"q": f"hash:{file_hash}"}), allow_object=False)
    if rules:
        return rules, catalog
    if not catalog or not catalog.get("id"):
        return [], catalog
    rules = response_rows(make_request(asset, FILE_RULE_ENDPOINT, params={"q": f"fileCatalogId:{catalog['id']}"}), allow_object=False)
    return rules, catalog


def response_rows(response: Any, *, allow_object: bool = True) -> list[dict[str, Any]]:
    if response is None:
        return []
    if allow_object and isinstance(response, dict):
        return [response]
    if isinstance(response, list) and all(isinstance(row, dict) for row in response):
        return response
    expected = "an object or a list of objects" if allow_object else "a list of objects"
    raise ActionFailure(f"App Control returned an unexpected response. Expected {expected}.")


def response_count(response: Any) -> int:
    if not isinstance(response, dict) or type(response.get("count")) is not int or response["count"] < 0:
        raise ActionFailure("App Control did not return a valid result count")
    return response["count"]


def preserve_action_failure(*, status_summary: bool = False, show_hash: bool = False):
    """Keep resolved parameters and display fields on expected SDK action failures."""

    def decorate[ParamsT: Params, ResultT](action: Callable[[ParamsT, SOARClient, Asset], ResultT]):
        @wraps(action)
        def wrapped(params: ParamsT, soar: SOARClient, asset: Asset) -> ResultT | ActionResult:
            try:
                return action(params, soar, asset)
            except ActionFailure as exc:
                values = params.model_dump(by_alias=True, exclude_none=True)
                result = ActionResult(status=False, message=exc.message, param=values)
                if status_summary:
                    result.set_summary({"sdk_status_column": "failed"})
                if show_hash and hash_type(values["hash"]):
                    result.add_data({"view_hash": values["hash"], "view_message": exc.message})
                return result

        return wrapped

    return decorate
