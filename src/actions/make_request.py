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
import json
import re
from typing import Any

from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from ..app import Asset, app
from ..consts import DEFAULT_TIMEOUT
from ..helper import request_response

HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
RESERVED_HEADERS = {"authorization", "connection", "content-length", "host", "proxy-authorization", "transfer-encoding", "x-auth-token"}


class RequestParams(MakeRequestParams):
    http_method: str = Param(required=True, value_list=HTTP_METHODS, description="HTTP method to use")
    endpoint: str = Param(required=True, description="Path relative to /api/bit9platform/v1, for example fileCatalog or computer/42")
    headers: str | None = Param(description="Optional JSON object of HTTP headers. Routing and authentication headers are set by the connector.")
    query_parameters: str | None = Param(description="Optional JSON object or URL query string, for example limit=10&offset=0")
    body: str | None = Param(description="Optional JSON object to send as the request body")
    timeout: int | None = Param(description="Request timeout in seconds. Omit to use the connector's default.")
    verify_ssl: bool | None = Param(description="TLS certificate verification. The asset setting takes precedence when verification is enabled.")


def _json_object(value: str, field_name: str) -> dict[str, Any]:
    try:
        decoded = json.loads(value)
    except ValueError as exc:
        raise ActionFailure(f"{field_name} must be a JSON object") from exc
    if not isinstance(decoded, dict):
        raise ActionFailure(f"{field_name} must be a JSON object")
    return decoded


@app.make_request()
def make_request(params: RequestParams, asset: Asset) -> MakeRequestOutput:
    """Send an authenticated request to the configured Carbon Black App Control API."""
    if not re.fullmatch(r"/?[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?", params.endpoint):
        raise ActionFailure("Endpoint must be a path within the App Control API, without a host or query string")
    method = params.http_method.upper()
    if method not in HTTP_METHODS:
        raise ActionFailure("Unsupported HTTP method")
    if params.timeout is not None and params.timeout <= 0:
        raise ActionFailure("Timeout must be a positive number of seconds")

    headers = _json_object(params.headers, "Headers") if params.headers else {}
    for name, value in headers.items():
        if name.lower() in RESERVED_HEADERS:
            raise ActionFailure("Headers must not override request routing or authentication")
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ActionFailure("Headers contains an invalid header name")
        if not isinstance(value, str) or not all(" " <= character <= "~" for character in value):
            raise ActionFailure("Header values must be printable ASCII strings")

    query = params.query_parameters
    if query and query.lstrip().startswith(("{", "[")):
        query = _json_object(query, "Query parameters")
    elif query:
        query = query.removeprefix("?")

    response = request_response(
        asset,
        f"/{params.endpoint.lstrip('/')}",
        method=method,
        params=query,
        data=_json_object(params.body, "Body") if params.body else None,
        headers=headers,
        timeout=params.timeout or DEFAULT_TIMEOUT,
        verify=asset.verify_server_cert or bool(params.verify_ssl),
    )
    body = response.text.replace(asset.api_token, "[redacted]") if asset.api_token else response.text
    return MakeRequestOutput(status_code=response.status_code, response_body=body)
