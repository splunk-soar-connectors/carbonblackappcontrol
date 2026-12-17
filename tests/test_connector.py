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
# ruff: noqa: S101, PLR2004
import json
from unittest.mock import Mock

import httpx2 as httpx
import pytest
from pydantic import ValidationError

from src.app import Asset, app
from src.consts import ADDED_BY_PHANTOM

FILE_HASH = "a" * 64
ASSET_TOKEN = "fixture-token"  # noqa: S105


@pytest.fixture
def run_action(monkeypatch):
    """Run a registered action and capture its actual SDK ActionResult."""
    manager = app.actions_manager
    capture_result = Mock()
    capture_exception = Mock()
    monkeypatch.setattr(manager, "add_result", capture_result)
    monkeypatch.setattr(manager, "add_exception", capture_exception)
    capture_vault = Mock(return_value="vault-id")

    def run(identifier, params, responses, *, config=None):
        requests = []
        client_options = []
        response_iter = iter(responses)
        httpx_client = httpx.Client

        def respond(request):
            requests.append(request)
            response = next(response_iter)
            if isinstance(response, Exception):
                raise response
            return response

        def connect(**kwargs):
            client_options.append(kwargs.copy())
            return httpx_client(transport=httpx.MockTransport(respond), **kwargs)

        capture_result.reset_mock()
        soar = Mock()
        soar.get_message.return_value = ""
        soar.get_summary.return_value = None
        soar.set_message.side_effect = lambda message: setattr(soar.get_message, "return_value", message)
        soar.set_summary.side_effect = lambda summary: setattr(soar.get_summary, "return_value", summary)
        soar.get_executing_container_id.return_value = 17
        soar.vault.create_attachment = capture_vault
        asset = Asset(base_url="https://appcontrol.example/", api_token=ASSET_TOKEN, **(config or {}))
        action = manager.get_action(identifier)
        parsed = action.params_class.model_validate(params) if params is not None else None
        with monkeypatch.context() as mock_http:
            mock_http.setattr(httpx, "Client", connect)
            if identifier == "test_connectivity":
                mock_http.setattr(type(app), "asset", property(lambda _: asset))
                action(None, soar=soar)
            else:
                action(parsed, soar=soar, asset=asset)
        capture_result.assert_called_once()
        capture_exception.assert_not_called()
        return capture_result.call_args.args[0], requests, client_options

    run.vault = capture_vault
    return run


@pytest.mark.parametrize(
    "target", ["https://other.example/v1/check", "http://appcontrol.example/v1/check", "https://appcontrol.example:444/v1/check"]
)
def test_redirect_cannot_forward_the_token(run_action, target):
    result, requests, _ = run_action("hunt_file", {"hash": FILE_HASH}, [httpx.Response(307, headers={"location": target})])

    assert not result.get_status()
    assert "different origin" in result.get_message()
    assert result.get_param()["hash"] == FILE_HASH
    assert len(requests) == 1
    assert requests[0].headers["X-Auth-Token"] == ASSET_TOKEN


def test_connectivity_follows_same_origin_redirect(run_action):
    result, requests, options = run_action(
        "test_connectivity",
        None,
        [httpx.Response(307, headers={"location": "/api/bit9platform/v1/fileCatalog?limit=-1"}), httpx.Response(200, json={"count": 2})],
        config={"verify_server_cert": True},
    )

    assert result.get_status()
    assert options[0]["verify"] is True
    assert [request.url.params["limit"] for request in requests] == ["-1", "-1"]
    assert all(request.headers["X-Auth-Token"] == ASSET_TOKEN for request in requests)


@pytest.mark.parametrize(
    ("identifier", "expected_data"),
    [("list_files", [{"count": 0}]), ("list_policies", [])],
)
def test_count_only_preserves_structured_total(run_action, identifier, expected_data):
    result, requests, _ = run_action(identifier, {"limit": -1}, [httpx.Response(200, json={"count": 0})])

    assert result.get_status()
    assert result.get_summary()["total"] == 0
    assert result.get_data() == expected_data
    assert requests[0].url.params["limit"] == "-1"


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({}, {"offset": "0"}),
        ({"limit": 0, "offset": 0}, {"limit": "0", "offset": "0"}),
        ({"limit": "9007199254740993", "offset": "2"}, {"limit": "9007199254740993", "offset": "2"}),
    ],
)
def test_list_policies_sends_precise_values(run_action, params, expected):
    result, requests, options = run_action("list_policies", params, [httpx.Response(200, json=[{"id": 1}, {"id": 2, "name": None}])])

    assert result.get_status()
    assert result.get_data() == [{"id": 1}, {"id": 2, "name": None}]
    assert result.get_summary()["num_policies"] == 2
    assert dict(requests[0].url.params) == expected
    assert options[0]["verify"] is False


def test_list_policies_rejects_fractional_values(run_action):
    with pytest.raises(ValidationError, match="valid integer"):
        run_action("list_policies", {"limit": 1.5}, [])


def test_invalid_count_is_an_action_failure(run_action):
    result, _, _ = run_action("list_policies", {"limit": -1}, [httpx.Response(200, json={"not_count": 0})])

    assert not result.get_status()
    assert result.get_param()["limit"] == -1
    assert "valid result count" in result.get_message()


def test_get_system_info_empty_is_zero_endpoints(run_action):
    result, requests, _ = run_action("get_system_info", {"id": "2", "ip_hostname": "unused"}, [httpx.Response(204)])

    assert result.get_status()
    assert result.get_message() == "Total endpoints: 0"
    assert result.get_summary()["total_endpoints"] == 0
    assert result.get_data() == []
    assert requests[0].url.path.endswith("/computer/2")


def test_get_fileinstances_preserves_message_and_repeated_filters(run_action):
    result, requests, _ = run_action(
        "get_fileinstances",
        {"computer_id": 1, "filecatalog_id": 2},
        [httpx.Response(200, json=[{"id": 3}, {"id": 4}])],
    )

    assert result.get_status()
    assert result.get_message() == "Fetched file instance successfully"
    assert [row["id"] for row in result.get_data()] == [3, 4]
    assert requests[0].url.params.get_list("q") == ["computerId:1", "fileCatalogId:2"]


@pytest.mark.parametrize(("status", "description"), [(0, "Scheduled"), (99, "Unknown (99)")])
def test_analysis_preserves_submitted_ids(run_action, status, description):
    result, requests, _ = run_action(
        "analyze_file",
        {"computer_id": 1, "file_id": 2, "connector_id": 3, "target_type": "example"},
        [httpx.Response(200, json=[{"id": 4, "analysisStatus": status}, {"id": 5}])],
    )

    assert result.get_status()
    assert result.get_message() == f"Analysis status: {description}"
    assert [row["id"] for row in result.get_data()] == [4, 5]
    assert result.get_summary()["analysis_status"] == status
    assert [request.method for request in requests] == ["POST"]


def test_unknown_upload_status_retains_accepted_record(run_action):
    result, requests, _ = run_action("upload_file", {"computer_id": 0, "file_id": 2}, [httpx.Response(200, json={"id": 4, "uploadStatus": 99})])

    assert not result.get_status()
    assert "accepted the upload request" in result.get_message()
    assert result.get_data() == [{"id": 4, "uploadStatus": 99}]
    assert result.get_summary()["upload_status"] == 99
    assert result.get_param()["computer_id"] == 0
    assert [request.method for request in requests] == ["POST"]


@pytest.mark.parametrize("identifier", ["_block_hash", "_unblock_hash"])
def test_empty_rule_write_returns_view_fields_without_fabricating_vendor_fields(run_action, identifier):
    rule = {"id": 23, "description": ADDED_BY_PHANTOM, "fileState": 3 if identifier == "_unblock_hash" else 1}
    result, requests, _ = run_action(
        identifier,
        {"hash": FILE_HASH},
        [httpx.Response(200, json=[]), httpx.Response(200, json=[rule]), httpx.Response(204)],
    )

    assert result.get_status()
    assert [request.method for request in requests] == ["GET", "GET", "POST"]
    assert json.loads(requests[-1].content)["fileCatalogId"] == 0
    assert result.get_data() == [{"view_hash": FILE_HASH, "view_message": result.get_message()}]


@pytest.mark.parametrize(
    ("identifier", "params", "initial", "expected_update"),
    [
        (
            "update_computer",
            {"computer_id": 1, "prioritized": False},
            [{"id": 1, "policyId": 2, "prioritized": True}, {"id": 2}],
            {"prioritized": False},
        ),
        ("update_fileinstance", {"instance_id": 1, "local_state": "approved"}, [{"id": 1, "localState": 1}], {"localState": "2"}),
    ],
)
def test_empty_put_does_not_return_the_request_as_data(run_action, identifier, params, initial, expected_update):
    responses = [httpx.Response(200, json=record) for record in initial] + [httpx.Response(204)]
    result, requests, _ = run_action(identifier, params, responses)

    assert result.get_status()
    assert result.get_data() == []
    assert requests[-1].method == "PUT"
    assert expected_update.items() <= json.loads(requests[-1].content).items()


@pytest.mark.parametrize("content_type", ["application/octet-stream", "Application/Zip; name=file.zip"])
def test_get_file_preserves_binary_and_vault_result(run_action, content_type):
    result, requests, _ = run_action(
        "get_file",
        {"file_id": 3},
        [
            httpx.Response(200, json={"fileName": "file.bin"}),
            httpx.Response(200, headers={"Content-Type": content_type}, content=b"\x00\xff"),
        ],
    )

    assert result.get_status()
    assert result.get_data() == [{"file_name": "file.bin", "vault_id": "vault-id"}]
    assert requests[-1].url.params["downloadFile"] == "true"
    run_action.vault.assert_called_once_with(container_id=17, file_content=b"\x00\xff", file_name="file.bin")


@pytest.mark.parametrize(
    ("status_code", "content_type", "body"),
    [
        (200, "text/html", b"<html>Authentication required</html>"),
        (200, "application/json", b'{"message":"Upload not ready"}'),
        (204, "application/octet-stream", b""),
        (206, "application/octet-stream", b"partial"),
    ],
)
def test_get_file_rejects_responses_that_are_not_a_complete_download(run_action, status_code, content_type, body):
    result, _, _ = run_action(
        "get_file",
        {"file_id": 3},
        [
            httpx.Response(200, json={"fileName": "file.bin"}),
            httpx.Response(status_code, headers={"Content-Type": content_type}, content=body),
        ],
    )

    assert not result.get_status()
    assert result.get_param()["file_id"] == 3
    assert "complete binary file" in result.get_message()
    assert result.get_data() == []
    run_action.vault.assert_not_called()


def test_hunt_file_retains_raw_values_and_skips_missing_id(run_action):
    row = {"id": 3, "computerId": {"id": 1, "name": None}, "other": {"values": [None]}}
    params = {"hash": FILE_HASH}
    result, _, _ = run_action("hunt_file", params, [httpx.Response(200, json=[row])])
    missing_id, _, _ = run_action("hunt_file", params, [httpx.Response(200, json=[{"fileName": "candidate"}])])

    assert result.get_status()
    assert result.get_data() == [row]
    assert missing_id.get_status()
    assert missing_id.get_data() == []
    assert missing_id.get_summary()["prevalence"] == 0


def test_api_error_omits_the_token_and_preserves_params(run_action):
    result, _, _ = run_action("get_file", {"file_id": 3}, [httpx.Response(401, json={"error": f"Rejected {ASSET_TOKEN}"})])

    assert not result.get_status()
    assert result.get_param()["file_id"] == 3
    assert ASSET_TOKEN not in result.get_message()
    assert "401" in result.get_message()
    assert "permissions" in result.get_message()
    run_action.vault.assert_not_called()


def test_generic_request_uses_asset_origin_and_returns_vendor_status(run_action):
    result, requests, options = run_action(
        "make_request",
        {
            "endpoint": "/fileCatalog",
            "http_method": "POST",
            "query_parameters": '{"q":["one","two"]}',
            "headers": '{"X-Example":"example"}',
            "body": '{"id":2}',
            "verify_ssl": False,
            "timeout": 7,
        },
        [httpx.Response(409, json={"error": "conflict"})],
        config={"verify_server_cert": True},
    )

    assert result.get_status()
    assert result.get_data() == [{"status_code": 409, "response_body": '{"error":"conflict"}'}]
    request = requests[0]
    assert request.url.path == "/api/bit9platform/v1/fileCatalog"
    assert request.url.params.get_list("q") == ["one", "two"]
    assert request.headers["X-Auth-Token"] == ASSET_TOKEN
    assert request.headers["X-Example"] == "example"
    assert json.loads(request.content) == {"id": 2}
    assert options[0]["verify"] is True
    assert options[0]["timeout"] == 7


def test_generic_request_merges_endpoint_and_action_query_parameters(run_action):
    result, requests, _ = run_action(
        "make_request",
        {
            "endpoint": "fileInstance?q=computerId%3A1&limit=1",
            "http_method": "GET",
            "query_parameters": '{"q":"fileCatalogId:2","offset":0}',
        },
        [httpx.Response(200, json=[{"id": 3}])],
    )

    assert result.get_status()
    assert result.get_data() == [{"status_code": 200, "response_body": '[{"id":3}]'}]
    assert requests[0].url.path == "/api/bit9platform/v1/fileInstance"
    assert requests[0].url.params.get_list("q") == ["computerId:1", "fileCatalogId:2"]
    assert requests[0].url.params["limit"] == "1"
    assert requests[0].url.params["offset"] == "0"


@pytest.mark.parametrize(
    ("headers", "body"),
    [(None, '[{"id": 2}]'), ('{"content-type":"application/x-www-form-urlencoded"}', "name=example&value=two%20words")],
)
def test_generic_request_passes_json_arrays_and_non_json_bodies(run_action, headers, body):
    result, requests, _ = run_action(
        "make_request",
        {"endpoint": "example.v2", "http_method": "PATCH", "body": body, "headers": headers},
        [httpx.Response(202, text="accepted")],
    )

    assert result.get_data() == [{"status_code": 202, "response_body": "accepted"}]
    assert requests[0].method == "PATCH"
    assert requests[0].url.path == "/api/bit9platform/v1/example.v2"
    expected_content_type = json.loads(headers)["content-type"] if headers else "application/json"
    assert requests[0].headers["Content-Type"] == expected_content_type
    assert requests[0].content == body.encode()


@pytest.mark.parametrize(
    "overrides",
    [
        {"endpoint": "https://other.example"},
        {"endpoint": "//other.example"},
        {"endpoint": "fileCatalog/../admin"},
        {"endpoint": "fileCatalog/%2e%2e/admin"},
        {"endpoint": "fileCatalog?limit=1#fragment"},
        {"headers": '{"Host":"other.example"}'},
        {"headers": '{"x-auth-token":"override"}'},
        {"headers": '{"X-Example":"line\\nnewline"}'},
        {"body": "not-json"},
        {"timeout": 0},
    ],
)
def test_generic_request_rejects_unsafe_or_invalid_input(run_action, overrides):
    result, requests, _ = run_action("make_request", {"endpoint": "fileCatalog", "http_method": "GET", **overrides}, [])

    assert not result.get_status()
    assert requests == []


def test_file_list_rejects_a_non_list_success_body(run_action):
    result, _, _ = run_action("list_files", {}, [httpx.Response(200, json={"error": "missing file list"})])

    assert not result.get_status()
    assert result.get_data() == []
    assert "Expected a list of objects" in result.get_message()


def test_hash_view_receives_failed_and_successful_rows_with_the_right_hash(run_action):
    from soar_sdk.action_results import PermissiveActionOutput

    from src.views import hash_view

    other_hash = "b" * len(FILE_HASH)
    missing, missing_requests, _ = run_action("_unblock_hash", {"hash": FILE_HASH}, [httpx.Response(200, json=[]), httpx.Response(200, json=[])])
    updated, _, _ = run_action(
        "_block_hash", {"hash": other_hash}, [httpx.Response(200, json=[]), httpx.Response(200, json=[]), httpx.Response(204)]
    )
    assert not missing.get_status()
    assert all(request.method == "GET" for request in missing_requests)
    assert updated.get_status()
    outputs = [PermissiveActionOutput(**row) for result in (missing, updated) for row in result.get_data()]

    results = hash_view.__wrapped__(outputs)["results"]

    assert [(row["hash"], row["message"]) for row in results] == [
        (FILE_HASH, missing.get_message()),
        (other_hash, updated.get_message()),
    ]
    assert hash_view.__wrapped__([]) == {"results": []}
