### Upgrading an existing asset

The SDK connector requires Splunk SOAR 7.0.0 or later and uses Python 3.13 or 3.15. Deployments configured to run this connector on Python 3.14 must switch to a supported runtime. Existing assets keep the same server URL, token, and certificate verification settings.

For count-only `list files` calls (`limit=-1`), read `action_result.summary.total` or `action_result.data.*.count`. Previously the result data contained the literal key `count` as a string. Count-only `list policies` publishes the total at `action_result.summary.total`.

For `block hash` and `unblock hash`, the custom view reads `action_result.data.*.view_hash` and `action_result.data.*.view_message`. On a successful write with an empty API response, the connector returns a row with only those fields. Use the action status to check whether the write succeeded.

The `make request` action uses the asset's server and token for any endpoint under `/api/bit9platform/v1`. Enter a relative path such as `computer/42` or `policy?limit=1`. You can also pass filters as a JSON object or query string in the `query_parameters` field. Request bodies default to JSON. For other formats, set `Content-Type` in the `headers` field. The vendor's HTTP status and response text are available in `action_result.data.*.status_code` and `action_result.data.*.response_body`.
