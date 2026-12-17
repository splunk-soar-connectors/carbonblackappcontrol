**Unreleased**

* Migrated the Carbon Black App Control connector to the Splunk SOAR SDK. This release requires Splunk SOAR 7.0.0 or later and supports Python 3.13 and 3.15.
* For count-only `list files`, replace references to the legacy data item `"count"` with `action_result.data.*.count` or `action_result.summary.total`. The result changes from `["count"]` to `[{"count": 42}]` for a total of 42.
* On an empty successful `block hash` or `unblock hash` response, the data list now includes the hash and message used by the view, for example `[{"view_hash": "…", "view_message": "Updated rule successfully"}]`. Playbooks can continue to check `action_result.status` for the write outcome.
* Added `make request` for authenticated requests to other endpoints on the configured App Control server.
