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

from ..app import Asset, app
from ..consts import FILE_CATALOG_ENDPOINT
from ..helper import make_request


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Validate the API token by querying the file catalog."""
    make_request(asset, FILE_CATALOG_ENDPOINT, params={"limit": -1})


test_connectivity.meta.description = "Validate the API Token by attempting to connect to the Device URL. This action runs a quick query on the device to check the connection and token"
test_connectivity.meta.verbose = "This action requires the following permission: <ul><li>View files</li></ul>"
