**Unreleased**

* Migrated the MISP connector to the Splunk SOAR SDK.
* The minimum supported Splunk SOAR version is now 7.0.0.
* Added the `make request` action for authenticated custom requests to MISP API endpoints.
* **Breaking Run Query output change:** Each event, object, or CSV record is returned as a separate data row. For example:
  * Event ID: `action_result.data.*.*.Event.id` → `action_result.data.*.Event.id`
  * Object ID: `action_result.data.*.*.Object.id` → `action_result.data.*.Object.id`
  * CSV column: `action_result.data.*.*.<column>` → `action_result.data.*.<column>`
