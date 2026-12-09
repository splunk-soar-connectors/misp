## Port Information

The app communicates with the MISP server over HTTP or HTTPS. The default ports are:

| Service | Transport | Port |
|---------|-----------|------|
| HTTP | TCP | 80 |
| HTTPS | TCP | 443 |

## Additional Usage Notes

### MISP Enumerated Values

MISP uses the following integer values for event fields:

| Field | Value | Meaning |
|-------|-------|---------|
| Distribution | 0 | Your organization only |
| Distribution | 1 | This community only |
| Distribution | 2 | Connected communities |
| Distribution | 3 | All communities |
| Distribution | 4 | Sharing group |
| Distribution | 5 | Inherit |
| Threat level | 1 | High |
| Threat level | 2 | Medium |
| Threat level | 3 | Low |
| Threat level | 4 | Undefined |
| Analysis | 0 | Initial |
| Analysis | 1 | Ongoing |
| Analysis | 2 | Completed |

### Attribute Input

For IOC list inputs, empty entries between separators are discarded before the connector validates
the remaining values. Domain, email, and URL inputs omit SOAR's CEF validator because it runs before
normalization and rejects empty entries; the connector validates those values after splitting.

For **create event** and **update event**, the `json` parameter accepts either a mapping of MISP
attribute types to values or a list of attribute objects containing `type` and `value`.
JSON mappings also accept the legacy IOC input names: `source_ips` maps to `ip-src`, `dest_ips` to
`ip-dst`, `domains` to `domain`, `urls` to `url`, `source_emails` to `email-src`, and `dest_emails`
to `email-dst`.

**Note:**

- The value of the attribute passed in the 'json' action parameter of **'create event'** and
  **'update event'** will be treated as a list if a list is specified. If a string is specified
  then a list will be created by splitting the string by comma (,). For example:

  - json: {"email_body": ["body 1", "body 2"], "ip-dst": "8.8.8.8, 12.4.6.34"}

  The value of the 'email_body' will be considered a list and the value of the 'ip-dst' will be
  converted to a list having two elements(["8.8.8.8", "12.4.6.34"]).

A JSON attribute rejected by MISP is reported in `summary.errors`. **Create Event** can still succeed
and return the event ID when all JSON attributes are rejected. **Update Event** fails if no
attribute is accepted and there are no tags to add. Other write errors fail the action; if some
attributes were added before a later failure, the action returns those successful rows with the
failure.

In **create event**, the event may already have been created when adding its attributes or tags
fails. In that case, the action fails while retaining the created event in its output.

In **run query**, each event or object JSON result and each CSV record is returned as a separate
data item. Event fields use paths such as `action_result.data.*.Event.id`; object fields use paths
such as `action_result.data.*.Object.id`. CSV columns are dynamic and appear directly on each data
item. Event paths change from `action_result.data.*.*.Event.id` to `action_result.data.*.Event.id`;
object paths change from `action_result.data.*.*.Object.id` to
`action_result.data.*.Object.id`; CSV paths change from `action_result.data.*.*.<column>` to
`action_result.data.*.<column>`. Use a list in the `other` JSON object to keep a comma-containing
tag as one value:

```json
{"tags": ["tag1, tag11", "tag_2"]}
```

### Custom Requests

For custom MISP API requests, `query_parameters` accepts a JSON object or a query string.
Repeated keys and values are retained when combined with the endpoint query.

Any received HTTP response yields a successful SOAR action result. Use
`action_result.data.*.status_code` to check the HTTP status and `response` to read the body.

### Malware Sample Downloads

When **get attributes** is run with `download_samples` enabled, malware-sample attributes are
decrypted and the sample files are added to the SOAR Vault.
