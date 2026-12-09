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
"""Cover IOC list metadata, IPv6 support, and validation inside SDK actions."""

import json
from importlib import import_module
from unittest.mock import Mock

import pytest
from pymisp import MISPEvent
from soar_sdk.exceptions import ActionFailure

from src import helper
from src.actions.add_attributes import UpdateEventParams
from src.actions.create_event import CreateEventParams
from src.app import app

IOC_FIELDS = (
    "source_ips",
    "dest_ips",
    "domains",
    "urls",
    "source_emails",
    "dest_emails",
)


@pytest.mark.parametrize("params_class", [CreateEventParams, UpdateEventParams])
def test_manifest_declares_ioc_lists_and_both_ip_versions(params_class):
    fields = params_class._to_json_schema()
    for field in IOC_FIELDS:
        assert fields[field]["allow_list"] is True
        assert fields[field]["data_type"] == "string"
    for field in ("source_ips", "dest_ips"):
        assert fields[field]["contains"] == ["ip", "ipv6"]
    for field in ("domains", "source_emails", "dest_emails", "urls"):
        assert "contains" not in fields[field]


@pytest.fixture
def attribute_requests(monkeypatch):
    submitted = []
    event_uuid = "11111111-1111-4111-8111-111111111111"

    def request(_asset, method, endpoint, *, payload=None, params=None):
        if method == "GET":
            return {"Event": {"id": "42", "info": "Example", "uuid": event_uuid}}
        if endpoint == "/events/add":
            return {
                "Event": dict(
                    payload["Event"], id="42", uuid=event_uuid, attribute_count="0"
                )
            }
        assert endpoint == f"/events/edit/{event_uuid}"
        row = payload["Attribute"][-1]
        submitted.append(row.copy())
        row.update(id=str(len(submitted)), event_id="42")
        return {"Event": payload}

    monkeypatch.setattr(helper, "request", request)
    monkeypatch.setattr(import_module("src.actions.add_attributes"), "request", request)

    class FakeMISP:
        def add_event(self, event, *, pythonify):
            assert pythonify is True
            response = request(
                None,
                "POST",
                "/events/add",
                payload={"Event": json.loads(event.to_json())},
            )
            result = MISPEvent()
            result.load(response.get("Event", response))
            return result

        def get_event(self, *, event, pythonify):
            assert event == 42
            assert pythonify is True
            result = MISPEvent()
            result.load(
                {
                    "id": "42",
                    "info": "Example",
                    "uuid": event_uuid,
                    "Attribute": [],
                }
            )
            return result

        def update_event(self, candidate, *, pythonify):
            assert pythonify is True
            event_data = json.loads(candidate.to_json())
            row = event_data["Attribute"][-1]
            submitted.append(row.copy())
            row.update(
                id=str(len(submitted)),
                event_id="42",
                distribution="5",
                object_id="0",
                sharing_group_id="0",
                timestamp="1",
            )
            result = MISPEvent()
            result.load(event_data)
            return result

        def tag(self, event_identifier, tag, *, local):
            return request(
                None,
                "POST",
                "/tags/attachTagToObject",
                payload={
                    "uuid": str(event_identifier),
                    "tag": tag,
                    "local": local,
                },
            )

    monkeypatch.setattr(
        import_module("src.actions.add_attributes"),
        "pymisp_client",
        lambda _asset: FakeMISP(),
    )
    monkeypatch.setattr(
        import_module("src.actions.create_event"),
        "pymisp_client",
        lambda _asset: FakeMISP(),
    )
    return submitted


IP_CASES = [
    ("2001:db8::1", ["2001:db8::1"]),
    ("2001:db8::1,192.0.2.1,192.0.2.2", ["2001:db8::1", "192.0.2.1", "192.0.2.2"]),
    ("192.0.2.1,192.0.2.1", ["192.0.2.1", "192.0.2.1"]),
    (",,,,,192.0.2.1", ["192.0.2.1"]),
    ("192.0.2.1,,,,,", ["192.0.2.1"]),
    ("192.0.2.1,,,,,192.0.2.2", ["192.0.2.1", "192.0.2.2"]),
]
EMAILS = [
    '"xyz.test.@.test.com"@domain.com',
    "example-abc@abc-domain.com",
    "example@s.solutions",
    "id-with-dash@domain.com",
    "#!$%&'*+-/=?^_{}|~@domain.org",
]
VALID_CASES = [
    (field, value, expected)
    for field in ("source_ips", "dest_ips")
    for value, expected in IP_CASES
] + [
    ("domains", ",,,,,example.com", ["example.com"]),
    ("domains", ",,,,www.test99.com", ["www.test99.com"]),
    ("urls", ",,,,,https://example.com", ["https://example.com"]),
    ("urls", ",,,,,,https://www.google.com", ["https://www.google.com"]),
    (
        "urls",
        ",,,,,https://example.com,,,,https://example.org",
        ["https://example.com", "https://example.org"],
    ),
    ("source_emails", ",,,,abcd1@test.com", ["abcd1@test.com"]),
    ("dest_emails", ",,,,abcd1@test.com", ["abcd1@test.com"]),
    ("source_emails", ",\t".join(EMAILS), EMAILS),
    ("dest_emails", ",\t".join(EMAILS), EMAILS),
]
JSON_IOC_ALIAS_CASES = [
    ("source_ips", "ip-src", "192.0.2.1"),
    ("dest_ips", "ip-dst", "192.0.2.2"),
    ("domains", "domain", "example.com"),
    ("urls", "url", "https://example.com"),
    ("source_emails", "email-src", "source@example.com"),
    ("dest_emails", "email-dst", "destination@example.com"),
]


@pytest.mark.parametrize("module_name", ["add_attributes", "create_event"])
@pytest.mark.parametrize(("field", "value", "expected"), VALID_CASES)
def test_ioc_lists_reach_misp_as_individual_attributes(
    attribute_requests, module_name, field, value, expected
):
    module = import_module(f"src.actions.{module_name}")
    if module_name == "add_attributes":
        params = UpdateEventParams(event_id=42, to_ids=False, **{field: value})
        action = module.add_attributes
    else:
        params = CreateEventParams(add_attributes=True, to_ids=False, **{field: value})
        action = module.create_event

    action(params, Mock(), Mock())

    assert [row["value"] for row in attribute_requests] == expected
    assert all(row["to_ids"] is False for row in attribute_requests)


@pytest.mark.parametrize("module_name", ["add_attributes", "create_event"])
@pytest.mark.parametrize(("json_key", "attribute_type", "value"), JSON_IOC_ALIAS_CASES)
def test_json_ioc_aliases_are_normalized_and_saved(
    attribute_requests, module_name, json_key, attribute_type, value
):
    module = import_module(f"src.actions.{module_name}")
    json_input = json.dumps({json_key: [value]})
    if module_name == "add_attributes":
        params = UpdateEventParams(event_id=42, json=json_input)
        action = module.add_attributes
    else:
        params = CreateEventParams(add_attributes=True, json=json_input)
        action = module.create_event

    result = action(params, Mock(), Mock())

    saved_rows = [row for row in result if getattr(row, "type", None)]
    assert [(row.type, row.value) for row in saved_rows] == [(attribute_type, value)]
    assert [(row["type"], row["value"]) for row in attribute_requests] == [
        (attribute_type, value)
    ]


@pytest.mark.parametrize("field", IOC_FIELDS)
def test_separator_only_update_has_no_attributes(attribute_requests, field):
    module = import_module("src.actions.add_attributes")
    params = UpdateEventParams(event_id=42, **{field: ",,,,,"})

    with pytest.raises(ActionFailure, match="Please provide at least one attribute"):
        module.add_attributes(params, Mock(), Mock())

    assert attribute_requests == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_ips", "192.0.2.1,999.1.1.1"),
        ("dest_ips", "2001:db8::1,2001:invalid"),
        ("urls", "https://example.com,invalid"),
        ("source_emails", "user@example.com,invalid"),
        ("dest_emails", "user@example.com,invalid"),
        ("domains", "example.com,bad@domain"),
    ],
)
def test_invalid_ioc_still_fails_before_writing(attribute_requests, field, value):
    module = import_module("src.actions.add_attributes")
    params = UpdateEventParams(event_id=42, **{field: value})

    with pytest.raises(ActionFailure, match=field):
        module.add_attributes(params, Mock(), Mock())

    assert attribute_requests == []


@pytest.mark.parametrize(
    ("inputs", "expected"),
    [
        ({"urls": ",,,,,"}, "Please provide at least one attribute"),
        ({"source_ips": "999.1.1.1"}, "'source_ips'"),
    ],
)
def test_expected_validation_failure_uses_sdk_error_result(
    monkeypatch, attribute_requests, inputs, expected
):
    add_result = Mock()
    monkeypatch.setattr(app.actions_manager, "add_result", add_result)

    success = app.get_actions()["add_attributes"](
        UpdateEventParams(event_id=42, **inputs), soar=Mock(), asset=Mock()
    )

    assert success is False
    result = add_result.call_args.args[0]
    assert expected in result.get_message()
    assert "Traceback" not in result.get_message()
    assert attribute_requests == []
