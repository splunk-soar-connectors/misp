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
"""Regression coverage for SDK serialization of MISP action results."""

import json
from importlib import import_module
from unittest.mock import Mock

import pytest
from pydantic import ValidationError
from soar_sdk.app import App

from src.actions.add_attributes import UpdateEventOutput
from src.actions.create_event import CreateAttributeRow, CreateEventRow
from src.actions.run_query import RunQueryOutput
from src.helper import output


@pytest.mark.parametrize(
    ("output_model", "payload"),
    [
        (
            RunQueryOutput,
            {
                "Attribute": [{"id": "123", "value": "192.0.2.1"}],
                "attribute_count": "1",
            },
        ),
        (RunQueryOutput, {"Attribute": [], "attribute_count": "0"}),
        (
            CreateEventRow,
            {
                "created_event_id": "2020",
                "id": "2020",
                "info": "test",
                "threat_level_id": "1",
                "distribution": "0",
                "attribute_count": "0",
                "Tag": [{"name": "test"}],
            },
        ),
        (
            CreateAttributeRow,
            {
                "id": "123",
                "event_id": "2020",
                "category": "Network activity",
                "type": "ip-src",
                "value": "192.0.2.1",
            },
        ),
    ],
    ids=[
        "query-attributes",
        "empty-attributes",
        "created-event",
        "created-attribute",
    ],
)
def test_vendor_outputs_serialize_through_sdk(output_model, payload):
    """The SDK must serialize raw vendor rows without recursion or data changes."""
    expected = json.loads(json.dumps(payload))
    manager = Mock()

    success = App._adapt_action_result([output(output_model, payload)], manager)

    assert success is True
    result = manager.add_result.call_args.args[0]
    assert json.loads(json.dumps(result.get_data())) == [expected]


@pytest.mark.parametrize(
    "event_rows",
    [
        [{"Event": {"id": "2020", "Object": [{"custom": {"value": "test"}}]}}],
        [],
    ],
    ids=["events", "empty"],
)
def test_query_event_list_preserves_legacy_nesting(monkeypatch, event_rows):
    module = import_module("src.actions.run_query")
    monkeypatch.setattr(
        module, "_request_query_page", Mock(side_effect=[{"response": event_rows}, []])
    )
    manager = Mock()
    result = module.run_query(
        module.RunQueryParams(controller="events"), Mock(), Mock()
    )

    assert App._adapt_action_result(result, manager)
    data = manager.add_result.call_args.args[0].get_data()
    assert json.loads(json.dumps(data)) == [event_rows]


def test_query_manifest_preserves_legacy_event_datapaths():
    paths = {field["data_path"] for field in RunQueryOutput._to_json_schema()}
    event_prefix = "action_result.data.*.*.Event."
    assert sum(path.startswith(event_prefix) for path in paths) == 103
    assert {
        f"{event_prefix}{path}"
        for path in (
            "id",
            "Attribute.*.value",
            "Object.*.Attribute.*.value",
            "Object.*.meta-category",
            "Org.local",
            "RelatedEvent.*.Event.Orgc.uuid",
            "Tag.*.name",
        )
    } <= paths
    assert "action_result.data.*.Attribute.*.id" in paths


@pytest.mark.parametrize(
    ("flag", "expected"),
    [(False, False), (0, False), ("0", False), (True, True), (1, True), ("1", True)],
    ids=["false", "zero", "zero-string", "true", "one", "one-string"],
)
def test_update_event_serializes_flags_as_booleans(flag, expected):
    row = {
        "id": "123",
        "event_id": "2020",
        "deleted": flag,
        "disable_correlation": flag,
        "to_ids": flag,
    }

    result = output(UpdateEventOutput, row).model_dump(exclude_unset=True)

    assert result["deleted"] is expected
    assert result["disable_correlation"] is expected
    assert result["to_ids"] is expected


def test_tag_only_update_keeps_existing_result_keys():
    manager = Mock()
    assert App._adapt_action_result(
        [output(UpdateEventOutput, {"event_id": "2020"})], manager
    )
    assert manager.add_result.call_args.args[0].get_data() == [
        {
            "id": None,
            "value": None,
            "event_id": "2020",
            "category": None,
            "distribution": None,
            "object_id": None,
            "sharing_group_id": None,
            "timestamp": None,
            "type": None,
            "uuid": None,
        }
    ]


@pytest.mark.parametrize(
    ("model", "row", "field"),
    [
        (
            CreateEventRow,
            {
                "created_event_id": "42",
                "id": "42",
                "info": "Test",
                "threat_level_id": "1",
                "distribution": [],
                "attribute_count": "0",
            },
            "distribution",
        ),
        (
            CreateAttributeRow,
            {
                "id": "1",
                "event_id": "42",
                "category": [],
                "type": "comment",
                "value": "Example",
            },
            "category",
        ),
        (UpdateEventOutput, {"event_id": "42", "deleted": 2}, "deleted"),
    ],
)
def test_fixed_output_rejects_invalid_known_fields(model, row, field):
    with pytest.raises(ValidationError, match=field):
        output(model, row)
