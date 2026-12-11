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

    success = App._adapt_action_result([output_model(**payload)], manager)

    assert success is True
    result = manager.add_result.call_args.args[0]
    assert json.loads(json.dumps(result.get_data())) == [expected]


def test_query_event_list_returns_one_typed_row_per_event(monkeypatch):
    module = import_module("src.actions.run_query")
    event_rows = [
        {"Event": {"id": "2020", "Object": [{"custom": {"value": "test"}}]}},
        {"id": "2021"},
    ]
    monkeypatch.setattr(
        module, "_request_query_page", Mock(side_effect=[{"response": event_rows}, []])
    )
    manager = Mock()
    result = module.run_query(
        module.RunQueryParams(controller="events"), Mock(), Mock()
    )

    assert all(isinstance(row, module.RunQueryOutput) for row in result)
    assert App._adapt_action_result(result, manager)
    data = manager.add_result.call_args.args[0].get_data()
    expected = [row if "Event" in row else {"Event": row} for row in event_rows]
    assert json.loads(json.dumps(data)) == expected


def test_query_manifest_uses_one_event_row_per_data_item():
    paths = {field["data_path"] for field in RunQueryOutput._to_json_schema()}
    event_prefix = "action_result.data.*.Event."
    assert sum(path.startswith(event_prefix) for path in paths) == 103
    assert "action_result.data.*.Object.id" in paths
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
    "flag",
    [False, 0, "0", True, 1, "1"],
    ids=["false", "zero", "zero-string", "true", "one", "one-string"],
)
def test_update_event_preserves_raw_flag_values(flag):
    row = {
        "id": "123",
        "event_id": "2020",
        "deleted": flag,
        "disable_correlation": flag,
        "to_ids": flag,
    }

    result = UpdateEventOutput(**row).model_dump(exclude_unset=True)

    assert result["deleted"] == flag
    assert result["disable_correlation"] == flag
    assert result["to_ids"] == flag


def test_update_event_optional_outputs_have_schema_metadata_and_omit_none():
    output = UpdateEventOutput(event_id="2020")
    result = output.model_dump()
    schema = {
        field["data_path"].rsplit(".", 1)[-1]: field
        for field in UpdateEventOutput._to_json_schema()
    }

    for field in ("comment", "deleted", "disable_correlation", "to_ids"):
        assert field not in result
        assert field in schema
        assert schema[field].get("example_values")


def test_tag_only_update_keeps_existing_result_keys():
    manager = Mock()
    assert App._adapt_action_result([UpdateEventOutput(event_id="2020")], manager)
    assert manager.add_result.call_args.args[0].get_data() == [{"event_id": "2020"}]


def test_update_event_output_preserves_dynamic_misp_fields():
    row = {
        "event_id": "2020",
        "value": "192.0.2.1",
        "custom_misp_field": "custom value",
    }

    assert UpdateEventOutput(**row).model_dump() == row


@pytest.mark.parametrize(
    ("model", "row", "field"),
    [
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
    ],
)
def test_fixed_output_rejects_invalid_known_fields(model, row, field):
    with pytest.raises(ValidationError, match=field):
        model(**row)
