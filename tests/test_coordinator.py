from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
from collections import deque
from datetime import date, timedelta
import sys
import threading
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPONENT_PATH = ROOT / "custom_components" / "remko_smartweb"

custom_components = types.ModuleType("custom_components")
custom_components.__path__ = [str(ROOT / "custom_components")]
sys.modules.setdefault("custom_components", custom_components)

remko_smartweb = types.ModuleType("custom_components.remko_smartweb")
remko_smartweb.__path__ = [str(COMPONENT_PATH)]
sys.modules.setdefault("custom_components.remko_smartweb", remko_smartweb)

homeassistant = types.ModuleType("homeassistant")
ha_components = types.ModuleType("homeassistant.components")
ha_climate = types.ModuleType("homeassistant.components.climate")
ha_climate_const = types.ModuleType("homeassistant.components.climate.const")
ha_date = types.ModuleType("homeassistant.components.date")
ha_number = types.ModuleType("homeassistant.components.number")
ha_select = types.ModuleType("homeassistant.components.select")
ha_switch = types.ModuleType("homeassistant.components.switch")
ha_water_heater = types.ModuleType("homeassistant.components.water_heater")
ha_core = types.ModuleType("homeassistant.core")
ha_config_entries = types.ModuleType("homeassistant.config_entries")
ha_helpers = types.ModuleType("homeassistant.helpers")
ha_issue_registry = types.ModuleType("homeassistant.helpers.issue_registry")
ha_translation = types.ModuleType("homeassistant.helpers.translation")
ha_selector = types.ModuleType("homeassistant.helpers.selector")
ha_event = types.ModuleType("homeassistant.helpers.event")
ha_entity = types.ModuleType("homeassistant.helpers.entity")
ha_update_coordinator = types.ModuleType("homeassistant.helpers.update_coordinator")
ha_storage = types.ModuleType("homeassistant.helpers.storage")
ha_const = types.ModuleType("homeassistant.const")
ha_exceptions = types.ModuleType("homeassistant.exceptions")
voluptuous = types.ModuleType("voluptuous")


class IssueSeverity:
    WARNING = "warning"


ha_issue_registry.IssueSeverity = IssueSeverity
ha_issue_registry.async_create_issue = lambda *args, **kwargs: None
ha_issue_registry.async_delete_issue = lambda *args, **kwargs: None


async def async_get_translations(*args, **kwargs):
    return {}


ha_translation.async_get_translations = async_get_translations
ha_helpers.translation = ha_translation


class WaterHeaterEntity:
    def async_write_ha_state(self):
        self.wrote_state = True


class DateEntity:
    def async_write_ha_state(self):
        self.wrote_state = True


class NumberEntity:
    def async_write_ha_state(self):
        self.wrote_state = True


class SelectEntity:
    def async_write_ha_state(self):
        self.wrote_state = True


class ClimateEntity:
    def async_write_ha_state(self):
        self.wrote_state = True


class SwitchEntity:
    def async_write_ha_state(self):
        self.wrote_state = True


class ClimateEntityFeature:
    TARGET_TEMPERATURE = 1
    FAN_MODE = 2
    SWING_MODE = 4
    TURN_ON = 8
    TURN_OFF = 16
    PRESET_MODE = 32


class HVACMode:
    OFF = "off"
    AUTO = "auto"
    COOL = "cool"
    HEAT = "heat"
    DRY = "dry"
    FAN_ONLY = "fan_only"


class HVACAction:
    OFF = "off"
    COOLING = "cooling"
    HEATING = "heating"
    DRYING = "drying"
    FAN = "fan"
    IDLE = "idle"


class WaterHeaterEntityFeature:
    TARGET_TEMPERATURE = 1
    OPERATION_MODE = 2


class DataUpdateCoordinator:
    def __class_getitem__(cls, item):
        return cls

    def __init__(self, hass, logger, name, update_interval):
        self.hass = hass
        self.logger = logger
        self.name = name
        self.update_interval = update_interval
        self.data = None

    def async_set_updated_data(self, data):
        self.data = data


class CoordinatorEntity:
    def __init__(self, coordinator):
        self.coordinator = coordinator
        self.hass = coordinator.hass

    def async_write_ha_state(self):
        self.wrote_state = True


class UpdateFailed(Exception):
    pass


class HomeAssistantError(Exception):
    pass


class ImmediateLoop:
    def call_soon_threadsafe(self, callback, *args):
        callback(*args)


class Store:
    def __init__(self, hass, version, key):
        self.hass = hass
        self.version = version
        self.key = key

    async def async_load(self):
        return None

    async def async_save(self, data):
        return None


class HomeAssistant:
    def __init__(self):
        self.scheduled_callbacks = []
        self.config = types.SimpleNamespace(language="en")
        self.config_entries = types.SimpleNamespace(async_update_entry=self.async_update_entry)
        self.updated_entries = []
        self.loop = ImmediateLoop()
        self.created_tasks = []

    async def async_add_executor_job(self, func, *args):
        return func(*args)

    def async_create_task(self, coro):
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            result = asyncio.run(coro)
            self.created_tasks.append(result)
            return result
        task = loop.create_task(coro)
        self.created_tasks.append(task)
        return task

    def async_update_entry(self, entry, **kwargs):
        self.updated_entries.append((entry, kwargs))
        if "options" in kwargs:
            entry.options = kwargs["options"]


class ConfigEntry:
    def __init__(self, options=None):
        self.options = options or {}


class ConfigFlow:
    def __init_subclass__(cls, **kwargs):
        return super().__init_subclass__()


class OptionsFlow:
    pass


class DeviceInfo(dict):
    pass


class UnitOfTemperature:
    CELSIUS = "C"
    FAHRENHEIT = "F"


def async_call_later(hass, delay, callback):
    hass.scheduled_callbacks.append((delay, callback))
    return None


class SelectSelector:
    def __init__(self, config):
        self.config = config


class SelectSelectorConfig:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class SelectSelectorMode:
    DROPDOWN = "dropdown"


class Schema:
    def __init__(self, schema):
        self.schema = schema


def _vol_marker(*args, **kwargs):
    return args[0] if args else None


ha_date.DateEntity = DateEntity
ha_number.NumberEntity = NumberEntity
ha_select.SelectEntity = SelectEntity
ha_climate.ClimateEntity = ClimateEntity
ha_climate_const.HVACMode = HVACMode
ha_climate_const.HVACAction = HVACAction
ha_climate_const.ClimateEntityFeature = ClimateEntityFeature
ha_switch.SwitchEntity = SwitchEntity
ha_water_heater.WaterHeaterEntity = WaterHeaterEntity
ha_water_heater.WaterHeaterEntityFeature = WaterHeaterEntityFeature
ha_core.HomeAssistant = HomeAssistant
ha_config_entries.ConfigEntry = ConfigEntry
ha_config_entries.ConfigFlow = ConfigFlow
ha_config_entries.OptionsFlow = OptionsFlow
ha_entity.DeviceInfo = DeviceInfo
ha_event.async_call_later = async_call_later
ha_update_coordinator.DataUpdateCoordinator = DataUpdateCoordinator
ha_update_coordinator.CoordinatorEntity = CoordinatorEntity
ha_update_coordinator.UpdateFailed = UpdateFailed
ha_storage.Store = Store
ha_selector.SelectSelector = SelectSelector
ha_selector.SelectSelectorConfig = SelectSelectorConfig
ha_selector.SelectSelectorMode = SelectSelectorMode
ha_const.ATTR_TEMPERATURE = "temperature"
ha_const.PERCENTAGE = "%"
ha_const.UnitOfTemperature = UnitOfTemperature
ha_exceptions.HomeAssistantError = HomeAssistantError
voluptuous.Schema = Schema
voluptuous.Required = _vol_marker
voluptuous.Optional = _vol_marker
voluptuous.Coerce = lambda func: func

sys.modules.setdefault("homeassistant", homeassistant)
sys.modules.setdefault("homeassistant.components", ha_components)
sys.modules.setdefault("homeassistant.components.climate", ha_climate)
sys.modules.setdefault("homeassistant.components.climate.const", ha_climate_const)
sys.modules.setdefault("homeassistant.components.date", ha_date)
sys.modules.setdefault("homeassistant.components.number", ha_number)
sys.modules.setdefault("homeassistant.components.select", ha_select)
sys.modules.setdefault("homeassistant.components.switch", ha_switch)
sys.modules.setdefault("homeassistant.components.water_heater", ha_water_heater)
sys.modules.setdefault("homeassistant.core", ha_core)
sys.modules.setdefault("homeassistant.config_entries", ha_config_entries)
sys.modules.setdefault("homeassistant.helpers", ha_helpers)
sys.modules.setdefault("homeassistant.helpers.issue_registry", ha_issue_registry)
sys.modules.setdefault("homeassistant.helpers.translation", ha_translation)
sys.modules.setdefault("homeassistant.helpers.selector", ha_selector)
sys.modules.setdefault("homeassistant.helpers.event", ha_event)
sys.modules.setdefault("homeassistant.helpers.entity", ha_entity)
sys.modules.setdefault("homeassistant.helpers.update_coordinator", ha_update_coordinator)
sys.modules.setdefault("homeassistant.helpers.storage", ha_storage)
sys.modules.setdefault("homeassistant.const", ha_const)
sys.modules.setdefault("homeassistant.exceptions", ha_exceptions)
sys.modules.setdefault("voluptuous", voluptuous)

paho = types.ModuleType("paho")
paho_mqtt = types.ModuleType("paho.mqtt")
paho_mqtt_client = types.ModuleType("paho.mqtt.client")
sys.modules.setdefault("paho", paho)
sys.modules.setdefault("paho.mqtt", paho_mqtt)
sys.modules.setdefault("paho.mqtt.client", paho_mqtt_client)

requests = types.ModuleType("requests")
requests.Session = object
sys.modules.setdefault("requests", requests)

import custom_components.remko_smartweb.api as api_module
import custom_components.remko_smartweb.client as client_module
import custom_components.remko_smartweb.coordinator as coordinator_module
import custom_components.remko_smartweb.config_flow as config_flow_module
from custom_components.remko_smartweb._account import DeviceResolveError
from custom_components.remko_smartweb.date import RemkoSmartWebVacationEndDate
from custom_components.remko_smartweb.number import RemkoSmartWebNumber
from custom_components.remko_smartweb._pending import PENDING_STATE_TIMEOUT
from custom_components.remko_smartweb.select import RemkoSmartWebSelect
from custom_components.remko_smartweb.api import (
    RemkoSmartWebAccount,
    RemkoSmartWebClient,
    SMARTWEB_USER_AGENT,
    UnsupportedPayload,
    _CloudLocalMqttBridge,
    _MqttSession,
    _build_kwt_set_cmd,
    _build_rbw_set_cmd,
    _smartweb_value_matches,
)
from custom_components.remko_smartweb._mqtt import (
    LocalMqttProbeResult,
    _classify_local_mqtt_topic,
    _extract_local_mqtt_password_from_smt_js,
    _local_probe_subscriptions,
    _normalize_mac,
    _stick_topic_from_mac,
    _targeted_response_diagnostic_subscriptions,
)
from custom_components.remko_smartweb.coordinator import RemkoSmartWebCoordinator
from custom_components.remko_smartweb.climate import RemkoSmartWebClimate
from custom_components.remko_smartweb.switch import RemkoSmartWebSwitch, _should_add_switch
from custom_components.remko_smartweb.profiles.climate import ClimateDeviceProfile
from custom_components.remko_smartweb.profiles.domestic_hot_water import DomesticHotWaterDeviceProfile
from custom_components.remko_smartweb.profiles.kwt import KwtDeviceProfile
from custom_components.remko_smartweb.profiles.lte import LteDeviceProfile
from custom_components.remko_smartweb.profiles.wpm import WpmDeviceProfile
from custom_components.remko_smartweb.water_heater import OPERATION_MODES, RemkoSmartWebWaterHeater
from custom_components.remko_smartweb.const import (
    CONF_LOCAL_MQTT_HOST,
    CONF_LOCAL_MQTT_LAST_PROBE,
    CONF_LOCAL_MQTT_MODE,
    CONF_LOCAL_MQTT_PASSWORD,
    CONF_LOCAL_MQTT_PORT,
    CONF_LOCAL_MQTT_USER,
    DEFAULT_LOCAL_MQTT_PORT,
    LOCAL_MQTT_MODE_AUTO,
    LOCAL_MQTT_MODE_CLOUD,
    LOCAL_MQTT_MODE_DEVICE_MQTT,
    LOCAL_MQTT_MODE_PORTAL_BROKER,
)

CoordinatorUpdateFailed = coordinator_module.UpdateFailed


def _load_integration_module():
    module = sys.modules["custom_components.remko_smartweb"]
    if hasattr(module, "_async_register_services"):
        return module
    spec = importlib.util.spec_from_file_location(
        "custom_components.remko_smartweb",
        COMPONENT_PATH / "__init__.py",
        submodule_search_locations=[str(COMPONENT_PATH)],
    )
    module.__file__ = str(COMPONENT_PATH / "__init__.py")
    module.__package__ = "custom_components.remko_smartweb"
    module.__spec__ = spec
    spec.loader.exec_module(module)
    return module


class FailingClient:
    def read_status(self):
        raise UnsupportedPayload("Unable to parse status")

    def initial_status_if_supported(self):
        return None


class BootstrapClient(FailingClient):
    def initial_status_if_supported(self):
        return {"unit": "C", "_status_pending": True}


class SequencedClient:
    def __init__(self, responses):
        self.responses = deque(responses)

    def read_status(self):
        response = self.responses.popleft()
        if isinstance(response, Exception):
            raise response
        return response

    def initial_status_if_supported(self):
        return None


class CachedStatusClient:
    def __init__(self, response):
        self.response = response
        self._last_status_source = None

    def read_status(self):
        self._last_status_source = "cached_last_status"
        return self.response

    def initial_status_if_supported(self):
        return None


class PushCallbackClient:
    def __init__(self):
        self.callback = None

    def set_mqtt_values_callback(self, callback):
        self.callback = callback

    def read_status(self):
        return {"unit": "C"}

    def initial_status_if_supported(self):
        return None


class FakeMqtt:
    def __init__(self, response_values=None):
        self.response_values = response_values
        self.published = []
        self.cleared = False
        self.local_portal = False
        self.local_host2portal_mode = False

    def clear_values(self):
        self.cleared = True

    def clear_rx(self):
        self.cleared = True

    def publish(self, topic, payload):
        self.published.append((topic, payload))

    def wait_values(self, timeout=10):
        return self.response_values

    def wait_rx(self, timeout=10):
        return '{"Rx":"631004500100AA"}'

    def last_smt_user(self):
        return None

    def queue_set(self, tx):
        raise AssertionError("cloud writes must not wait for CLIENT2HOST")

    def wait_set_executed(self, timeout=10):
        raise AssertionError("cloud writes must not wait for CLIENT2HOST")


CLIMATE_C0_RX = "aa000000000000000000c00146667f7f0030000000646400000000000000000000"


class WriteFailureClient:
    def __init__(self):
        self.values = None

    def set_value_ids(self, values):
        self.values = values
        raise UnsupportedPayload("SmartWeb value write was not confirmed")


class ValueCaptureClient:
    def __init__(self):
        self.values = None

    def set_value_ids(self, values):
        self.values = values


class FakeResponse:
    def raise_for_status(self):
        return None


class FakeCookies:
    def get_dict(self):
        return {"PHPSESSID": "test-session"}


class FakeRequestsSession:
    def __init__(self):
        self.calls = []
        self.cookies = FakeCookies()
        self.headers = {}

    def post(self, url, **kwargs):
        self.calls.append(("post", url, kwargs))
        return FakeResponse()


class ClimateWriteClient:
    uses_local_mqtt = False

    def __init__(self, set_values_error=None):
        self.value_writes = []
        self.state_writes = []
        self.set_values_error = set_values_error
        self.primed_status = None

    def set_value_ids(self, values):
        self.value_writes.append(values)

    def set_values(self, overrides):
        if self.set_values_error is not None:
            raise self.set_values_error
        self.state_writes.append(overrides)

    def prime_status_cache(self, status):
        self.primed_status = status


class CoordinatorTests(unittest.TestCase):
    def test_smartweb_account_uses_browser_user_agent_for_session_and_login(self):
        account_module = sys.modules["custom_components.remko_smartweb._account"]
        original_session = account_module.requests.Session
        try:
            account_module.requests.Session = FakeRequestsSession
            account = RemkoSmartWebAccount("user@example.com", "secret")
            self.assertEqual(account.session.headers["User-Agent"], SMARTWEB_USER_AGENT)

            account.login()

            _, _, kwargs = account.session.calls[0]
            headers = kwargs["headers"]
            self.assertEqual(headers["User-Agent"], SMARTWEB_USER_AGENT)
            self.assertNotEqual(headers["User-Agent"], "Home Assistant")
            self.assertIn("Mozilla/5.0", headers["User-Agent"])
        finally:
            account_module.requests.Session = original_session

    def test_unsupported_payload_keeps_last_data(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            FailingClient(),
            entry_id="entry",
            scan_interval=30,
        )
        coordinator.async_set_updated_data({"dhw_setpoint": 55.0, "unit": "C"})

        data = asyncio.run(coordinator._async_update_data())

        self.assertEqual(data, {"dhw_setpoint": 55.0, "unit": "C"})

    def test_unsupported_payload_without_last_data_still_fails_refresh(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            FailingClient(),
            entry_id="entry",
            scan_interval=30,
        )

        with self.assertRaises(CoordinatorUpdateFailed):
            asyncio.run(coordinator._async_update_data())

    def test_unsupported_payload_can_start_with_pending_initial_data(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            BootstrapClient(),
            entry_id="entry",
            scan_interval=30,
        )

        data = asyncio.run(coordinator._async_update_data())

        self.assertEqual(data, {"unit": "C", "_status_pending": True})

    def test_tracks_last_successful_value_update_per_changed_field(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            SequencedClient(
                [
                    {"room": 21.0, "setpoint": 22.0, "unit": "C"},
                    {"room": 21.0, "setpoint": 23.0, "unit": "C"},
                    {"room": None, "setpoint": 23.0, "unit": "C"},
                ]
            ),
            entry_id="entry",
            scan_interval=30,
        )

        first = asyncio.run(coordinator._async_update_data())
        coordinator.async_set_updated_data(first)
        first_room_update = coordinator.last_value_update_time("room")
        first_setpoint_update = coordinator.last_value_update_time("setpoint")

        second = asyncio.run(coordinator._async_update_data())
        coordinator.async_set_updated_data(second)
        second_room_update = coordinator.last_value_update_time("room")
        second_setpoint_update = coordinator.last_value_update_time("setpoint")

        third = asyncio.run(coordinator._async_update_data())
        coordinator.async_set_updated_data(third)

        self.assertIsNotNone(first_room_update)
        self.assertEqual(second_room_update, first_room_update)
        self.assertNotEqual(second_setpoint_update, first_setpoint_update)
        self.assertEqual(third["room"], 21.0)
        self.assertEqual(coordinator.last_value_update_time("room"), first_room_update)
        self.assertEqual(coordinator.last_value_update_time("setpoint"), second_setpoint_update)

    def test_partial_status_keeps_missing_previous_values(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            SequencedClient(
                [
                    {"room": 21.0, "setpoint": 22.0, "mode": "heat", "unit": "C"},
                    {"setpoint": 23.0, "room": None, "unit": "C"},
                ]
            ),
            entry_id="entry",
            scan_interval=30,
        )

        first = asyncio.run(coordinator._async_update_data())
        coordinator.async_set_updated_data(first)
        room_update = coordinator.last_value_update_time("room")

        second = asyncio.run(coordinator._async_update_data())
        coordinator.async_set_updated_data(second)

        self.assertEqual(
            second,
            {"room": 21.0, "setpoint": 23.0, "mode": "heat", "unit": "C"},
        )
        self.assertEqual(coordinator.last_value_update_time("room"), room_update)

    def test_cached_status_does_not_overwrite_current_coordinator_state(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            CachedStatusClient({"dhw_mode": "eco", "mode": "eco", "power": "ON", "unit": "C"}),
            entry_id="entry",
            scan_interval=30,
        )
        coordinator.async_set_updated_data(
            {"dhw_mode": "vacation", "mode": "vacation", "power": "ON", "unit": "C"}
        )

        data = asyncio.run(coordinator._async_update_data())

        self.assertEqual(
            data,
            {"dhw_mode": "vacation", "mode": "vacation", "power": "ON", "unit": "C"},
        )

    def test_coordinator_registered_mqtt_push_callback_updates_immediately(self):
        client = PushCallbackClient()

        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            client,
            entry_id="entry",
            scan_interval=30,
        )

        self.assertIsNotNone(client.callback)
        client.callback({"setpoint": 24.0, "unit": "C"}, "V04P26/ABC/HOST2CLIENT")

        self.assertEqual(coordinator.data, {"setpoint": 24.0, "unit": "C"})

    def test_mqtt_push_update_merges_and_updates_coordinator_immediately(self):
        coordinator = RemkoSmartWebCoordinator(
            HomeAssistant(),
            PushCallbackClient(),
            entry_id="entry",
            scan_interval=30,
        )
        coordinator.async_set_updated_data({"room": 21.0, "setpoint": 22.0, "unit": "C"})

        asyncio.run(
            coordinator.async_process_mqtt_values_update(
                {"room": None, "setpoint": 23.0, "unit": "C"},
                "V04P26/ABC/HOST2CLIENT",
            )
        )

        self.assertEqual(
            coordinator.data,
            {"room": 21.0, "setpoint": 23.0, "unit": "C"},
        )
        self.assertEqual(coordinator._failure_count, 0)
        self.assertIsNotNone(coordinator.last_successful_update)

    def test_mqtt_push_update_records_value_id_mapping_snapshot(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.profile = WpmDeviceProfile()
        client._last_status = None
        client._mqtt_values_callback = lambda *_args: None
        snapshots = []
        client._log_mapping_snapshot = lambda stage, values: snapshots.append(
            (stage, values)
        )
        client._log_poll_summary = lambda *_args, **_kwargs: None
        values = {"1082": "01C2", "5039": "0212"}

        client._handle_mqtt_values_update(
            values,
            "V04P26/ABC/HOST2CLIENT",
        )

        self.assertEqual(snapshots, [("mqtt_push_values", values)])
        self.assertEqual(client._last_status_source, "mqtt_push_values")

    def test_register_mapping_capture_records_forward_and_reverse_changes(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client._record_register_mapping_update({"1082": "01C2", "5039": "0212"})

        client.start_register_mapping_capture()
        client._record_register_mapping_update({"1082": "01C3", "5039": "0212"})
        client._record_register_mapping_update({"1082": "01C2", "5039": "0212"})

        capture = client.register_mapping_capture()
        self.assertEqual(capture["status"], "capturing")
        self.assertEqual(capture["baseline_values_count"], 2)
        self.assertEqual(capture["observations_count"], 2)
        self.assertEqual(capture["changed_ids"], ["1082"])
        self.assertEqual(
            capture["observations"][0]["changes"],
            [{"id": "1082", "old": "01C2", "new": "01C3"}],
        )
        self.assertEqual(
            capture["observations"][1]["changes"],
            [{"id": "1082", "old": "01C3", "new": "01C2"}],
        )

    def test_register_mapping_capture_waits_for_first_baseline(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)

        client.start_register_mapping_capture()
        self.assertEqual(client.register_mapping_capture()["status"], "waiting_for_baseline")

        client._record_register_mapping_update({"5001": "01"})

        capture = client.register_mapping_capture()
        self.assertEqual(capture["status"], "capturing")
        self.assertEqual(capture["baseline_values_count"], 1)
        self.assertEqual(capture["observations_count"], 0)

    def test_mqtt_session_ignores_client2host_value_echo_as_status(self):
        session = _MqttSession.__new__(_MqttSession)
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/CLIENT2HOST",
                payload=b'{"values":{"1333":"022B"}}',
            ),
        )
        self.assertIsNone(session._last_values)
        self.assertIsNone(session.last_smt_user())

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/HOST2CLIENT",
                payload=b'{"SMT_USER":12345,"values":{"1333":"0226"}}',
            ),
        )
        self.assertEqual(session._last_values, {"1333": "0226"})
        self.assertEqual(session.last_smt_user(), 12345)
        self.assertEqual(session._received_by_prefix, {"V04P27": 2})

    def test_mqtt_session_calls_values_callback_for_status_values(self):
        received = []
        session = _MqttSession.__new__(_MqttSession)
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._values_callback = lambda values, topic: received.append((values, topic))

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P26/ABC/HOST2CLIENT",
                payload=b'{"values":{"5039":"0212"}}',
            ),
        )

        self.assertEqual(received, [({"5039": "0212"}, "V04P26/ABC/HOST2CLIENT")])

    def test_mqtt_session_accepts_portal2client_values_like_frontend(self):
        session = _MqttSession.__new__(_MqttSession)
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/PORTAL2CLIENT",
                payload=b'{"SMT_USER":12345,"values":{"1333":"0226"}}',
            ),
        )

        self.assertEqual(session._last_values, {"1333": "0226"})
        self.assertEqual(session.last_smt_user(), 12345)

    def test_mqtt_session_handles_double_encoded_rx_payload(self):
        session = _MqttSession.__new__(_MqttSession)
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/RESP",
                payload=b'"{\\"Rx\\":\\"63100450000108aa\\"}"',
            ),
        )

        self.assertEqual(session._last_rx, '{"Rx": "63100450000108aa"}')

    def test_mqtt_session_dispatches_pending_set_without_immediate_status(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/ABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._last_c2h_time = None
        session._no_c2h_warned = False
        session._local_portal = True
        session._local_host2portal_mode = False
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._pending_set_tx = "AABBCC"
        session._pending_set_done = threading.Event()

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/CLIENT2HOST",
                payload=b'{"CLIENT_ID":"client","query_list":[1194]}',
            ),
        )

        self.assertEqual(len(session.client.published), 2)
        self.assertEqual(session.client.published[0][0], "V04P27/ABC/HOST2CLIENT")
        self.assertEqual(session.client.published[1][0], "V04P27/ABC/ESP")
        self.assertEqual(session.client.published[1][1]["Tx"], "AABBCC")
        self.assertTrue(session._pending_set_done.is_set())
        self.assertIsNone(session._pending_set_tx)

    def test_mqtt_session_refreshes_status_when_no_pending_set(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/ABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._last_c2h_time = None
        session._no_c2h_warned = False
        session._local_portal = True
        session._local_host2portal_mode = False
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._pending_set_tx = None
        session._pending_set_done = threading.Event()

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/CLIENT2HOST",
                payload=b'{"CLIENT_ID":"client","query_list":[1194]}',
            ),
        )

        self.assertEqual(len(session.client.published), 2)
        self.assertEqual(session.client.published[0][0], "V04P27/ABC/HOST2CLIENT")
        self.assertEqual(session.client.published[1][0], "V04P27/ABC/ESP")
        self.assertNotEqual(session.client.published[1][1]["Tx"], "AABBCC")

    def test_mqtt_session_does_not_answer_cloud_client2host_polls(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/ABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._last_c2h_time = None
        session._no_c2h_warned = False
        session._local_portal = False
        session._local_host2portal_mode = False
        session._command_topic = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._pending_set_tx = None
        session._pending_set_done = threading.Event()

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/ABC/CLIENT2HOST",
                payload=b'{"CLIENT_ID":"browser","query_list":[1194]}',
            ),
        )

        self.assertEqual(session.client.published, [])

    def test_mqtt_session_cloud_subscriptions_include_portal_response_topics(self):
        class FakeMqttClient:
            def __init__(self):
                self.subscriptions = None

            def subscribe(self, subscriptions):
                self.subscriptions = subscriptions

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/ABC"
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._mqtt_connected = False
        session._local_portal = False
        session._local_host2portal_mode = False
        session._subscribed_topics = []
        session._command_topic = None
        client = FakeMqttClient()

        session._on_connect(client, None, None, 0)

        self.assertEqual(
            [topic for topic, _qos in client.subscriptions],
            [
                "V04P27/ABC/HOST2CLIENT",
                "V04P27/ABC/PORTAL2CLIENT",
                "V04P27/ABC/RESP",
                "V04P27/ABC/ESP",
                "V04P27/ABC/CLIENT2HOST",
            ],
        )

    def test_mqtt_session_timeout_is_not_reported_as_connected(self):
        session = _MqttSession.__new__(_MqttSession)
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._mqtt_connected = False

        self.assertFalse(session.ensure_connected(timeout=0))

    def test_mqtt_session_reuses_same_client_across_reconnect(self):
        class FakeMqttClient:
            def subscribe(self, subscriptions):
                self.subscriptions = subscriptions

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/ABC"
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._mqtt_connected = False
        session._last_connack_rc = None
        session._local_portal = False
        session._local_host2portal_mode = False
        session._subscribed_topics = []
        session._command_topic = None
        client = FakeMqttClient()

        session._on_connect(client, None, None, 0)
        self.assertTrue(session.ensure_connected(timeout=0))

        session._on_disconnect(client, None, 1)
        self.assertFalse(session.ensure_connected(timeout=0))

        session._on_connect(client, None, None, 0)
        self.assertTrue(session.ensure_connected(timeout=0))

    def test_client_does_not_replace_disconnected_mqtt_session(self):
        class DisconnectedSession:
            def __init__(self):
                self.ensure_calls = 0

            def ensure_connected(self, timeout=8.0):
                self.ensure_calls += 1
                return False

        session = DisconnectedSession()
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client._mqtt = session
        client._mqtt_credentials_ready = lambda: True

        with self.assertRaises(DeviceResolveError):
            client._ensure_mqtt()

        self.assertIs(client._mqtt, session)
        self.assertEqual(session.ensure_calls, 1)

    def test_local_mqtt_auto_recovery_closes_owned_sessions_after_two_failures(self):
        class Session:
            def __init__(self):
                self.closed = False

            def diagnostic_snapshot(self):
                return {
                    "mqtt_connected": True,
                    "last_host2portal_age_s": 30,
                }

            def close(self):
                self.closed = True

        class Bridge:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        client = RemkoSmartWebClient(
            "user@example.com",
            "secret",
            "EG",
            local_mqtt_host="broker.local",
            local_mqtt_topic="V04P27/SMT001122334455",
            local_mqtt_mode="portal_broker",
        )
        session = Session()
        bridge = Bridge()
        client._mqtt = session
        client._mqtt_cloud_bridge = bridge
        reconnects = []
        client._ensure_mqtt = lambda: reconnects.append(True)

        self.assertFalse(client._maybe_auto_recover_local_mqtt())
        self.assertFalse(session.closed)
        self.assertTrue(client._maybe_auto_recover_local_mqtt())

        self.assertTrue(session.closed)
        self.assertTrue(bridge.closed)
        self.assertIsNone(client._mqtt)
        self.assertIsNone(client._mqtt_cloud_bridge)
        self.assertEqual(reconnects, [True])
        self.assertEqual(client._mqtt_auto_recovery_count, 1)

    def test_local_mqtt_auto_recovery_requires_fresh_stick_heartbeat(self):
        class Session:
            def diagnostic_snapshot(self):
                return {
                    "mqtt_connected": True,
                    "last_host2portal_age_s": 181,
                }

        client = RemkoSmartWebClient(
            "user@example.com",
            "secret",
            "EG",
            local_mqtt_host="broker.local",
            local_mqtt_topic="V04P27/SMT001122334455",
            local_mqtt_mode="portal_broker",
        )
        client._mqtt = Session()

        self.assertFalse(client._maybe_auto_recover_local_mqtt())
        self.assertEqual(client._mqtt_readback_failure_count, 0)

    def test_local_mqtt_auto_recovery_has_cooldown_and_success_reset(self):
        client = RemkoSmartWebClient(
            "user@example.com",
            "secret",
            "EG",
            local_mqtt_host="broker.local",
            local_mqtt_topic="V04P27/SMT001122334455",
            local_mqtt_mode="portal_broker",
        )
        client._mqtt_diagnostic_snapshot = lambda: {
            "mqtt_connected": True,
            "last_host2portal_age_s": 10,
        }
        client._mqtt = types.SimpleNamespace(close=lambda: None)
        client._ensure_mqtt = lambda: None

        self.assertFalse(client._maybe_auto_recover_local_mqtt())
        self.assertTrue(client._maybe_auto_recover_local_mqtt())
        client._mqtt = types.SimpleNamespace(close=lambda: None)
        self.assertFalse(client._maybe_auto_recover_local_mqtt())
        self.assertFalse(client._maybe_auto_recover_local_mqtt())
        self.assertEqual(client._mqtt_auto_recovery_count, 1)

        client._mqtt_readback_failure_count = 1
        client._mqtt_broker_repair_required = True
        client._record_mqtt_readback_success()
        self.assertEqual(client._mqtt_readback_failure_count, 0)
        self.assertFalse(client.mqtt_broker_repair_required)

    def test_coordinator_creates_and_clears_broker_repair_issue_on_transition(self):
        client = types.SimpleNamespace(
            device_name="EG",
            mqtt_broker_repair_required=True,
            set_mqtt_values_callback=lambda callback: None,
        )
        coordinator = RemkoSmartWebCoordinator(HomeAssistant(), client, "entry-1")
        created = []
        deleted = []
        original_create = ha_issue_registry.async_create_issue
        original_delete = ha_issue_registry.async_delete_issue
        ha_issue_registry.async_create_issue = lambda *args, **kwargs: created.append(
            (args, kwargs)
        )
        ha_issue_registry.async_delete_issue = lambda *args, **kwargs: deleted.append(
            (args, kwargs)
        )
        try:
            coordinator._sync_mqtt_repair_issue()
            coordinator._sync_mqtt_repair_issue()
            client.mqtt_broker_repair_required = False
            coordinator._sync_mqtt_repair_issue()
            coordinator._sync_mqtt_repair_issue()
        finally:
            ha_issue_registry.async_create_issue = original_create
            ha_issue_registry.async_delete_issue = original_delete

        self.assertEqual(len(created), 1)
        self.assertEqual(created[0][0][2], "local_mqtt_broker_entry-1")
        self.assertEqual(
            created[0][1]["translation_key"],
            "local_mqtt_broker_repair",
        )
        self.assertEqual(len(deleted), 1)

    def test_mqtt_session_cloud_subscriptions_include_targeted_response_diagnostics(self):
        class FakeMqttClient:
            def __init__(self):
                self.subscriptions = None

            def subscribe(self, subscriptions):
                self.subscriptions = subscriptions

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/0123456789ABCDEF"
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._local_portal = False
        session._local_host2portal_mode = False
        session._subscribed_topics = []
        session._command_topic = None
        client = FakeMqttClient()

        session._on_connect(client, None, None, 0)

        topics = [topic for topic, _qos in client.subscriptions]
        self.assertIn("V04P26/0123456789ABCDEF/RESP", topics)
        self.assertIn("V04P26/SMT0123456789ABCDEF/RESP", topics)
        self.assertIn("V04P28/0123456789ABCDEF/RESP", topics)
        self.assertIn("V04P28/SMT0123456789ABCDEF/RESP", topics)
        self.assertNotIn("V04P26/#", topics)
        self.assertNotIn("V04P28/#", topics)

    def test_targeted_response_diagnostics_reject_non_device_topics(self):
        self.assertEqual(_targeted_response_diagnostic_subscriptions("V04P27/SMTABC"), [])
        self.assertEqual(_targeted_response_diagnostic_subscriptions("V04P27/ABC"), [])

    def test_mqtt_session_local_host2portal_subscriptions_include_client2host(self):
        class FakeMqttClient:
            def __init__(self):
                self.subscriptions = None

            def subscribe(self, subscriptions):
                self.subscriptions = subscriptions

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._local_portal = True
        session._local_host2portal_mode = True
        session._subscribed_topics = []
        session._command_topic = None
        client = FakeMqttClient()

        session._on_connect(client, None, None, 0)

        topics = [topic for topic, _qos in client.subscriptions]
        self.assertIn("V04P27/SMTABC/HOST2PORTAL", topics)
        self.assertIn("V04P27/SMTABC/PORTAL2HOST", topics)
        self.assertIn("V04P27/SMTABC/CLIENT2HOST", topics)

    def test_mqtt_session_direct_local_device_mqtt_does_not_subscribe_portal_topics(self):
        class FakeMqttClient:
            def __init__(self):
                self.subscriptions = None

            def subscribe(self, subscriptions):
                self.subscriptions = subscriptions

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P28/SMTID"
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._local_portal = True
        session._local_host2portal_mode = False
        session._local_mqtt_mode = LOCAL_MQTT_MODE_DEVICE_MQTT
        session._subscribed_topics = []
        session._command_topic = None
        client = FakeMqttClient()

        session._on_connect(client, None, None, 0)

        topics = [topic for topic, _qos in client.subscriptions]
        self.assertIn("V04P28/SMTID/HOST2CLIENT", topics)
        self.assertIn("V04P28/SMTID/CLIENT2HOST", topics)
        self.assertNotIn("V04P28/SMTID/HOST2PORTAL", topics)
        self.assertNotIn("V04P28/SMTID/PORTAL2HOST", topics)

    def test_cloud_local_bridge_forwards_cloud_esp_to_local_command_topic(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, payload, qos, retain))

        bridge = _CloudLocalMqttBridge.__new__(_CloudLocalMqttBridge)
        bridge.cloud_topic = "V04P27/SIDABC"
        bridge.local_topic = "V04P27/SMTABC"
        bridge.local_command_topic = "V04P27/SIDABC"
        bridge._lock = threading.Lock()
        bridge._last_cloud_to_local_time = None
        bridge._last_local_to_cloud_time = None
        bridge._last_cloud_to_local_topic = None
        bridge._last_local_to_cloud_topic = None
        bridge._forward_counts = {"cloud_to_local": 0, "local_to_cloud": 0}
        bridge.local_client = FakeMqttClient()

        bridge._on_cloud_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SIDABC/ESP",
                payload=b'{"Tx":"AA","CLIENT_ID":"app"}',
            ),
        )

        self.assertEqual(
            bridge.local_client.published,
            [("V04P27/SIDABC/ESP", b'{"Tx":"AA","CLIENT_ID":"app"}', 2, False)],
        )
        self.assertEqual(bridge._forward_counts["cloud_to_local"], 1)

    def test_cloud_local_bridge_waits_for_all_connection_legs(self):
        bridge = _CloudLocalMqttBridge.__new__(_CloudLocalMqttBridge)
        bridge._lock = threading.Lock()
        bridge._connected = threading.Event()
        bridge._closed = False
        bridge._last_cloud_connack_rc = 0
        bridge._last_cloud_stick_connack_rc = None
        bridge._last_local_connack_rc = 0

        bridge._signal_connection_progress()
        self.assertFalse(bridge._connected.is_set())
        self.assertFalse(bridge.connection_failed())

        bridge._last_cloud_stick_connack_rc = 0
        bridge._signal_connection_progress()
        self.assertTrue(bridge._connected.is_set())
        self.assertTrue(bridge.ensure_connected(timeout=0))

    def test_cloud_local_bridge_forwards_local_resp_to_cloud(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, payload, qos, retain))

        bridge = _CloudLocalMqttBridge.__new__(_CloudLocalMqttBridge)
        bridge.cloud_topic = "V04P27/SIDABC"
        bridge.local_topic = "V04P27/SMTABC"
        bridge.local_command_topic = "V04P27/SIDABC"
        bridge._lock = threading.Lock()
        bridge._last_cloud_to_local_time = None
        bridge._last_local_to_cloud_time = None
        bridge._last_cloud_to_local_topic = None
        bridge._last_local_to_cloud_topic = None
        bridge._forward_counts = {"cloud_to_local": 0, "local_to_cloud": 0}
        bridge.cloud_client = FakeMqttClient()
        bridge.cloud_stick_client = FakeMqttClient()

        bridge._on_local_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SIDABC/RESP",
                payload=b'{"Rx":"AA"}',
            ),
        )

        self.assertEqual(
            bridge.cloud_client.published,
            [("V04P27/SIDABC/RESP", b'{"Rx":"AA"}', 2, False)],
        )
        self.assertEqual(bridge._forward_counts["local_to_cloud"], 1)

    def test_cloud_local_bridge_forwards_local_host2portal_to_cloud(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, payload, qos, retain))

        bridge = _CloudLocalMqttBridge.__new__(_CloudLocalMqttBridge)
        bridge.cloud_topic = "V04P27/SIDABC"
        bridge.local_topic = "V04P27/SMTABC"
        bridge.local_command_topic = "V04P27/SIDABC"
        bridge._lock = threading.Lock()
        bridge._last_cloud_to_local_time = None
        bridge._last_local_to_cloud_time = None
        bridge._last_cloud_to_local_topic = None
        bridge._last_local_to_cloud_topic = None
        bridge._forward_counts = {"cloud_to_local": 0, "local_to_cloud": 0}
        bridge.cloud_client = FakeMqttClient()
        bridge.cloud_stick_client = FakeMqttClient()

        bridge._on_local_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SMTABC/HOST2PORTAL",
                payload=b'{"SMT_ID":"SMTABC"}',
            ),
        )

        self.assertEqual(
            bridge.cloud_stick_client.published,
            [("V04P27/SMTABC/HOST2PORTAL", b'{"SMT_ID":"SMTABC"}', 2, False)],
        )
        self.assertEqual(bridge.cloud_client.published, [])
        self.assertEqual(bridge._forward_counts["local_to_cloud"], 1)

    def test_cloud_local_bridge_forwards_cloud_portal2host_to_local_stick(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, payload, qos, retain))

        bridge = _CloudLocalMqttBridge.__new__(_CloudLocalMqttBridge)
        bridge.cloud_topic = "V04P27/SIDABC"
        bridge.local_topic = "V04P27/SMTABC"
        bridge.local_command_topic = "V04P27/SIDABC"
        bridge._lock = threading.Lock()
        bridge._last_cloud_to_local_time = None
        bridge._last_local_to_cloud_time = None
        bridge._last_cloud_to_local_topic = None
        bridge._last_local_to_cloud_topic = None
        bridge._last_cloud_portal2host_time = None
        bridge._last_cloud_portal2host_topic = None
        bridge._forward_counts = {"cloud_to_local": 0, "local_to_cloud": 0}
        bridge.local_client = FakeMqttClient()

        bridge._on_cloud_stick_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SMTABC/PORTAL2HOST",
                payload=b'{"WSID":"cloud"}',
            ),
        )

        self.assertEqual(
            bridge.local_client.published,
            [("V04P27/SMTABC/PORTAL2HOST", b'{"WSID":"cloud"}', 2, False)],
        )
        self.assertEqual(bridge._forward_counts["cloud_to_local"], 1)

    def test_local_mqtt_probe_classifies_portal_and_direct_topics(self):
        self.assertEqual(
            _classify_local_mqtt_topic(
                "V04P27/SMT1C9DC263C758/HOST2PORTAL",
                LOCAL_MQTT_MODE_AUTO,
            ),
            ("V04P27/SMT1C9DC263C758", LOCAL_MQTT_MODE_PORTAL_BROKER),
        )
        self.assertEqual(
            _classify_local_mqtt_topic("V04P28/SMTID/HOST2CLIENT", LOCAL_MQTT_MODE_AUTO),
            ("V04P28/SMTID", LOCAL_MQTT_MODE_DEVICE_MQTT),
        )
        self.assertEqual(
            _classify_local_mqtt_topic("bridge/SMTID/CLIENT2HOST", LOCAL_MQTT_MODE_AUTO),
            ("bridge/SMTID", LOCAL_MQTT_MODE_DEVICE_MQTT),
        )
        self.assertIsNone(
            _classify_local_mqtt_topic(
                "V04P27/SMT1C9DC263C758/HOST2PORTAL",
                LOCAL_MQTT_MODE_DEVICE_MQTT,
            )
        )

    def test_local_mqtt_probe_subscribes_to_v04p26_for_direct_device(self):
        topics = [topic for topic, _qos in _local_probe_subscriptions(LOCAL_MQTT_MODE_DEVICE_MQTT)]

        self.assertIn("V04P26/+/HOST2CLIENT", topics)
        self.assertIn("V04P26/+/CLIENT2HOST", topics)
        self.assertIn("V04P26/+/RESP", topics)
        self.assertNotIn("V04P26/#", topics)

    def test_local_mqtt_probe_classifies_v04p26_direct_topics(self):
        self.assertEqual(
            _classify_local_mqtt_topic("V04P26/SMTID/HOST2CLIENT", LOCAL_MQTT_MODE_AUTO),
            ("V04P26/SMTID", LOCAL_MQTT_MODE_DEVICE_MQTT),
        )
        self.assertEqual(
            _classify_local_mqtt_topic("V04P26/SMTID/RESP", LOCAL_MQTT_MODE_AUTO),
            ("V04P26/SMTID", LOCAL_MQTT_MODE_DEVICE_MQTT),
        )

    def test_extracts_local_mqtt_password_from_smt_js(self):
        self.assertEqual(
            _extract_local_mqtt_password_from_smt_js('var mqtt_password="secret-123";'),
            "secret-123",
        )
        self.assertEqual(
            _extract_local_mqtt_password_from_smt_js('window.cfg={"smt_key":"abcDEF123"};'),
            "abcDEF123",
        )
        self.assertIsNone(_extract_local_mqtt_password_from_smt_js('var password="";'))

    def test_probe_can_infer_stick_topic_from_mac(self):
        self.assertEqual(_normalize_mac("1c:9d:c2:63:c7:58"), "1C9DC263C758")
        self.assertEqual(_normalize_mac("1C9DC263C758"), "1C9DC263C758")
        self.assertIsNone(_normalize_mac("not-a-mac"))
        self.assertEqual(
            _stick_topic_from_mac("1c:9d:c2:63:c7:58"),
            "V04P27/SMT1C9DC263C758",
        )
        self.assertIsNone(_stick_topic_from_mac("not-a-mac"))

    def test_local_mqtt_candidates_include_portal_mac_arp_hint(self):
        original_arp = config_flow_module._arp_ip_for_mac
        original_domains = config_flow_module._resolver_search_domains
        original_gateway = config_flow_module._default_gateway_ip
        original_dns = config_flow_module._dns_query_a
        original_getaddrinfo = config_flow_module.socket.getaddrinfo
        try:
            config_flow_module._arp_ip_for_mac = lambda mac: (
                "192.168.2.126" if mac == "1c:9d:c2:63:c7:58" else None
            )
            config_flow_module._resolver_search_domains = lambda: []
            config_flow_module._default_gateway_ip = lambda: None
            config_flow_module._dns_query_a = lambda *_args, **_kwargs: set()
            config_flow_module.socket.getaddrinfo = (
                lambda *_args, **_kwargs: []
            )

            candidates = config_flow_module.discover_local_mqtt_host_candidates(
                "1c:9d:c2:63:c7:58"
            )
        finally:
            config_flow_module._arp_ip_for_mac = original_arp
            config_flow_module._resolver_search_domains = original_domains
            config_flow_module._default_gateway_ip = original_gateway
            config_flow_module._dns_query_a = original_dns
            config_flow_module.socket.getaddrinfo = original_getaddrinfo

        self.assertEqual(candidates, {"192.168.2.126": "192.168.2.126 (portal mac)"})

    def test_local_mqtt_probe_result_statuses_are_actionable(self):
        self.assertEqual(
            LocalMqttProbeResult(
                host="192.168.2.50",
                port=1883,
                mode_requested=LOCAL_MQTT_MODE_AUTO,
                error="tcp_connect_failed",
            ).status,
            "tcp_failed",
        )
        self.assertEqual(
            LocalMqttProbeResult(
                host="192.168.2.50",
                port=1883,
                mode_requested=LOCAL_MQTT_MODE_AUTO,
                tcp_connected=True,
                connack_rc=5,
            ).status,
            "mqtt_auth_or_acl_failed",
        )
        self.assertEqual(
            LocalMqttProbeResult(
                host="192.168.2.50",
                port=1883,
                mode_requested=LOCAL_MQTT_MODE_AUTO,
                tcp_connected=True,
                mqtt_connected=True,
            ).status,
            "mqtt_reachable_no_remko_topics",
        )
        self.assertEqual(
            LocalMqttProbeResult(
                host="192.168.2.50",
                port=1883,
                mode_requested=LOCAL_MQTT_MODE_AUTO,
                tcp_connected=True,
                mqtt_connected=True,
                detected_mode=LOCAL_MQTT_MODE_DEVICE_MQTT,
                topic="V04P28/SMTID",
                host_mac="1C9DC263C758",
                inferred_stick_topic="V04P27/SMT1C9DC263C758",
            ).as_dict()["status"],
            "direct_device_mqtt_detected",
        )
        result = LocalMqttProbeResult(
            host="192.168.2.102",
            port=1883,
            mode_requested=LOCAL_MQTT_MODE_AUTO,
            host_mac="1C9DC263C758",
            inferred_stick_topic="V04P27/SMT1C9DC263C758",
        ).as_dict()
        self.assertEqual(result["host_mac"], "1C9DC263C758")
        self.assertEqual(result["inferred_stick_topic"], "V04P27/SMT1C9DC263C758")

    def test_mqtt_session_local_command_topic_subscribes_sid_responses(self):
        class FakeMqttClient:
            def __init__(self):
                self.subscriptions = None

            def subscribe(self, subscriptions):
                self.subscriptions = subscriptions

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session._command_topic = "V04P27/SIDABC"
        session._lock = threading.Lock()
        session._connected = threading.Event()
        session._closed = False
        session._local_portal = True
        session._local_host2portal_mode = True
        session._subscribed_topics = []
        client = FakeMqttClient()

        session._on_connect(client, None, None, 0)

        topics = [topic for topic, _qos in client.subscriptions]
        self.assertIn("V04P27/SMTABC/HOST2PORTAL", topics)
        self.assertIn("V04P27/SIDABC/RESP", topics)
        self.assertIn("V04P27/SIDABC/ESP", topics)
        self.assertIn("V04P27/SIDABC/HOST2CLIENT", topics)

    def test_mqtt_session_records_failed_connack_for_diagnostics(self):
        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._connected = threading.Event()
        session._closed = False
        session._recent_messages = deque(maxlen=20)
        session._last_tx_echo = None
        session._last_seen_values = None
        session._received_non_tx_count = 0
        session._subscribed_topics = []
        session._local_portal = True
        session._local_host2portal_mode = True
        session._last_c2h_time = 0
        session._pending_set_tx = None

        session._on_connect(None, None, None, 5)

        snapshot = session.diagnostic_snapshot()
        self.assertTrue(session._connected.is_set())
        self.assertFalse(session._closed)
        self.assertFalse(session.ensure_connected(timeout=0))
        self.assertEqual(snapshot["last_connack_rc"], 5)
        self.assertFalse(snapshot["mqtt_connected"])

    def test_mqtt_session_records_esp_resp_freshness_for_diagnostics(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._subscribed_topics = ["V04P27/SIDABC/RESP", "V04P27/SIDABC/ESP"]
        session._local_portal = True
        session._local_host2portal_mode = True
        session._last_c2h_time = 0
        session._pending_set_tx = None
        session._last_connack_rc = 0
        session._closed = False

        session.publish("V04P27/SIDABC/ESP", {"Tx": "AA", "CLIENT_ID": "SMTACUARTTEST"})
        snapshot = session.diagnostic_snapshot()
        self.assertEqual(snapshot["last_esp_publish_topic"], "V04P27/SIDABC/ESP")
        self.assertFalse(snapshot["last_resp_after_last_esp"])

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SIDABC/RESP",
                payload=b'{"Rx":"aa22ac"}',
            ),
        )
        snapshot = session.diagnostic_snapshot()

        self.assertEqual(snapshot["last_resp_topic"], "V04P27/SIDABC/RESP")
        self.assertTrue(snapshot["last_resp_after_last_esp"])
        self.assertIsNotNone(snapshot["last_resp_age_s"])

    def test_mqtt_session_local_host2portal_answers_client2host_polls(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._last_c2h_time = None
        session._no_c2h_warned = True
        session._local_portal = True
        session._local_host2portal_mode = True
        session._command_topic = None
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._pending_set_tx = "AABBCC"
        session._pending_set_done = threading.Event()

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SMTABC/CLIENT2HOST",
                payload=b'{"CLIENT_ID":"stick","query_list":[1194]}',
            ),
        )

        self.assertEqual(len(session.client.published), 2)
        self.assertEqual(session.client.published[0][0], "V04P27/SMTABC/HOST2CLIENT")
        self.assertEqual(session.client.published[1][0], "V04P27/SMTABC/ESP")
        self.assertEqual(session.client.published[1][1]["Tx"], "AABBCC")
        self.assertTrue(session._pending_set_done.is_set())
        self.assertIsNone(session._pending_set_tx)

    def test_mqtt_session_local_pending_set_uses_command_topic(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session._command_topic = "V04P27/SIDABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._last_c2h_time = None
        session._no_c2h_warned = False
        session._local_portal = True
        session._local_host2portal_mode = True
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._pending_set_tx = "AABBCC"
        session._pending_set_done = threading.Event()

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SMTABC/CLIENT2HOST",
                payload=b'{"CLIENT_ID":"stick","query_list":[1194]}',
            ),
        )

        self.assertEqual(session.client.published[1][0], "V04P27/SIDABC/ESP")
        self.assertEqual(session.client.published[1][1]["Tx"], "AABBCC")

    def test_mqtt_session_local_host2portal_answers_with_empty_wsid(self):
        class FakeMqttClient:
            def __init__(self):
                self.published = []

            def publish(self, topic, payload, qos=0, retain=False):
                self.published.append((topic, json.loads(payload), qos, retain))

        session = _MqttSession.__new__(_MqttSession)
        session.topic = "V04P27/SMTABC"
        session._command_topic = "V04P27/SIDABC"
        session.client = FakeMqttClient()
        session._lock = threading.Lock()
        session._cond = threading.Condition(session._lock)
        session._last_rx = None
        session._last_values = None
        session._last_seen_values = None
        session._last_tx_echo = None
        session._last_smt_user = None
        session._last_c2h_time = None
        session._no_c2h_warned = False
        session._local_portal = True
        session._local_host2portal_mode = True
        session._recent_messages = deque(maxlen=20)
        session._received_non_tx_count = 0
        session._pending_set_tx = None
        session._pending_set_done = threading.Event()

        session._on_message(
            None,
            None,
            types.SimpleNamespace(
                topic="V04P27/SMTABC/HOST2PORTAL",
                payload=b'{"SMT_ID":"SIDABC","SMT_MAC":"ABC","SMT_DEV":"256"}',
            ),
        )

        self.assertEqual(
            session.client.published,
            [("V04P27/SMTABC/PORTAL2HOST", {"WSID": ""}, 0, False)],
        )
        self.assertIsNotNone(session._last_c2h_time)
        self.assertFalse(session._no_c2h_warned)

    def test_local_portal_health_allows_initial_heartbeat_grace_period(self):
        session = _MqttSession.__new__(_MqttSession)
        session._local_host2portal_mode = True
        session._local_portal_started_time = time.time()
        session._last_c2h_time = 0.0
        session._no_c2h_warned = False

        session.check_local_portal_health("MXW")

        self.assertFalse(session._no_c2h_warned)

    def test_smartweb_value_confirmation_allows_left_padded_hex_values(self):
        self.assertTrue(_smartweb_value_matches("09", "00000000000000000009"))
        self.assertTrue(_smartweb_value_matches("01", "00000000000000000001"))
        self.assertTrue(_smartweb_value_matches("022B", "0000000000000000022B"))
        self.assertFalse(_smartweb_value_matches("022B", "0226"))
        self.assertFalse(_smartweb_value_matches("09", None))

    def test_cloud_mqtt_write_values_matches_main_client_id_and_query(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_dev = "256"
        client.device_name = "DHW"
        client._local_mqtt_host = None
        client._mqtt = FakeMqtt({"1333": "022B"})
        client._ensure_mqtt = lambda: None

        response = client._mqtt_write_values({"1333": "022B"}, timeout=1)

        self.assertEqual(response, {"1333": "022B"})
        self.assertTrue(client._mqtt.cleared)
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/CLIENT2HOST")
        self.assertEqual(payload["values"], {"1333": "022B"})
        self.assertIn(1333, payload["query_list"])
        self.assertGreater(len(payload["query_list"]), 1)
        self.assertEqual(payload["SMT_USER"], 12345)
        self.assertEqual(payload["DEVID"], "256")
        self.assertTrue(payload["CLIENT_ID"].startswith("SMT"))
        self.assertFalse(payload["CLIENT_ID"].startswith("SMTHA"))
        self.assertTrue(payload["CLIENT_ID"].endswith("0123456789ABCDEF"))

    def test_local_mqtt_write_values_uses_non_stick_client_id(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_name = "DHW"
        client._local_mqtt_host = "192.168.2.4"
        client._mqtt = FakeMqtt({"1333": "022B"})
        client._ensure_mqtt = lambda: None

        client._mqtt_write_values({"1333": "022B"}, timeout=1)

        _topic, payload = client._mqtt.published[0]
        self.assertTrue(payload["CLIENT_ID"].startswith("SMTHA"))
        self.assertNotIn("0123456789ABCDEF", payload["CLIENT_ID"])

    def test_local_device_mqtt_write_values_uses_smartcontrol_client_id(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = None
        client.sk = None
        client.topic = "V04P28/SMTID"
        client.smt_user = None
        client.device_name = "SmartControl"
        client._local_mqtt_host = "192.168.2.50"
        client._local_mqtt_mode = LOCAL_MQTT_MODE_DEVICE_MQTT
        client._mqtt = FakeMqtt({"1194": "01"})
        client._ensure_mqtt = lambda: None

        client._mqtt_write_values({"1194": "01"}, timeout=1)

        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P28/SMTID/CLIENT2HOST")
        self.assertRegex(payload["CLIENT_ID"], r"^SMT[12][0-9]{2}I0{16}$")
        self.assertFalse(payload["CLIENT_ID"].startswith("SMTHA"))

    def test_cloud_read_status_does_not_use_local_device_values_path(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.device_name = "MXW"
        client.profile = ClimateDeviceProfile()
        client._local_mqtt_host = None
        client._local_mqtt_mode = LOCAL_MQTT_MODE_AUTO
        client._last_status = None
        client._mqtt = FakeMqtt()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_poll_values = lambda timeout=10: (_ for _ in ()).throw(
            AssertionError("cloud C0 reads must not poll local device values")
        )
        client._mqtt.wait_rx = lambda timeout=10: json.dumps({"Rx": CLIMATE_C0_RX})

        status = client.read_status()

        self.assertEqual(status["power"], "ON")
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/ESP")
        self.assertEqual(payload["CLIENT_ID"], "SMTACUARTTEST")

    def test_wpm_cloud_read_status_prefers_client2host_values(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_dev = "0"
        client.device_name = "WKF 120"
        client.profile = WpmDeviceProfile()
        client._local_mqtt_host = None
        client._local_mqtt_mode = LOCAL_MQTT_MODE_AUTO
        client._last_status = None
        client._mqtt = FakeMqtt({"5039": "0212", "5055": "00C8", "1951": "03"})
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client._log_poll_summary = lambda *args, **kwargs: None

        status = client.read_status()

        self.assertEqual(status["wpm_heat_cool_mode"], 3)
        self.assertEqual(status["wpm_outdoor_temperature"], 20.0)
        self.assertEqual(status["wpm_water_temperature"], 53.0)
        self.assertEqual(len(client._mqtt.published), 1)
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/CLIENT2HOST")
        self.assertIn(5039, payload["query_list"])
        self.assertIn(5055, payload["query_list"])
        self.assertNotIn(1194, payload["query_list"])

    def test_local_device_mqtt_read_status_does_not_require_cloud_login(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = None
        client.sk = None
        client.topic = "V04P26/SMTABCDEF123456/HOST2CLIENT".rsplit("/", 1)[0]
        client.smt_user = None
        client.device_dev = None
        client.device_name = "WKF 120"
        client.profile = WpmDeviceProfile()
        client._local_mqtt_host = "192.168.2.50"
        client._local_mqtt_mode = LOCAL_MQTT_MODE_DEVICE_MQTT
        client._local_mqtt_command_topic = None
        client._last_status = None
        client._mqtt = FakeMqtt({"5039": "0212", "5055": "00C8", "1951": "03"})
        client._ensure_login = lambda: (_ for _ in ()).throw(
            AssertionError("direct local MQTT read_status must not log in to SmartWeb")
        )
        client._ensure_mqtt = lambda: None
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client._log_poll_summary = lambda *args, **kwargs: None

        status = client.read_status()

        self.assertEqual(status["wpm_heat_cool_mode"], 3)
        self.assertEqual(status["wpm_outdoor_temperature"], 20.0)
        self.assertEqual(status["wpm_water_temperature"], 53.0)
        self.assertEqual(client._last_status_source, "local_device_values")
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P26/SMTABCDEF123456/CLIENT2HOST")
        self.assertRegex(payload["CLIENT_ID"], r"^SMT[12][0-9]{2}I0{16}$")
        self.assertNotIn("SMT_USER", payload)

    def test_wpm_write_falls_back_to_client2host_when_esp_readback_is_cached(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "WKF 120"
        client.profile = WpmDeviceProfile()
        client._last_status_source = None
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        calls = []
        client._mqtt_write_wpm_esp_values = lambda values, timeout=10, write_id=None: calls.append(
            ("esp", dict(values))
        ) or True
        client._mqtt_write_values = lambda values, timeout=10, write_id=None: calls.append(
            ("client2host", dict(values))
        ) or dict(values)

        def read_status():
            client._last_status_source = "cached_last_status"
            return {"wpm_setpoint_ch": 42}

        client.read_status = read_status
        original_sleep = client_module.time.sleep
        client_module.time.sleep = lambda _seconds: None
        try:
            client._set_value_ids_unlocked({"1352": "002D"})
        finally:
            client_module.time.sleep = original_sleep

        self.assertEqual(
            calls,
            [
                ("esp", {"1352": "002D"}),
                ("client2host", {"1352": "002D"}),
            ],
        )

    def test_cloud_mqtt_poll_values_matches_main_client_id(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_dev = "0"
        client.device_name = "DHW"
        client._local_mqtt_host = None
        client._mqtt = FakeMqtt({"1194": "01"})
        client._ensure_mqtt = lambda: None

        response = client._mqtt_poll_values(timeout=1)

        self.assertEqual(response, {"1194": "01"})
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/CLIENT2HOST")
        self.assertEqual(payload["LASTWRITE"], 0)
        self.assertTrue(payload["FORCE_RESPONSE"])
        self.assertEqual(payload["SMT_USER"], 12345)
        self.assertEqual(payload["DEVID"], "0")
        self.assertTrue(payload["CLIENT_ID"].startswith("SMT"))
        self.assertFalse(payload["CLIENT_ID"].startswith("SMTHA"))
        self.assertTrue(payload["CLIENT_ID"].endswith("0123456789ABCDEF"))

    def test_local_mqtt_poll_values_uses_non_stick_client_id(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_name = "DHW"
        client._local_mqtt_host = "192.168.2.4"
        client._mqtt = FakeMqtt({"1194": "01"})
        client._ensure_mqtt = lambda: None

        client._mqtt_poll_values(timeout=1)

        _topic, payload = client._mqtt.published[0]
        self.assertTrue(payload["CLIENT_ID"].startswith("SMTHA"))
        self.assertNotIn("0123456789ABCDEF", payload["CLIENT_ID"])

    def test_local_portal_diagnostics_marks_cached_status_degraded(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/SMTABC"
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_command_topic = "V04P27/0123456789ABCDEF"
        client._last_status = {"power": "OFF"}
        client._last_status_source = "cached_last_status"
        client._mqtt_diagnostic_snapshot = lambda: {
            "mqtt_connected": True,
            "subscribed_topics": [
                "V04P27/SMTABC/HOST2PORTAL",
                "V04P27/0123456789ABCDEF/ESP",
                "V04P27/0123456789ABCDEF/RESP",
            ],
            "recent_messages": [],
            "last_connack_rc": 0,
            "last_host2portal_age_s": 20.0,
            "last_portal2host_age_s": 19.5,
            "last_esp_publish_age_s": 4.0,
            "last_esp_publish_topic": "V04P27/0123456789ABCDEF/ESP",
            "last_resp_age_s": 300.0,
            "last_resp_topic": "V04P27/0123456789ABCDEF/RESP",
            "last_resp_after_last_esp": False,
            "last_values_age_s": None,
        }

        diagnostics = client.local_portal_diagnostics()

        self.assertEqual(diagnostics["status"], "degraded")
        self.assertIn("not freshly confirmed", diagnostics["guidance"])
        self.assertTrue(diagnostics["checks"]["status_readback_seen"])
        self.assertTrue(diagnostics["last_status_cached"])
        self.assertFalse(diagnostics["last_resp_after_last_esp"])
        self.assertEqual(
            diagnostics["last_esp_publish_topic"],
            "V04P27/0123456789ABCDEF/ESP",
        )

    def test_local_portal_diagnostics_treats_parsed_esp_status_as_ready(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/SMTABC"
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_command_topic = "V04P27/0123456789ABCDEF"
        client._local_mqtt_mode = "portal_broker"
        client.profile = ClimateDeviceProfile()
        client.device_portal_id = None
        client.device_portal_name = None
        client.device_type = None
        client.device_dev = None
        client.device_mac = None
        client._local_mqtt_cloud_bridge_enabled = False
        client._last_status = {"power": "OFF"}
        client._last_status_source = "esp_rx"
        client._mqtt_credentials_ready = lambda: True
        client._cloud_bridge_diagnostic_snapshot = lambda: {"enabled": False}
        client._mqtt_diagnostic_snapshot = lambda: {
            "mqtt_connected": True,
            "subscribed_topics": [
                "V04P27/SMTABC/HOST2PORTAL",
                "V04P27/0123456789ABCDEF/ESP",
                "V04P27/0123456789ABCDEF/RESP",
            ],
            "recent_messages": [],
            "last_connack_rc": 0,
            "last_host2portal_age_s": 20.0,
            "last_portal2host_age_s": 19.5,
            "last_esp_publish_age_s": 0.0,
            "last_esp_publish_topic": "V04P27/0123456789ABCDEF/ESP",
            "last_resp_age_s": 27.8,
            "last_resp_topic": "V04P27/0123456789ABCDEF/RESP",
            "last_resp_after_last_esp": False,
            "last_values_age_s": None,
        }

        self.assertEqual(client.local_portal_diagnostics()["status"], "ready")
        self.assertEqual(client.communication_diagnostics()["status"], "ready")

    def test_diagnostics_treat_mqtt_push_values_as_fresh_status(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P26/SMTABCDEF123456"
        client._local_mqtt_host = "192.168.2.50"
        client._local_mqtt_port = 1883
        client._local_mqtt_mode = LOCAL_MQTT_MODE_DEVICE_MQTT
        client._local_mqtt_command_topic = "V04P26/SMTABCDEF123456"
        client.profile = WpmDeviceProfile()
        client.device_portal_id = None
        client.device_portal_name = None
        client.device_type = None
        client.device_dev = None
        client.device_mac = None
        client._local_mqtt_cloud_bridge_enabled = False
        client._last_status = {"wpm_target_temperature": 28.0, "unit": "C"}
        client._last_status_source = "mqtt_push_values"
        client._mqtt_credentials_ready = lambda: True
        client._cloud_bridge_diagnostic_snapshot = lambda: {"enabled": False}
        client._mqtt_diagnostic_snapshot = lambda: {
            "mqtt_connected": True,
            "subscribed_topics": [
                "V04P26/SMTABCDEF123456/HOST2CLIENT",
                "V04P26/SMTABCDEF123456/CLIENT2HOST",
            ],
            "recent_messages": [
                {"topic": "V04P26/SMTABCDEF123456/HOST2CLIENT"},
            ],
            "last_connack_rc": 0,
            "last_esp_publish_age_s": 4.0,
            "last_esp_publish_topic": "V04P26/SMTABCDEF123456/ESP",
            "last_resp_age_s": None,
            "last_resp_topic": None,
            "last_resp_after_last_esp": False,
            "last_values_age_s": 0.0,
            "last_values": {"5039": "0212"},
            "last_host2portal_age_s": None,
            "last_portal2host_age_s": None,
        }

        local_diagnostics = client.local_portal_diagnostics()
        communication_diagnostics = client.communication_diagnostics()

        self.assertEqual(local_diagnostics["status"], "ready")
        self.assertEqual(communication_diagnostics["status"], "ready")
        self.assertTrue(local_diagnostics["checks"]["status_readback_seen"])
        self.assertTrue(communication_diagnostics["checks"]["status_readback_seen"])
        self.assertFalse(local_diagnostics["last_resp_after_last_esp"])
        self.assertEqual(local_diagnostics["last_status_source"], "mqtt_push_values")
        self.assertEqual(communication_diagnostics["last_status_source"], "mqtt_push_values")
        self.assertEqual(communication_diagnostics["last_values_count"], 1)
        self.assertEqual(communication_diagnostics["last_value_ids"], ["5039"])

    def test_cached_status_support_snapshot_is_debug_not_warning(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "WKF 120"
        client.profile = WpmDeviceProfile()
        client.topic = "V04P26/SMTABCDEF123456"
        client.smt_user = 12345
        client._mqtt = None
        client._last_support_snapshot_signature = None
        client.diagnostic_metadata = lambda: {
            "Detected Profile": "WPM Heat Pump",
            "Profile Class": "WpmDeviceProfile",
            "Profile Protocol": "wpm_modbus",
        }

        with self.assertLogs(
            "custom_components.remko_smartweb.client",
            level="DEBUG",
        ) as captured:
            client._log_support_snapshot_once(
                "status_unparseable_using_last_status",
                stage="read_status",
                values={},
                error="Unable to parse status",
            )

        self.assertEqual(captured.records[0].levelno, logging.DEBUG)

    def test_communication_diagnostics_lists_observed_value_ids_numerically(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.topic = "V04P26/SMTABCDEF123456"
        client._local_mqtt_host = "192.168.2.50"
        client._local_mqtt_command_topic = "V04P26/SMTABCDEF123456"
        client._last_status_source = "mqtt_push_values"
        client._mqtt_credentials_ready = lambda: True
        client._cloud_bridge_diagnostic_snapshot = lambda: {"enabled": False}
        client.diagnostic_metadata = lambda: {"Connection Mode": "local"}
        client._mqtt_diagnostic_snapshot = lambda: {
            "mqtt_connected": True,
            "last_values_age_s": 0.0,
            "last_values": {"1079": "00", "999": "01", "alpha": "02"},
        }

        diagnostics = client.communication_diagnostics()

        self.assertEqual(diagnostics["last_values_count"], 3)
        self.assertEqual(
            diagnostics["last_value_ids"],
            ["999", "1079", "alpha"],
        )

    def test_diagnostic_metadata_derives_mac_from_stick_topic(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.topic = "V04P27/SMT1C9DC263C758"
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_mode = "portal_broker"
        client._mqtt = None
        client._local_mqtt_cloud_bridge_enabled = False
        client.profile = ClimateDeviceProfile()
        client.device_portal_id = None
        client.device_portal_name = None
        client.device_type = None
        client.device_dev = None
        client.device_mac = None

        self.assertEqual(client.diagnostic_metadata()["Portal MAC"], "1C9DC263C758")

    def test_mqtt_poll_values_uses_portal_device_id(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_dev = "0"
        client._mqtt = FakeMqtt({"4110": "0001"})
        client._ensure_mqtt = lambda: None

        response = client._mqtt_poll_values(timeout=1)

        self.assertEqual(response, {"4110": "0001"})
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/CLIENT2HOST")
        self.assertEqual(payload["DEVID"], "0")
        self.assertEqual(payload["SMT_USER"], 12345)
        self.assertIn(4110, payload["query_list"])
        self.assertTrue(payload["FORCE_RESPONSE"])

    def test_dhw_value_write_uses_rbw_esp_tx_before_client2host_fallback(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_name = "DHW"
        client.profile = DomesticHotWaterDeviceProfile()
        client._mqtt = FakeMqtt()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client.read_status = lambda: {"dhw_setpoint": 55.0, "unit": "C"}

        client.set_value_ids({"1333": "0226"})

        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/ESP")
        self.assertEqual(payload, {"Tx": _build_rbw_set_cmd("1333", "0226"), "CLIENT_ID": "SMTACUARTTEST"})

    def test_kwt_value_write_uses_esp_tx_before_client2host_fallback(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.sid = "0123456789ABCDEF"
        client.sk = "FEDCBA9876543210"
        client.topic = "V04P27/0123456789ABCDEF"
        client.smt_user = 12345
        client.device_name = "KWT"
        client.profile = KwtDeviceProfile()
        client._mqtt = FakeMqtt()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client.read_status = lambda: {"setpoint": 21.5, "unit": "C"}

        client.set_value_ids({"1190": "2B"})

        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/ESP")
        self.assertEqual(payload, {"Tx": _build_kwt_set_cmd("1190", "2B"), "CLIENT_ID": "SMTACUARTTEST"})

    def test_resolve_device_force_list_skips_stored_device_path(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "DHW"
        client.device_path = "/stale-device"
        client._ensure_login = lambda: None
        force_flags = []
        resolved_paths = []

        def _fetch_device_name_map(retries=3, force=False):
            force_flags.append(force)
            return {"/fresh-device": "DHW"}

        def _resolve_device_rel(rel):
            resolved_paths.append(rel)

        client._fetch_device_name_map = _fetch_device_name_map
        client._find_device_rel = RemkoSmartWebClient._find_device_rel.__get__(
            client,
            RemkoSmartWebClient,
        )
        client._resolve_device_rel = _resolve_device_rel

        client.resolve_device(force_list=True)

        self.assertEqual(force_flags, [True])
        self.assertEqual(resolved_paths, ["/fresh-device"])

    def test_local_mqtt_topic_discovery_keeps_local_topic_and_resolves_command_topic(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.sid = None
        client.sk = None
        client.topic = None
        client._mqtt = None
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_user = None
        client._local_mqtt_password = None
        client._local_mqtt_command_topic = None

        def _resolve_device(*args, **kwargs):
            client.sid = "FEDCBA9876543210"
            client.sk = "0123456789ABCDEF"
            client.topic = "V04P27/FEDCBA9876543210"

        client.resolve_device = _resolve_device

        original_discover = client_module.discover_local_topic
        client_module.discover_local_topic = (
            lambda host, port, user, password: "V04P27/0123456789ABCDEF"
        )
        try:
            client._ensure_device()
        finally:
            client_module.discover_local_topic = original_discover

        self.assertEqual(client.topic, "V04P27/0123456789ABCDEF")
        self.assertEqual(client.sid, "FEDCBA9876543210")
        self.assertEqual(client._local_mqtt_command_topic, "V04P27/FEDCBA9876543210")
        self.assertEqual(client._esp_topic(), "V04P27/FEDCBA9876543210/ESP")
        self.assertTrue(client._mqtt_credentials_ready())

    def test_local_mqtt_topic_discovery_prefers_unambiguous_stick_ip(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = None
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_user = None
        client._local_mqtt_password = None
        client._local_mqtt_mode = LOCAL_MQTT_MODE_PORTAL_BROKER
        client._local_mqtt_stick_host = "192.168.2.88"

        original_discover = client_module.discover_local_topic
        original_expected_topic = client_module._stick_topic_from_host
        client_module.discover_local_topic = (
            lambda host, port, user, password, mode=None: (
                "V04P27/SMT111111111111",
                LOCAL_MQTT_MODE_PORTAL_BROKER,
            )
        )
        client_module._stick_topic_from_host = (
            lambda host: "V04P27/SMT222222222222"
        )
        try:
            self.assertTrue(client._ensure_local_topic())
        finally:
            client_module.discover_local_topic = original_discover
            client_module._stick_topic_from_host = original_expected_topic

        self.assertEqual(client.topic, "V04P27/SMT222222222222")

    def test_stored_local_mqtt_topic_corrects_from_unambiguous_stick_ip(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = "V04P27/SMT111111111111"
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_user = None
        client._local_mqtt_password = None
        client._local_mqtt_mode = LOCAL_MQTT_MODE_PORTAL_BROKER
        client._local_mqtt_stick_host = "192.168.2.88"

        original_expected_topic = client_module._stick_topic_from_host
        client_module._stick_topic_from_host = (
            lambda host: "V04P27/SMT222222222222"
        )
        try:
            self.assertTrue(client._ensure_local_topic())
        finally:
            client_module._stick_topic_from_host = original_expected_topic

        self.assertEqual(client.topic, "V04P27/SMT222222222222")

    def test_ensure_device_corrects_stored_local_mqtt_topic(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = "V04P27/SMT111111111111"
        client._local_mqtt_host = "192.168.2.4"
        client._local_mqtt_port = 1883
        client._local_mqtt_user = None
        client._local_mqtt_password = None
        client._local_mqtt_mode = LOCAL_MQTT_MODE_PORTAL_BROKER
        client._local_mqtt_stick_host = "192.168.2.88"
        client._local_mqtt_command_topic = None

        original_expected_topic = client_module._stick_topic_from_host
        client_module._stick_topic_from_host = (
            lambda host: "V04P27/SMT222222222222"
        )
        try:
            client._ensure_local_command_topic = lambda: None
            client._ensure_device()
        finally:
            client_module._stick_topic_from_host = original_expected_topic

        self.assertEqual(client.topic, "V04P27/SMT222222222222")

    def test_expected_stick_topic_refreshes_neighbor_once(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client._local_mqtt_stick_host = "192.168.2.88"

        calls = {"topic": 0, "refresh": 0}

        def _topic_from_host(host):
            calls["topic"] += 1
            return None if calls["topic"] == 1 else "V04P27/SMT222222222222"

        def _refresh(host):
            calls["refresh"] += 1

        original_expected_topic = client_module._stick_topic_from_host
        original_refresh = client_module._refresh_neighbor
        client_module._stick_topic_from_host = _topic_from_host
        client_module._refresh_neighbor = _refresh
        try:
            self.assertEqual(
                client._expected_stick_topic(),
                "V04P27/SMT222222222222",
            )
            self.assertEqual(
                client._expected_stick_topic(),
                "V04P27/SMT222222222222",
            )
        finally:
            client_module._stick_topic_from_host = original_expected_topic
            client_module._refresh_neighbor = original_refresh

        self.assertEqual(calls["refresh"], 1)

    def test_set_value_ids_rejects_unconfirmed_readback_value(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "DHW"
        client.profile = DomesticHotWaterDeviceProfile()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_write_rbw_esp_values = lambda values, timeout=10, write_id=None: False
        client._mqtt_write_values = lambda values, timeout=10, write_id=None: {"1333": "0226"}
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client.read_status = lambda: {"dhw_setpoint": 55.0, "unit": "C"}

        original_sleep = api_module.time.sleep
        api_module.time.sleep = lambda _seconds: None
        try:
            with self.assertRaises(UnsupportedPayload):
                client.set_value_ids({"1333": "022B"})
        finally:
            api_module.time.sleep = original_sleep

    def test_climate_value_write_allows_empty_response_as_pending(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.profile = ClimateDeviceProfile()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_write_values = lambda values, timeout=10, write_id=None: {}
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client.read_status = lambda: (_ for _ in ()).throw(AssertionError("readback should be skipped"))

        client.set_value_ids({"1194": "02"})

    def test_climate_value_write_allows_timeout_as_pending(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.profile = ClimateDeviceProfile()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_write_values = lambda values, timeout=10, write_id=None: None
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client.read_status = lambda: (_ for _ in ()).throw(AssertionError("readback should be skipped"))

        client.set_value_ids({"1194": "02"})

    def test_wpm_value_write_allows_timeout_as_pending(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "WKF 120"
        client.profile = WpmDeviceProfile()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_write_wpm_esp_values = lambda values, timeout=10, write_id=None: False
        client._mqtt_write_values = lambda values, timeout=10, write_id=None: None
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client.read_status = lambda: (_ for _ in ()).throw(
            AssertionError("slow WPM readback should be skipped")
        )

        client.set_value_ids({"2179": "001B"})

    def test_wpm_value_write_allows_mismatched_response_as_pending(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "WKF 120"
        client.profile = WpmDeviceProfile()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_write_wpm_esp_values = lambda values, timeout=10, write_id=None: False
        client._mqtt_write_values = lambda values, timeout=10, write_id=None: {"5034": "0113"}
        client._log_mapping_snapshot = lambda *args, **kwargs: None
        client.read_status = lambda: (_ for _ in ()).throw(
            AssertionError("slow WPM readback should be skipped")
        )

        client.set_value_ids({"2179": "001B"})

    def test_climate_set_temperature_honors_hvac_mode(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "power": "OFF",
                "mode": "dry",
                "setpoint": 24.0,
                "room": 25.0,
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = ClimateWriteClient()
        entity = RemkoSmartWebClimate(
            coordinator,
            client,
            "WIFI Stick - Arbeitszimmer Obergeschoss",
            17,
            30,
            ClimateDeviceProfile(),
        )

        asyncio.run(entity.async_set_temperature(temperature=21.0, hvac_mode=HVACMode.COOL))

        self.assertEqual(
            client.state_writes,
            [{"setpoint": 21.0, "power": True, "mode": "cool"}],
        )
        self.assertEqual(client.value_writes, [])

    def test_cloud_generic_ac_climate_prefers_esp_set_path(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "power": "OFF",
                "mode": "auto",
                "setpoint": 21.0,
                "room": 24.0,
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = ClimateWriteClient()
        entity = RemkoSmartWebClimate(
            coordinator,
            client,
            "WIFI Stick - Arbeitszimmer Obergeschoss",
            17,
            30,
            ClimateDeviceProfile(),
        )

        asyncio.run(entity.async_set_hvac_mode(HVACMode.COOL))

        self.assertEqual(client.state_writes, [{"power": True, "mode": "cool"}])
        self.assertEqual(client.value_writes, [])
        self.assertIs(client.primed_status, coordinator.data)
        self.assertEqual(coordinator.data["power"], "OFF")
        self.assertEqual(coordinator.data["mode"], "auto")
        self.assertEqual(entity.hvac_mode, HVACMode.COOL)
        self.assertTrue(entity.extra_state_attributes["pending_confirmation"])

        coordinator.data = {
            **coordinator.data,
            "power": "ON",
            "mode": "cool",
        }

        self.assertEqual(entity.hvac_mode, HVACMode.COOL)
        self.assertFalse(entity.extra_state_attributes["pending_confirmation"])

    def test_cloud_generic_ac_climate_falls_back_to_value_write_without_c0_payload(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "power": "OFF",
                "mode": "auto",
                "setpoint": 21.0,
                "room": 24.0,
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = ClimateWriteClient(set_values_error=UnsupportedPayload("No C0 payload"))
        entity = RemkoSmartWebClimate(
            coordinator,
            client,
            "WIFI Stick - Arbeitszimmer Obergeschoss",
            17,
            30,
            ClimateDeviceProfile(),
        )

        asyncio.run(entity.async_set_hvac_mode(HVACMode.COOL))

        self.assertEqual(client.state_writes, [])
        self.assertEqual(client.value_writes, [{"1194": "01", "1192": "04"}])

    def test_kwt_climate_entity_writes_main_value_ids_for_temperature(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "power": "ON",
                "mode": "cool",
                "setpoint": 20.0,
                "room": 24.0,
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = ClimateWriteClient()
        entity = RemkoSmartWebClimate(
            coordinator,
            client,
            "KWT 240",
            16,
            30,
            KwtDeviceProfile(),
        )

        asyncio.run(entity.async_set_temperature(temperature=21.5))

        self.assertEqual(client.value_writes, [{"1190": "2B"}])
        self.assertEqual(client.state_writes, [])
        self.assertEqual(coordinator.data["setpoint"], 20.0)
        self.assertEqual(entity.target_temperature, 21.5)
        self.assertTrue(entity.extra_state_attributes["pending_confirmation"])
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_kwt_climate_entity_writes_main_value_ids_for_power_and_mode(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "power": "OFF",
                "mode": "auto",
                "setpoint": 20.0,
                "room": 24.0,
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = ClimateWriteClient()
        entity = RemkoSmartWebClimate(
            coordinator,
            client,
            "KWT 240",
            16,
            30,
            KwtDeviceProfile(),
        )

        asyncio.run(entity.async_set_hvac_mode(HVACMode.COOL))

        self.assertEqual(client.value_writes, [{"1194": "01", "1192": "04"}])
        self.assertEqual(client.state_writes, [])
        self.assertEqual(coordinator.data["power"], "OFF")
        self.assertEqual(coordinator.data["mode"], "auto")
        self.assertEqual(entity.hvac_mode, HVACMode.COOL)
        self.assertTrue(entity.extra_state_attributes["pending_confirmation"])
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_kwt_climate_entity_writes_main_value_ids_for_fan_and_swing(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "power": "ON",
                "mode": "cool",
                "setpoint": 20.0,
                "fan": "auto",
                "swing": "off",
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = ClimateWriteClient()
        entity = RemkoSmartWebClimate(
            coordinator,
            client,
            "KWT 240",
            16,
            30,
            KwtDeviceProfile(),
        )

        asyncio.run(entity.async_set_fan_mode("high"))
        asyncio.run(entity.async_set_swing_mode("vertical"))

        self.assertEqual(client.value_writes, [{"1191": "05"}, {"1193": "04"}])
        self.assertEqual(client.state_writes, [])
        self.assertEqual(coordinator.data["fan"], "auto")
        self.assertEqual(coordinator.data["swing"], "off")
        self.assertEqual(entity.fan_mode, "high")
        self.assertEqual(entity.swing_mode, "vertical")

    def test_generic_ac_extended_switches_are_available_without_value_write_specs(self):
        profile = ClimateDeviceProfile()
        present = {"power", "mode", "setpoint"}

        self.assertTrue(_should_add_switch(profile, present, "beep"))
        self.assertTrue(_should_add_switch(profile, present, "power"))
        self.assertTrue(_should_add_switch(profile, present, "turbo"))
        self.assertTrue(_should_add_switch(profile, present, "bioclean"))
        self.assertTrue(_should_add_switch(profile, present, "sleep"))
        self.assertTrue(_should_add_switch(profile, present, "eco"))
        self.assertFalse(_should_add_switch(profile, present, "wpm_manual_defrost"))

    def test_beep_switch_is_available_for_non_climate_profiles(self):
        self.assertTrue(_should_add_switch(DomesticHotWaterDeviceProfile(), set(), "beep"))

    def test_beep_switch_updates_client_and_entry_options_without_device_write(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(hass=hass, data={"power": "OFF"})
        client = ClimateWriteClient()
        client.set_beep_enabled = lambda enabled: setattr(client, "beep_enabled", bool(enabled))
        client.beep_enabled = False
        entry = ConfigEntry(options={"beep": False, "device_kind": "climate"})
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WIFI Stick - Arbeitszimmer Obergeschoss",
            "beep",
            "Beep on Command",
            ClimateDeviceProfile(),
            entry,
        )

        asyncio.run(entity.async_turn_on())

        self.assertTrue(client.beep_enabled)
        self.assertTrue(entity.is_on)
        self.assertEqual(entry.options["beep"], True)
        self.assertEqual(entry.options["device_kind"], "climate")
        self.assertEqual(client.value_writes, [])
        self.assertEqual(client.state_writes, [])
        self.assertTrue(entity.wrote_state)

    def test_generic_ac_power_switch_keeps_value_write_path(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"power": "OFF", "mode": "auto", "setpoint": 21.0, "unit": "C"},
        )
        client = ClimateWriteClient()
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WIFI Stick - Arbeitszimmer Obergeschoss",
            "power",
            "Power",
            ClimateDeviceProfile(),
        )

        asyncio.run(entity.async_turn_on())

        self.assertEqual(client.value_writes, [{"1194": "01"}])
        self.assertEqual(client.state_writes, [])
        self.assertEqual(coordinator.data["power"], "OFF")
        self.assertTrue(entity.is_on)

    def test_local_generic_ac_power_switch_uses_c0_set_values(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"power": "OFF", "mode": "auto", "setpoint": 21.0, "unit": "C"},
        )
        client = ClimateWriteClient()
        client.uses_local_mqtt = lambda: True
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WIFI Stick - Schlafzimmer Dachgeschoss",
            "power",
            "Power",
            ClimateDeviceProfile(),
        )

        asyncio.run(entity.async_turn_on())

        self.assertEqual(client.value_writes, [])
        self.assertEqual(client.state_writes, [{"power": True}])
        self.assertEqual(coordinator.data["power"], "OFF")
        self.assertTrue(entity.is_on)

    def test_local_device_mqtt_power_switch_uses_value_write(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"power": "OFF", "mode": "auto", "setpoint": 21.0, "unit": "C"},
        )
        client = ClimateWriteClient()
        client.uses_local_mqtt = lambda: True
        client.uses_local_portal_broker = lambda: False
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "SmartControl",
            "power",
            "Power",
            ClimateDeviceProfile(),
        )

        asyncio.run(entity.async_turn_on())

        self.assertEqual(client.value_writes, [{"1194": "01"}])
        self.assertEqual(client.state_writes, [])
        self.assertEqual(coordinator.data["power"], "OFF")
        self.assertTrue(entity.is_on)

    def test_generic_ac_extended_switches_fall_back_to_c0_set_values(self):
        for key in ("eco", "frost_protection", "turbo", "sleep", "bioclean"):
            with self.subTest(key=key):
                hass = HomeAssistant()
                coordinator = types.SimpleNamespace(
                    hass=hass,
                    data={
                        "power": "ON",
                        "mode": "cool",
                        "setpoint": 21.0,
                        key: False,
                        "unit": "C",
                    },
                )
                client = ClimateWriteClient()
                entity = RemkoSmartWebSwitch(
                    coordinator,
                    client,
                    "WIFI Stick - Arbeitszimmer Obergeschoss",
                    key,
                    key,
                    ClimateDeviceProfile(),
                )

                asyncio.run(entity.async_turn_on())

                self.assertEqual(client.value_writes, [])
                self.assertEqual(client.state_writes, [{key: True}])
                self.assertFalse(coordinator.data[key])
                self.assertTrue(entity.is_on)

    def test_wpm_switch_entity_writes_heat_cool_mode_value_id(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"wpm_heat_cool_mode": 0},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WIFI Stick - Waermepumpe",
            "wpm_heat_cool_mode",
            "WPM Heat/Cool Mode",
            WpmDeviceProfile(),
        )

        asyncio.run(entity.async_turn_on())

        self.assertEqual(client.values, {"4110": "01"})
        self.assertEqual(coordinator.data["wpm_heat_cool_mode"], 0)
        self.assertTrue(entity.is_on)
        self.assertTrue(entity.wrote_state)
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_wpm_switch_entity_writes_manual_defrost_value_id(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"wpm_manual_defrost": 1},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WIFI Stick - Waermepumpe",
            "wpm_manual_defrost",
            "WPM Manual Defrost",
            WpmDeviceProfile(),
        )

        asyncio.run(entity.async_turn_off())

        self.assertEqual(client.values, {"4113": "00"})
        self.assertEqual(coordinator.data["wpm_manual_defrost"], 1)
        self.assertFalse(entity.is_on)
        self.assertTrue(entity.wrote_state)
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_wpm_local_control_switches_write_value_ids(self):
        cases = (
            ("wpm_absence_mode", True, {"1893": "01"}),
            ("wpm_party_mode", False, {"1894": "00"}),
            ("wpm_heating_circuit_mode", True, {"1972": "01"}),
            ("wpm_dhw_heating", True, {"5693": "01"}),
        )
        for key, state, expected in cases:
            with self.subTest(key=key):
                hass = HomeAssistant()
                coordinator = types.SimpleNamespace(
                    hass=hass,
                    data={key: not state},
                    async_request_refresh=lambda: None,
                )
                client = ValueCaptureClient()
                entity = RemkoSmartWebSwitch(
                    coordinator,
                    client,
                    "WIFI Stick - Waermepumpe",
                    key,
                    key,
                    WpmDeviceProfile(),
                )

                if state:
                    asyncio.run(entity.async_turn_on())
                else:
                    asyncio.run(entity.async_turn_off())

                self.assertEqual(client.values, expected)
                self.assertEqual(coordinator.data[key], not state)
                self.assertEqual(entity.is_on, state)
                self.assertTrue(entity.wrote_state)
                self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_wpm_dhw_heating_switch_is_unavailable_without_readback(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"wpm_dhw_target_temperature": 45.0},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WKF 120",
            "wpm_dhw_heating",
            "WPM One-Time DHW Heating",
            WpmDeviceProfile(),
        )

        asyncio.run(entity.async_turn_on())

        self.assertFalse(entity.available)
        self.assertIsNone(client.values)
        self.assertFalse(hasattr(entity, "wrote_state"))
        self.assertEqual(hass.scheduled_callbacks, [])

    def test_lte_power_switch_entity_writes_main_value_id(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"power": "OFF"},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        entity = RemkoSmartWebSwitch(
            coordinator,
            client,
            "WIFI Stick - Luftentfeuchter",
            "power",
            "Power",
            LteDeviceProfile(),
        )

        asyncio.run(entity.async_turn_on())

        self.assertEqual(client.values, {"1194": "01"})
        self.assertEqual(coordinator.data["power"], "OFF")
        self.assertTrue(entity.is_on)
        self.assertTrue(entity.wrote_state)
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_lte_number_entity_writes_target_humidity_value_id(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"target_humidity": 45},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        profile = LteDeviceProfile()
        entity = RemkoSmartWebNumber(
            coordinator,
            client,
            "WIFI Stick - Luftentfeuchter",
            profile,
            profile.number_descriptions[0],
        )

        asyncio.run(entity.async_set_native_value(55))

        self.assertEqual(client.values, {"1302": "37"})
        self.assertEqual(coordinator.data["target_humidity"], 45)
        self.assertEqual(entity.native_value, 55)
        self.assertTrue(entity.wrote_state)
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_wpm_number_entities_write_main_value_ids(self):
        cases = (
            ("wpm_target_temperature", 42, 45, {"5774": "002D"}),
            ("wpm_dhw_target_temperature", 42, 45.5, {"1082": "01C7"}),
            ("wpm_temperature_adjustment", 0, -2.5, {"1946": "FFE7"}),
            ("wpm_fixed_temperature", 30, 35.0, {"1974": "015E"}),
            ("wpm_heating_water_target_temperature", 35, 40.0, {"5085": "0190"}),
            ("wpm_setpoint_ch", 42, 45, {"1352": "002D"}),
            ("wpm_setpoint_hp", 42, 45, {"2179": "002D"}),
        )
        for key, initial, updated, expected in cases:
            with self.subTest(key=key):
                hass = HomeAssistant()
                coordinator = types.SimpleNamespace(
                    hass=hass,
                    data={key: initial},
                    async_request_refresh=lambda: None,
                )
                client = ValueCaptureClient()
                profile = WpmDeviceProfile()
                description = next(
                    item for item in profile.number_descriptions if item[0] == key
                )
                entity = RemkoSmartWebNumber(
                    coordinator,
                    client,
                    "WIFI Stick - Waermepumpe",
                    profile,
                    description,
                )

                asyncio.run(entity.async_set_native_value(updated))

                self.assertEqual(client.values, expected)
                self.assertEqual(coordinator.data[key], initial)
                self.assertEqual(entity.native_value, updated)
                self.assertTrue(entity.wrote_state)
                self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_wpm_number_is_unavailable_without_readback(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"wpm_water_temperature": 43.0},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        profile = WpmDeviceProfile()
        description = next(
            item
            for item in profile.number_descriptions
            if item[0] == "wpm_dhw_target_temperature"
        )
        entity = RemkoSmartWebNumber(
            coordinator,
            client,
            "WKF 120",
            profile,
            description,
        )

        asyncio.run(entity.async_set_native_value(45.0))

        self.assertFalse(entity.available)
        self.assertIsNone(client.values)
        self.assertFalse(hasattr(entity, "wrote_state"))
        self.assertEqual(hass.scheduled_callbacks, [])

    def test_wpm_select_entities_write_mode_value_ids(self):
        cases = (
            ("wpm_dhw_mode", "automatic_comfort", "solar_pv_only", {"1079": "02"}),
            ("wpm_main_mode", "auto", "standby", {"1951": "03"}),
            ("wpm_time_mode", "reduction", "deactivation", {"2149": "01"}),
            ("wpm_user_profile", "profile_a", "profile_c", {"1936": "02"}),
        )
        for key, initial, updated, expected in cases:
            with self.subTest(key=key):
                hass = HomeAssistant()
                coordinator = types.SimpleNamespace(
                    hass=hass,
                    data={key: initial},
                    async_request_refresh=lambda: None,
                )
                client = ValueCaptureClient()
                profile = WpmDeviceProfile()
                description = next(
                    item for item in profile.select_descriptions if item[0] == key
                )
                entity = RemkoSmartWebSelect(
                    coordinator,
                    client,
                    "WIFI Stick - Waermepumpe",
                    profile,
                    description,
                )

                asyncio.run(entity.async_select_option(updated))

                self.assertTrue(entity.available)
                self.assertEqual(client.values, expected)
                self.assertEqual(coordinator.data[key], initial)
                self.assertEqual(entity.current_option, updated)
                self.assertEqual(
                    entity.extra_state_attributes,
                    {
                        "confirmed_option": initial,
                        "pending_confirmation": True,
                        "pending_values": {key: updated},
                    },
                )
                self.assertTrue(entity.wrote_state)
                self.assertEqual(len(hass.scheduled_callbacks), 2)

                coordinator.data = {key: updated}

                self.assertEqual(entity.current_option, updated)
                self.assertEqual(
                    entity.extra_state_attributes,
                    {
                        "confirmed_option": updated,
                        "pending_confirmation": False,
                        "pending_values": None,
                    },
                )

    def test_wpm_select_is_unavailable_and_does_not_write_without_readback(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"wpm_target_temperature": 42},
            async_request_refresh=lambda: None,
        )
        client = ValueCaptureClient()
        profile = WpmDeviceProfile()
        description = next(
            item
            for item in profile.select_descriptions
            if item[0] == "wpm_dhw_mode"
        )
        entity = RemkoSmartWebSelect(
            coordinator,
            client,
            "WIFI Stick - Waermepumpe",
            profile,
            description,
        )

        asyncio.run(entity.async_select_option("solar_pv_only"))

        self.assertFalse(entity.available)
        self.assertIsNone(entity.current_option)
        self.assertIsNone(client.values)
        self.assertNotIn("wpm_dhw_mode", coordinator.data)
        self.assertFalse(hasattr(entity, "wrote_state"))
        self.assertEqual(hass.scheduled_callbacks, [])

    def test_wpm_select_pending_state_rolls_back_after_timeout(self):
        class Coordinator:
            def __init__(self, hass):
                self.hass = hass
                self.data = {"wpm_dhw_mode": "automatic_comfort"}
                self.refresh_count = 0

            async def async_request_refresh(self):
                self.refresh_count += 1

        hass = HomeAssistant()
        coordinator = Coordinator(hass)
        client = ValueCaptureClient()
        profile = WpmDeviceProfile()
        description = next(
            item
            for item in profile.select_descriptions
            if item[0] == "wpm_dhw_mode"
        )
        entity = RemkoSmartWebSelect(
            coordinator,
            client,
            "WIFI Stick - Waermepumpe",
            profile,
            description,
        )

        asyncio.run(entity.async_select_option("solar_pv_only"))
        _delay, expire_callback = next(
            scheduled
            for scheduled in hass.scheduled_callbacks
            if scheduled[0] == PENDING_STATE_TIMEOUT
        )
        asyncio.run(expire_callback(None))

        self.assertEqual(entity.current_option, "automatic_comfort")
        self.assertFalse(entity.extra_state_attributes["pending_confirmation"])
        self.assertEqual(coordinator.refresh_count, 1)

    def test_wpm_select_write_error_rolls_back_pending_state(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"wpm_dhw_mode": "automatic_comfort"},
            async_request_refresh=lambda: None,
        )
        profile = WpmDeviceProfile()
        description = next(
            item
            for item in profile.select_descriptions
            if item[0] == "wpm_dhw_mode"
        )
        entity = RemkoSmartWebSelect(
            coordinator,
            WriteFailureClient(),
            "WIFI Stick - Waermepumpe",
            profile,
            description,
        )

        with self.assertRaises(UnsupportedPayload):
            asyncio.run(entity.async_select_option("solar_pv_only"))

        self.assertEqual(entity.current_option, "automatic_comfort")
        self.assertFalse(entity.extra_state_attributes["pending_confirmation"])

    def test_mxw_timer_service_writes_main_timer_value_ids(self):
        class Services:
            def __init__(self):
                self.handlers = {}

            def async_register(self, domain, service, handler):
                self.handlers[(domain, service)] = handler

        class Coordinator:
            def __init__(self):
                self.refreshed = False

            async def async_request_refresh(self):
                self.refreshed = True

        hass = HomeAssistant()
        hass.services = Services()
        client = ValueCaptureClient()
        coordinator = Coordinator()
        integration_module = _load_integration_module()
        hass.data = {
            "remko_smartweb": {
                "entry": {
                    "client": client,
                    "coordinator": coordinator,
                    "device_name": "WIFI Stick - Arbeitszimmer Obergeschoss",
                }
            }
        }

        integration_module._async_register_services(hass)
        handler = hass.services.handlers[
            ("remko_smartweb", integration_module.SERVICE_SET_MXW_TIMER_SLOTS)
        ]
        call = types.SimpleNamespace(
            data={
                "device_name": "WIFI Stick - Arbeitszimmer Obergeschoss",
                "slots": [
                    {
                        "id": "1195",
                        "active": True,
                        "start_day": 1,
                        "end_day": 5,
                        "time": "08:00",
                        "mode_value": 21,
                    },
                    {
                        "id": "1196",
                        "active": True,
                        "start_day": 1,
                        "end_day": 5,
                        "time": "18:00",
                        "mode": "off",
                    },
                ],
            }
        )

        asyncio.run(handler(call))

        self.assertEqual(client.values, {"1195": "152015", "1196": "154802", "1200": "02"})
        self.assertTrue(coordinator.refreshed)

    def test_local_mqtt_runtime_uses_global_broker_for_redirect_mode(self):
        integration_module = _load_integration_module()
        options = {
            CONF_LOCAL_MQTT_MODE: LOCAL_MQTT_MODE_PORTAL_BROKER,
            CONF_LOCAL_MQTT_HOST: "192.168.2.250",
            CONF_LOCAL_MQTT_PORT: 1884,
        }
        global_broker = {
            CONF_LOCAL_MQTT_HOST: "192.168.2.4",
            CONF_LOCAL_MQTT_PORT: 1883,
            CONF_LOCAL_MQTT_USER: "ha",
            CONF_LOCAL_MQTT_PASSWORD: "secret",
            CONF_LOCAL_MQTT_LAST_PROBE: {"status": "ok"},
        }

        self.assertEqual(
            integration_module._resolve_local_mqtt_connection(
                options,
                LOCAL_MQTT_MODE_PORTAL_BROKER,
                global_broker,
            ),
            ("192.168.2.4", 1883, "ha", "secret", {"status": "ok"}),
        )

    def test_local_mqtt_runtime_keeps_direct_device_host_per_entry(self):
        integration_module = _load_integration_module()
        options = {
            CONF_LOCAL_MQTT_MODE: LOCAL_MQTT_MODE_DEVICE_MQTT,
            CONF_LOCAL_MQTT_HOST: "192.168.2.88",
            CONF_LOCAL_MQTT_PORT: 1883,
        }
        global_broker = {
            CONF_LOCAL_MQTT_HOST: "192.168.2.4",
            CONF_LOCAL_MQTT_PORT: 1883,
        }

        self.assertEqual(
            integration_module._resolve_local_mqtt_connection(
                options,
                LOCAL_MQTT_MODE_DEVICE_MQTT,
                global_broker,
            ),
            ("192.168.2.88", 1883, None, None, None),
        )

    def test_local_mqtt_runtime_cloud_mode_has_no_local_host(self):
        integration_module = _load_integration_module()

        self.assertEqual(
            integration_module._resolve_local_mqtt_connection(
                {},
                LOCAL_MQTT_MODE_CLOUD,
                {
                    CONF_LOCAL_MQTT_HOST: "192.168.2.4",
                    CONF_LOCAL_MQTT_PORT: 1883,
                },
            ),
            (None, DEFAULT_LOCAL_MQTT_PORT, None, None, None),
        )

    def test_local_climate_set_queue_falls_back_to_direct_publish(self):
        class QueuedMqtt:
            local_portal = True
            local_host2portal_mode = False

            def __init__(self):
                self.cleared = False
                self.queued = None
                self.cancelled = False
                self.published = []
                self.wait_timeout = None

            def clear_rx(self):
                self.cleared = True

            def queue_set(self, tx):
                self.queued = tx

            def wait_set_executed(self, timeout):
                self.wait_timeout = timeout
                return False

            def cancel_pending_set(self):
                self.cancelled = True
                self.queued = None

            def publish(self, topic, payload):
                self.published.append((topic, payload))

        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = "V04P27/0123456789ABCDEF"
        client.profile = ClimateDeviceProfile()
        client._beep = False
        client._last_payload = None
        client._last_status = None
        client._local_mqtt_host = "192.168.2.4"
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._read_status_c0 = lambda retries=1: (_ for _ in ()).throw(UnsupportedPayload("no fresh status"))
        client.read_status = lambda: (_ for _ in ()).throw(AssertionError("readback should be skipped"))
        client._mqtt = QueuedMqtt()

        client.prime_status_cache({"_payload": bytes.fromhex("c001453c7f7f00300000005d5300000000000000000099")})
        client.set_values({"power": False})

        self.assertTrue(client._mqtt.cleared)
        self.assertTrue(client._mqtt.cancelled)
        self.assertEqual(client._mqtt.wait_timeout, 1.5)
        self.assertEqual(len(client._mqtt.published), 1)
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/ESP")
        self.assertEqual(payload["CLIENT_ID"], "SMTACUARTTEST")

    def test_cloud_climate_set_accepts_short_core_c0_payload(self):
        from unittest.mock import patch

        full = bytes.fromhex("c001453c7f7f00300000005d5300000000000000000099")
        for size in range(17, 22):
            with self.subTest(payload_length=size):
                client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
                client.device_name = "Synthetic generic AC"
                client.topic = "V04P27/0123456789ABCDEF"
                client.profile = ClimateDeviceProfile()
                client._beep = False
                client._last_payload = None
                client._last_status = None
                client._local_mqtt_host = None
                client._ensure_login = lambda: None
                client._ensure_device = lambda: None
                client._ensure_mqtt = lambda: None
                client._read_status_c0 = lambda retries=1: {"_payload": full[:size]}
                client.read_status = lambda: {"power": "OFF", "mode": "heat", "setpoint": 24.5}
                client._mqtt = FakeMqtt()
                with patch("custom_components.remko_smartweb.client.time.sleep"):
                    client.set_values({"power": False, "mode": "heat", "setpoint": 24.5})
                self.assertEqual(len(client._mqtt.published), 1)
                topic, payload = client._mqtt.published[0]
                self.assertEqual(topic, "V04P27/0123456789ABCDEF/ESP")
                packet = bytes.fromhex(payload["Tx"])
                self.assertEqual(packet[11] & 1, 0)
                self.assertEqual(packet[12] >> 5, 4)
                self.assertEqual(packet[12] & 0x1F, 0x18)

    def test_cloud_climate_set_publishes_esp_immediately(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = "V04P27/0123456789ABCDEF"
        client.profile = ClimateDeviceProfile()
        client._beep = False
        client._last_payload = None
        client._last_status = None
        client._local_mqtt_host = None
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._read_status_c0 = lambda retries=1: {
            "_payload": bytes.fromhex("c001453c7f7f00300000005d5300000000000000000099")
        }
        client.read_status = lambda: {"power": "OFF", "mode": "cool", "setpoint": 21.0}
        client._mqtt = FakeMqtt()

        client.set_values({"power": True, "mode": "cool", "setpoint": 21.0})

        self.assertEqual(len(client._mqtt.published), 1)
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/0123456789ABCDEF/ESP")
        self.assertEqual(payload["CLIENT_ID"], "SMTACUARTTEST")
        self.assertEqual(
            payload["Tx"],
            "AA24AC000000000003024003453C7F7F003000000000000000000000000000000000004EEB",
        )

    def test_local_host2portal_climate_set_publishes_without_readback(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = "V04P27/SMTABCDEF123456"
        client._local_mqtt_command_topic = "V04P27/FEDCBA9876543210"
        client.profile = ClimateDeviceProfile()
        client._beep = False
        client._last_payload = bytes.fromhex("c001453c7f7f00300000005d5300000000000000000099")
        client._last_status = None
        client._local_mqtt_host = "192.168.2.4"
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._read_status_c0 = lambda retries=1: (_ for _ in ()).throw(
            AssertionError("local host2portal writes should use cached payload")
        )
        client.read_status = lambda: (_ for _ in ()).throw(
            AssertionError("local host2portal writes should not wait for readback")
        )
        client._mqtt = FakeMqtt()
        client._mqtt.local_portal = True
        client._mqtt.local_host2portal_mode = True

        client.set_values({"power": True, "mode": "cool", "setpoint": 21.0})

        self.assertEqual(len(client._mqtt.published), 1)
        topic, payload = client._mqtt.published[0]
        self.assertEqual(topic, "V04P27/FEDCBA9876543210/ESP")
        self.assertEqual(payload["CLIENT_ID"], "SMTACUARTTEST")
        self.assertIn("Tx", payload)

    def test_local_host2portal_climate_off_wraps_zero_checksum_to_byte(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "WIFI Stick - Klima Erdgeschoss"
        client.topic = "V04P27/SMTABCDEF123456"
        client._local_mqtt_command_topic = "V04P27/FEDCBA9876543210"
        client.profile = ClimateDeviceProfile()
        client._beep = False
        client._last_payload = bytes.fromhex(
            "c00186287f7f003c000000675900000000000000000099"
        )
        client._last_status = None
        client._local_mqtt_host = "192.168.2.4"
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt = FakeMqtt()
        client._mqtt.local_portal = True
        client._mqtt.local_host2portal_mode = True

        client.set_values({"power": False})

        _topic, payload = client._mqtt.published[0]
        self.assertEqual(
            payload["Tx"],
            "AA24AC00000000000302400286287F7F003C00000000000000000000000000000000000100",
        )
        self.assertEqual(len(payload["Tx"]), 74)

    def test_climate_set_values_retries_stale_readback_before_mismatch_warning(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "MXW"
        client.topic = "V04P27/0123456789ABCDEF"
        client.profile = ClimateDeviceProfile()
        client._beep = False
        client._last_payload = None
        client._last_status = None
        client._local_mqtt_host = None
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._read_status_c0 = lambda retries=1: {
            "_payload": bytes.fromhex("c001453c7f7f00300000005d5300000000000000000099")
        }
        readbacks = deque(
            [
                {"power": "OFF", "mode": "cool", "setpoint": 21.0},
                {"power": "OFF", "mode": "cool", "setpoint": 21.0},
                {"power": "ON", "mode": "cool", "setpoint": 21.0},
            ]
        )
        client.read_status = lambda: readbacks.popleft()
        client._mqtt = FakeMqtt()
        warnings = []
        original_warning = client_module._LOGGER.warning
        original_sleep = client_module.time.sleep
        client_module._LOGGER.warning = lambda msg, *args, **kwargs: warnings.append(str(msg))
        client_module.time.sleep = lambda _seconds: None
        try:
            client.set_values({"power": True, "mode": "cool", "setpoint": 21.0})
        finally:
            client_module._LOGGER.warning = original_warning
            client_module.time.sleep = original_sleep

        self.assertEqual(len(client._mqtt.published), 1)
        self.assertEqual(len(readbacks), 0)
        self.assertFalse(any("readback mismatch" in msg for msg in warnings))

    def test_dhw_esp_write_does_not_fallback_on_cached_readback_mismatch(self):
        client = RemkoSmartWebClient.__new__(RemkoSmartWebClient)
        client.device_name = "DHW"
        client.profile = DomesticHotWaterDeviceProfile()
        client._ensure_login = lambda: None
        client._ensure_device = lambda: None
        client._ensure_mqtt = lambda: None
        client._mqtt_write_rbw_esp_values = lambda values, timeout=10, write_id=None: True
        client._mqtt_write_values_called = False

        def _mqtt_write_values(values, timeout=10, write_id=None):
            client._mqtt_write_values_called = True
            return {"1333": "0226"}

        def _read_status():
            client._last_status_source = "cached_last_status"
            return {"dhw_setpoint": 55.0, "unit": "C"}

        client._mqtt_write_values = _mqtt_write_values
        client.read_status = _read_status

        original_sleep = api_module.time.sleep
        api_module.time.sleep = lambda _seconds: None
        try:
            client.set_value_ids({"1333": "0230"})
        finally:
            api_module.time.sleep = original_sleep

        self.assertFalse(client._mqtt_write_values_called)

    def test_water_heater_rolls_back_optimistic_state_on_failed_write(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "dhw_setpoint": 55.0,
                "setpoint": 55.0,
                "dhw_top_temperature": 55.0,
                "power": "ON",
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        client = WriteFailureClient()
        entity = RemkoSmartWebWaterHeater(
            coordinator,
            client,
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        self.assertEqual(entity._attr_target_temperature_step, 0.5)
        self.assertEqual(entity._attr_translation_key, "domestic_hot_water")

        with self.assertRaises(HomeAssistantError):
            asyncio.run(entity.async_set_temperature(temperature=55.5))

        self.assertEqual(
            coordinator.data,
            {
                "dhw_setpoint": 55.0,
                "setpoint": 55.0,
                "dhw_top_temperature": 55.0,
                "power": "ON",
                "unit": "C",
            },
        )
        self.assertEqual(client.values, {"1333": "022B"})
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_water_heater_vacation_mode_requires_end_date(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "dhw_setpoint": 55.0,
                "power": "ON",
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )
        entity = RemkoSmartWebWaterHeater(
            coordinator,
            WriteFailureClient(),
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        with self.assertRaises(HomeAssistantError):
            asyncio.run(entity.async_set_operation_mode("vacation"))

    def test_water_heater_vacation_mode_writes_end_date_before_mode(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "dhw_vacation_end_date": "2027-05-27",
                "power": "ON",
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )

        class Client:
            def set_value_ids(self, values):
                self.values = values

        client = Client()
        entity = RemkoSmartWebWaterHeater(
            coordinator,
            client,
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        asyncio.run(entity.async_set_operation_mode("vacation"))

        self.assertEqual(list(client.values), [
            "rbw_register:1129",
            "rbw_register:1130",
            "rbw_register:1131",
            "rbw_register:1132",
            "1194",
            "1192",
        ])
        self.assertEqual(client.values["1192"], "0C")

    def test_vacation_end_date_entity_writes_rbw_registers(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"unit": "C"},
            async_request_refresh=lambda: None,
        )

        class Client:
            def set_value_ids(self, values):
                self.values = values

        client = Client()
        entity = RemkoSmartWebVacationEndDate(
            coordinator,
            client,
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        vacation_end_date = date.today() + timedelta(days=15)
        asyncio.run(entity.async_set_value(vacation_end_date))

        self.assertEqual(entity.native_min_value, date.today())
        self.assertEqual(entity.native_value, vacation_end_date)
        self.assertNotIn("dhw_vacation_end_date", coordinator.data)
        self.assertEqual(
            client.values,
            {
                "rbw_register:1129": "0001",
                "rbw_register:1130": f"{vacation_end_date.year % 100:04X}",
                "rbw_register:1131": f"{vacation_end_date.month:04X}",
                "rbw_register:1132": f"{vacation_end_date.day:04X}",
            },
        )
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_vacation_end_date_entity_allows_today_and_rejects_past_dates(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={"unit": "C"},
            async_request_refresh=lambda: None,
        )

        class Client:
            def set_value_ids(self, values):
                self.values = values

        client = Client()
        entity = RemkoSmartWebVacationEndDate(
            coordinator,
            client,
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        asyncio.run(entity.async_set_value(date.today()))

        self.assertEqual(entity.native_value, date.today())
        self.assertEqual(client.values["rbw_register:1132"], f"{date.today().day:04X}")

        with self.assertRaises(HomeAssistantError):
            asyncio.run(entity.async_set_value(date.today() - timedelta(days=1)))

        self.assertNotIn("dhw_vacation_end_date", coordinator.data)
        self.assertEqual(len(hass.scheduled_callbacks), 2)

    def test_water_heater_vacation_mode_allows_today_end_date(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "dhw_vacation_end_date": date.today().isoformat(),
                "power": "ON",
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )

        class Client:
            def set_value_ids(self, values):
                self.values = values

        client = Client()
        entity = RemkoSmartWebWaterHeater(
            coordinator,
            client,
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        asyncio.run(entity.async_set_operation_mode("vacation"))

        self.assertEqual(client.values["1192"], "0C")

    def test_water_heater_vacation_mode_rejects_past_end_date(self):
        hass = HomeAssistant()
        coordinator = types.SimpleNamespace(
            hass=hass,
            data={
                "dhw_vacation_end_date": (date.today() - timedelta(days=1)).isoformat(),
                "power": "ON",
                "unit": "C",
            },
            async_request_refresh=lambda: None,
        )

        class Client:
            def set_value_ids(self, values):
                self.values = values

        client = Client()
        entity = RemkoSmartWebWaterHeater(
            coordinator,
            client,
            "WIFI Stick - Brauchwasserwaermepumpe",
            DomesticHotWaterDeviceProfile(),
        )

        with self.assertRaises(HomeAssistantError):
            asyncio.run(entity.async_set_operation_mode("vacation"))

        self.assertFalse(hasattr(client, "values"))

    def test_water_heater_operation_modes_have_german_translations(self):
        translations = json.loads(
            (COMPONENT_PATH / "translations" / "de.json").read_text(encoding="utf-8")
        )

        mode_translations = translations["entity"]["water_heater"]["domestic_hot_water"]["state"]

        self.assertEqual(set(mode_translations), set(OPERATION_MODES))
        self.assertEqual(mode_translations["speed_heating"], "Schnellheizen")
        self.assertEqual(mode_translations["vacation"], "Urlaub")
        sensor_translations = translations["entity"]["sensor"]
        self.assertEqual(
            sensor_translations["compressor_state"]["state"],
            {"on": "Ein", "off": "Aus"},
        )
        self.assertEqual(
            sensor_translations["electric_heater_state"]["state"],
            {"on": "Ein", "off": "Aus"},
        )

    def test_entity_icons_cover_water_heater_and_climate_modes(self):
        icons = json.loads(
            (COMPONENT_PATH / "icons.json").read_text(encoding="utf-8")
        )

        water_heater_icons = icons["entity"]["water_heater"]["domestic_hot_water"]["state"]
        climate_icons = icons["entity"]["climate"]["climate"]["state_attributes"]

        self.assertEqual(set(water_heater_icons), set(OPERATION_MODES))
        self.assertEqual(water_heater_icons["auto"], "mdi:refresh-auto")
        self.assertEqual(water_heater_icons["vacation"], "mdi:island")
        self.assertEqual(water_heater_icons["hybrid"], "mdi:lightning-bolt")
        self.assertEqual(water_heater_icons["speed_heating"], "mdi:fire")
        self.assertEqual(
            set(climate_icons["fan_mode"]["state"]),
            {"auto", "silent", "low", "medium", "high"},
        )
        self.assertEqual(
            set(climate_icons["swing_mode"]["state"]),
            {"off", "vertical", "horizontal", "both"},
        )
        self.assertEqual(
            set(climate_icons["preset_mode"]["state"]),
            {"none", "eco", "turbo", "sleep", "bioclean", "frost_protection"},
        )


if __name__ == "__main__":
    unittest.main()
