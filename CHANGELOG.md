# Changelog

## v0.5.4-beta.1
- Allow existing generic AC SET commands from complete 17–21-byte C0 core status payloads that omit optional extension bytes; retain the existing command layout and checksums. This addresses a reproducible parser/builder mismatch consistent with issue #18; MXW 204/524 firmware confirmation is still required.
- Reject truncated C0 core status without an index error, preserve long-frame behavior, and keep frost-protection activation rejected when its extension byte has not been observed.
- Include protocol and payload length (not raw device data) when a SET frame cannot be built.

## v0.5.3
- Fix adding another device when an existing SmartWeb account is available by keeping account selector options type-consistent.
- Preserve the translated “Use new credentials” selector label for the active Home Assistant language.

## v0.5.2
- Detect repeated missing device readback only when the redirected local MQTT broker remains connected and fresh WiFi-stick heartbeats are still arriving.
- Close and recreate integration-owned MQTT and cloud-bridge sessions with a 15-minute cooldown, then accept recovery only after fresh parseable device data arrives.
- Expose recovery counters in diagnostics and create a Home Assistant repair issue when integration-local recovery is exhausted; external brokers and container services are never restarted automatically.
- Keep recovery read-only: it never sends climate power, mode, or setpoint commands.

## v0.5.1
- Treat cached WPM status as a debug-level transient fallback instead of a communication warning when the integration still has valid MQTT data.
- Keep WPM switches and number controls unavailable, and reject service writes, until the corresponding value ID has been observed in device readback. This prevents speculative one-time DHW or temperature writes on firmware variants that do not expose those registers.
- Log value-ID differences between incoming MQTT push datasets at debug level, allowing unknown firmware-specific registers to be mapped through controlled portal changes without writing unknown IDs.
- Add a read-only WPM register mapping assistant: a diagnostic button starts a bounded in-memory capture, while a diagnostic sensor exposes changed value IDs with their previous and new values.

## v0.5.0
- Promote the local MQTT transport framework from the beta branch to the stable release: redirected portal-broker mode, direct-device MQTT mode, shared broker settings, per-device stick validation, connection probing, and Home Assistant diagnostics. Individual WPM controls and the optional cloud-command bridge remain explicitly experimental.
- Apply incoming MQTT value updates immediately and keep requested entity states visible only while device confirmation is pending; confirmed readback wins, while write errors and timeouts restore the last confirmed state.
- Add experimental local WPM/WKF telemetry and controls, including operating-mode selects that are exposed only after their registers have been observed.
- Include the beta.19 packet-checksum correction and beta.20 MQTT-session lifecycle fix so malformed edge-case climate commands and reconnect-driven client growth are not carried into the stable release.

## v0.5.0-beta.20
- Keep one MQTT client per configured device across transient disconnects and connection timeouts instead of replacing the session while Paho's old network loop may still reconnect. This prevents orphaned loop threads and an increasing number of broker connections.
- Report MQTT connectivity only after a successful CONNACK and shut sessions down deterministically on integration unload.

## v0.5.0-beta.19
- Keep the generic AC packet checksum within one byte when the packet sum is already divisible by 256, preventing malformed climate commands such as the affected power-off frame.

## v0.5.0-beta.18
- Correct stale redirected-local-MQTT topics from the configured stick IP's unambiguous ARP/MAC mapping, avoiding cross-device topic selection on shared brokers.
- Count native `HOST2PORTAL` traffic as local portal activity and allow the first heartbeat cycle after startup, so healthy redirected sticks no longer produce false idle warnings.
- Keep the cloud/local bridge while its three MQTT connection legs are still pending and only recycle it after an actual connection failure.

## v0.5.0-beta.17
- Only expose experimental WPM operating-mode selects when their register has actually been observed in device readback; unavailable selects also reject direct service writes.
- Show requested device state immediately through a pending overlay for climate, water-heater, number, switch, select, and vacation-date controls across cloud and local transports, without overwriting confirmed coordinator data; device readback confirms it, while write errors or a bounded timeout restore the last confirmed state.
- Include the numerically sorted Value IDs from the latest device readback in communication diagnostics to make register support visible without exposing register contents.

## v0.5.0-beta.16
- Treat parsed local MQTT push value updates (`mqtt_push_values`) and direct local value polls (`local_device_values`) as fresh communication status sources, so diagnostic status no longer flips to degraded just because there is no ESP `/RESP` after a recent value push.

## v0.5.0-beta.15
- Clarify the runtime split between REMKO Cloud, redirected local portal MQTT, and direct local device MQTT. Direct local MQTT reads no longer require a cloud login once the local broker/topic settings are available.
- Align WPM/WKF local MQTT temperature parsing with observed local MQTT register mappings: use value ID `5032` for outdoor temperature and expose value ID `5055` as mixed temperature.
- Add experimental local WPM control entities for domestic hot water target temperature, temperature adjustment, fixed temperature, heating water target temperature, absence mode, party mode, heating circuit mode, and domestic hot water heating.
- Add experimental local WPM operating mode selects for domestic hot water mode, main operating mode, time mode, and user profile.

## v0.5.0-beta.14
- Apply incoming MQTT `HOST2CLIENT`/`PORTAL2CLIENT` value updates to Home Assistant immediately instead of waiting for the next 30-second coordinator poll. The periodic poll remains as a startup/reconnect fallback.
- Keep the local-portal support README status conservative: REMKO Cloud support is only marked fully supported when read and write are both supported on the main branch.
- Remove the unobserved WPM/WKF DHW hysteresis candidate sensors and stop querying value IDs `1334` and `1402` on the WPM profile after tester feedback confirmed those IDs are not returned by the local WKF/WPM 4.26 value path.

## v0.5.0-beta.10
- Prefer the `CLIENT2HOST` SmartWeb value path for WPM/WKF cloud MQTT polling before trying the slower direct ESP Modbus roundtrip, avoiding long waits when the stick only echoes ESP `Tx` messages
- Query the WKF/WPM firmware 4.26 value IDs explicitly (`1082`, `1951`, `5001`, `5033`, `5034`, `5039`, `5055`) so supported temperature/mode values are returned more reliably
- For experimental WPM writes, treat cached readback as unconfirmed and fall back from ESP Modbus writes to the `CLIENT2HOST` value-write path so setpoints and WPM switches still have a chance to apply on sticks that only echo ESP `Tx`

## v0.5.0-beta.9
- Persist the SmartWeb portal MAC address after device metadata resolution so local MQTT setup can reuse it later
- Use the portal MAC as an ARP/neighbor-table hint in the options flow to suggest a direct-device MQTT host candidate for SmartControl/WKF setups

## v0.5.0-beta.8
- Parse WKF/WPM firmware 4.26 local MQTT value IDs such as `1082`, `5034`, `5039`, and `5055`, so direct-device `V04P26` messages can populate the experimental WPM temperature entities
- Add WPM outdoor and water temperature diagnostic sensors for local MQTT value payloads

## v0.5.0-beta.7
- Add best-effort local MQTT credential discovery for direct device MQTT setups: when username and password are left empty, the options flow tries to read the local SmartControl `smt.min.js` file, extract the device MQTT password, and probe with the known default user `0000000000000000`
- Extend direct-device local MQTT probing to include the `V04P26` topic family used by some WKF/Firmware 4.26 installations, without subscribing to broad cloud wildcards

## v0.5.0-beta.6
- Extend WKF/WPM MQTT diagnostics with narrowly scoped `V04P26` response subscriptions (`V04P26/<device-id>/...` and `V04P26/SMT<device-id>/...`) for devices that may still use the firmware 4.26 topic family
- Keep the additional subscriptions device-specific; the integration still does not subscribe to broad cloud topics such as `V04P26/#`

## v0.5.0-beta.5
- Extend WKF/WPM MQTT diagnostics with narrowly scoped `V04P28` response subscriptions (`V04P28/<device-id>/...` and `V04P28/SMT<device-id>/...`) to check whether SmartWeb responses for some sticks are published on the bridge-style topic family
- Add MQTT diagnostic counts by topic prefix so debug logs can distinguish `V04P27` echoes from potential `V04P28` device/portal responses

## v0.5.0-beta.4
- Extend experimental WPM/WKF heat-pump polling to match the SmartWeb portal UART query chain more closely, including the additional holding-register blocks `3:101-200`, `3:201-300`, and `3:301-400`
- Improve MQTT diagnostics by counting received messages by payload kind and topic channel, helping distinguish device/portal responses from local poll echoes in debug logs

## v0.5.0-beta.3
- Include the SmartWeb portal `DEV` value as `DEVID` in `CLIENT2HOST` value polls and writes. This mirrors the v0.4.21 stable fix in the local MQTT beta line and should help WKF/WPM devices that only echoed value poll requests

## v0.5.0-beta.2
- Detect WKF heat pumps as experimental WPM/heat-pump diagnostics devices instead of leaving them on the generic auto-detection parser. This mirrors the v0.4.20 stable fix in the local MQTT beta line

## v0.5.0-beta.1
- Pre-release for testing the experimental local MQTT work. This release is
  intended for users who explicitly want to try local operation and provide
  feedback; cloud-only users should stay on the latest stable release.
- Add an experimental opt-in cloud-command bridge for redirected local MQTT setups, forwarding REMKO app cloud MQTT commands to the local broker and local responses back to the cloud topic
- Add a per-device `Beep on command` switch entity so the command beep can be toggled directly from Home Assistant instead of only through the integration options
- Restore extended AC switch behavior for Value-ID capable climate profiles: Power keeps the Value-ID path, while Eco, Turbo, Sleep, Bioclean, and Frost Protection fall back to the C0/ESP SET path when needed
- Parse the Bioclean flag from C0 status frames so the switch can reflect device state after polling
- Add the redirected WiFi-stick / local portal broker mode, direct local MQTT
  probe groundwork, shared local broker settings, per-device stick-IP
  validation, and diagnostic Local MQTT status sensors
- Add documentation for Mosquitto 2.x listener separation, the stick-facing
  `8883` TLS listener, per-client DNS rewrites with AdGuard Home, and the
  `smartweb.remko.media` certificate requirement

## v0.4.25
- Keep one MQTT client per configured device across transient disconnects and connection timeouts instead of replacing the session while Paho's old network loop may still reconnect. This prevents orphaned loop threads and an increasing number of REMKO cloud connections.
- Report MQTT connectivity only after a successful CONNACK and shut sessions down deterministically on integration unload.

## v0.4.24
- Extend WKF/WPM MQTT diagnostics with narrowly scoped `V04P26` response subscriptions (`V04P26/<device-id>/...` and `V04P26/SMT<device-id>/...`) for devices that may still use the firmware 4.26 topic family
- Keep the additional subscriptions device-specific; the integration still does not subscribe to broad cloud topics such as `V04P26/#`

## v0.4.23
- Extend WKF/WPM MQTT diagnostics with narrowly scoped `V04P28` response subscriptions (`V04P28/<device-id>/...` and `V04P28/SMT<device-id>/...`) to check whether SmartWeb responses for some sticks are published on the bridge-style topic family
- Add MQTT diagnostic counts by topic prefix so debug logs can distinguish `V04P27` echoes from potential `V04P28` device/portal responses

## v0.4.22
- Extend experimental WPM/WKF heat-pump polling to match the SmartWeb portal UART query chain more closely, including the additional holding-register blocks `3:101-200`, `3:201-300`, and `3:301-400`
- Improve MQTT diagnostics by counting received messages by payload kind and topic channel, helping distinguish device/portal responses from local poll echoes in debug logs

## v0.4.21
- Include the SmartWeb portal `DEV` value as `DEVID` in `CLIENT2HOST` value polls and writes. This should help WKF/WPM devices that were detected correctly in v0.4.20 but only echoed the poll request without returning usable status values

## v0.4.20
- Detect WKF heat pumps as experimental WPM/heat-pump diagnostics devices instead of leaving them on the generic auto-detection parser. This should allow WKF users to test the heat-pump status path and provide useful diagnostics if firmware-specific value mappings are still missing

## v0.4.19
- Keep the browser-like SmartWeb user agent on the full account HTTP session, not only on the login request. v0.4.18 fixed login itself, but REMKO can also block follow-up requests such as `/rest/liste` and device detail pages when they use the default Python/requests user agent
- Listen for SmartWeb `PORTAL2CLIENT` value responses in addition to `HOST2CLIENT`, matching the official SmartWeb frontend behavior
- Treat immediately stale climate SET readback as pending confirmation instead of warning that the command may have been ignored

## v0.4.18
- Fix SmartWeb login after REMKO started rejecting the `User-Agent: Home Assistant` login header; login now uses a browser-like user agent. Follow-up requests were hardened further in v0.4.19

## v0.4.17
- Fix climate SET command rejections caused by non-canonical fan byte values — when an AC unit was previously in dry mode, its C0 status returns a fan value (e.g. `0x65`) outside the valid SET encoding set `{20, 40, 60, 80, 102}`; the fan byte is now normalized to the nearest canonical value before sending
- Add per-device "Beep on command" option for climate devices — when enabled, the AC unit confirms each received command with a beep (disabled by default, configurable under device options → Climate Options)
- Add debug logging for climate SET frames: logs the C0 payload bytes, the outgoing TX hex, and a structured readback comparison (intended vs. actual power/mode/setpoint) after each write
- Log a warning when SET readback shows the AC unit did not apply the command, and a debug entry when the fan byte is normalized from a non-canonical raw value

## v0.4.16
- Fix NameError "name 'DEVICE_KIND_CLIMATE' is not defined" introduced in v0.4.15 that caused all status updates to fail on warmwater heat pump (RBW/DHW) devices

## v0.4.15
- Apply specialized AC profile auto-detection also to DEVICE_KIND_CLIMATE devices, not only DEVICE_KIND_AUTO devices

## v0.4.14
- Fix climate write commands for Generic AC devices (MXW, Klima) — when the initial C0 status read times out in the Home Assistant context, the integration now falls back to the last known payload instead of silently dropping the write command

## v0.4.13
- Add icon (`mdi:snowflake-thermometer`) for the Frost Protection preset mode in the climate card

## v0.4.12
- Add Frost Protection as a preset mode in the climate entity — it now appears in the climate card alongside Eco, Turbo, Sleep, and Bioclean and is mutually exclusive with the other presets

## v0.4.11
- Add `User-Agent: Home Assistant` header to the SmartWeb login request — required after a recent REMKO firmware update that rejects login attempts without a User-Agent header (affects WIFI Stick / Klimaanlage devices)
- Add REMKO value ID `1199` to the status query list — Frost Protection state was parsed and the switch entity existed since v0.3.8, but the register was never actually queried, so the entity always showed the wrong state
- Add a Last Synchronisation diagnostic sensor (`last_sync`) that shows the timestamp of the last successful data fetch from the device

## v0.4.8
- Add RBW/DHW sensors for compressor state and electric heater state
- Add diagnostic RBW/DHW runtime sensors for total compressor runtime and total electric heater runtime
- Parse the new values from both SmartWeb value snapshots and direct RBW Modbus register reads

## v0.4.7
- Register the MXW timer Lovelace card route only once per Home Assistant instance
- Fix startup failures when multiple REMKO SmartWeb devices are configured and set up in parallel

## v0.4.6
- Add the Home Assistant `http` component to the integration manifest dependencies
- Fix hassfest validation for the static Lovelace card registration used by the MXW timer card

## v0.4.5
- Fix RBW/DHW Vacation end-date writes by sending the year as the two-digit value expected by the REMKO frontend mapping
- Allow today's date for the DHW vacation end date while rejecting dates in the past
- Remove the unsupported DHW `heat` operation from the Home Assistant water-heater mode list
- Add experimental MXW timer schedule parsing for the six SmartWeb timer slots (`1195`, `1196`, `1197`, `1198`, `1210`, `1211`)
- Add a compact custom Lovelace card and service for editing MXW timer slots with day range, time, active state, and raw mode value
- Keep MXW timer mode values conservative until validated raw values are available for per-timer temperature mapping
- Add regression tests for Vacation date encoding, date validation, DHW operation modes, and MXW timer slot mapping

## v0.4.4
- Add Home Assistant entity translations for climate, domestic hot water, dehumidifier, heat-pump, sensor, switch, number, and date entities
- Add German translations for DHW operation modes, climate fan/swing/preset modes, diagnostic entities, and mapped LTE/KWT/WPM values
- Add a DHW vacation end-date date entity based on the RBW SmartWeb mapping (`1407` / registers `1129`-`1132`)
- Require a configured DHW vacation end date before enabling Vacation mode from the water-heater entity
- Parse RBW vacation end-date status from direct ESP/Modbus reads and write the date before switching the DHW mode to Vacation
- Log RBW raw register mapping changes in debug mode to make future SmartWeb mapping work easier
- Update the README with the new Vacation mode workflow

## v0.4.2
- Replace the separate profile, portal, and MQTT diagnostic entities with one compact Diagnostics sensor whose attributes keep the same metadata
- Remove legacy individual diagnostic entities from Home Assistant's entity registry when setting up the compact Diagnostics sensor
- Keep Diagnostics sensor attributes dynamic so late-discovered portal metadata appears without recreating entities
- Restore 0.5 °C target-temperature steps for domestic hot water / RBW water-heater entities
- Update RBW 302 Pro documentation to reflect user-validated target temperature writes and status updates
- Poll RBW 302 Pro status through the frontend's direct ESP/Modbus read ranges (`1001`, `1091`, `2001`) instead of relying on app-triggered `HOST2CLIENT` values
- Add direct ESP/Modbus status polling for KWT and the exposed WPM values, derived from the frontend read chains
- Add `last_successful_value_update` attributes to regular sensors so transient missing values are easier to diagnose
- Merge partial status reads with the previous state so missing or `null` fields keep their last valid value
- Parse double-encoded MQTT `Rx` payloads to improve automatic polling for devices that return wrapped JSON responses
- Replace large warning-level write payloads with structured write logs that include a shared `write_id`, compact response summaries, readback status, fallback reasons, and mismatches
- Add compact debug poll summaries and one-shot support snapshots for unparseable status responses
- Rename the climate `sleep` extra switch to `Sleep / Silent Mode` so it is easier to find in Home Assistant
- Treat RBW/DHW ESP write confirmation as pending when only cached status is available, avoiding slow fallback attempts and false service-call failures
- Add a first experimental ESP `Tx` write implementation for RKL, BL/AUX, and NWT-style AC UART devices based on the frontend `Free_set`, `Aux_set`, and `NWT_set` frame builders
- Add experimental LTE power / target humidity writes using the frontend `LTE_set` ESP `Tx` frame
- Add experimental WPM/WPK/WKM/SQW write mappings for selected value IDs (`4110`, `4113`, `5774`, `1352`, `2179`) using the frontend Modbus ESP `Tx` path and poll these IDs plus read-only unit state `5734`
- Add number entities for writable target humidity and mapped WPM setpoint values
- Add regression tests for diagnostic sensor creation, double-encoded MQTT responses, and RBW/DHW half-degree temperature steps

## v0.3.8
- Enable Home Assistant switch entities for REMKO SmartWeb climate extras
- Add switches for Turbo, Silent Mode, Bioclean, and Frost Protection when supported by the current data snapshot
- Parse and write the climate frost protection state using REMKO value ID `1199` and the matching C0 payload bit
- Keep LED Display / `nightLight` values as diagnostics only because the MXW SmartWeb frontend does not map value ID `1298` back into a generic AC write command
- Query REMKO value ID `1298` so testers can verify whether SmartWeb exposes the indoor-unit display state
- Hide unsupported extra switches for value-ID based devices when their profile cannot write the corresponding value
- Expand portal type detection for additional REMKO device families found in the bundled frontend JavaScript
- Distinguish RKL 495, RKL 355, and BL/AUX AC UART devices from MXW-style climate devices and keep them read-only until their protocol-specific write paths are implemented
- Add diagnostic sensors for the selected profile class, protocol, and write-support status
- Add tests for climate extras, device metadata extraction, and portal type based profile detection

## v0.3.5
- Read SID, SK, SMT_USER, DEV, NAME, and TYPE from the SmartWeb `smt.html` portal URL when available
- Prefer the portal `TYPE`/`NAME` metadata for early profile selection before MQTT value auto-detection
- Add diagnostic sensors for detected profile, portal ID, portal name, portal type, portal DEV, and redacted MQTT topic
- Reject incomplete SmartWeb MQTT topics so integrations no longer subscribe to `V04P27//...` when SID resolution fails
- Write domestic hot water / RBW target temperature, power, and mode through the same ESP command path used by the REMKO frontend
- Write KWT 180-300 DC setpoint, power, mode, fan, and swing commands through ESP Modbus frames with CRC validation
- Keep CLIENT2HOST value writes as a fallback while preferring device-specific ESP writes for RBW/DHW and KWT devices
- Add tests for MQTT topic validation and RBW/DHW and KWT ESP command generation

## v0.3.4
- Retry device resolution through a fresh `/rest/liste` lookup when SmartWeb status/value responses stay empty or unparseable
- Avoid reusing a stored device path during forced device-list refreshes so stale paths can recover automatically
- Use whole-degree target temperature steps for climate and water-heater entities to match REMKO device behavior
- Report unconfirmed water-heater writes as Home Assistant service errors instead of unexpected websocket exceptions
- Add tests for forced device-list refreshes and whole-degree water-heater behavior

## v0.3.3
- Improve domestic hot water / RBW mode parsing for long padded SmartWeb values so Eco/On states are detected correctly
- Make SmartWeb value writes stricter by ignoring CLIENT2HOST echoes and requiring confirmed HOST2CLIENT readback values
- Roll back optimistic water-heater state updates when a SmartWeb value write is not confirmed
- Include full SmartWeb status query IDs in value-write requests and improve SMT_USER / MQTT credential handling
- Add profile-based SmartWeb value write mappings for DHW/RBW and KWT devices
- Enable KWT climate value writes for target temperature, power, mode, fan, and swing
- Add tests for padded DHW states, write confirmation, query-list payloads, and water-heater rollback behavior

## v0.3.0
- Add read-only profiles for LTE / dehumidifier-style devices and KWT 180-300 DC
- Improve domestic hot water / RBW parsing with setpoint, top/bottom temperature, ambient temperature, mode, and power state
- Add experimental domestic hot water / RBW water-heater entity for target temperature, operation mode, and on/off writes
- Add SmartWeb value-ID write path over CLIENT2HOST with warning-level payload, response, and readback logs for testers
- Expand SmartWeb value polling to include IDs observed in the REMKO frontend for AC, KWT, DHW/RBW, and LTE devices
- Fix SMT_USER and global variable extraction from SmartWeb pages so initial CLIENT2HOST value polling works more reliably
- Add humidity units/device class for percentage sensors

## v0.2.3
- Add diagnostic debug logging for unsupported or not-yet-mapped REMKO SmartWeb devices
- Improve unsupported-device diagnostics with MQTT topic summaries and outgoing Tx echo detection
- Subscribe to CLIENT2HOST during diagnostics and report whether non-Tx MQTT messages were received
- Retry and pace SmartWeb device-list requests to reduce transient setup failures
- Report the underlying SmartWeb device-list reason when setup cannot find a configured device
- Store internal SmartWeb device paths and use them before falling back to name lookup
- Add specific SmartWeb exception types for login, device-list, device-resolution, and unsupported-payload failures
- Add exponential polling backoff based on the configured scan interval, capped at 5 minutes
- Mask likely sensitive values in diagnostic debug logs
- Add instructions and an issue template for new device support requests
- Update repository links and code owner metadata

## v0.2.0
- Increase tail length for HTML parsing
- Fix thread-safety error: replace lambda with async def in async_call_later callbacks

## v0.1.10
- Configurable indoor unit model (MXW 204/264/354/524 or Other)
- Defaults min/max temperature based on selected model

## v0.1.8
- Climate preset modes (eco, turbo, sleep, bioclean)
- HVAC action reporting for nicer UI
- Optimistic updates skip setpoint changes
- My Home Assistant quick-add link in README

## Unreleased
- Remove switch entities in favor of climate preset dropdown
## v0.1.6
- Auto-select device when only one exists
- Configurable min/max temperature bounds in options

## v0.1.4
- Persistent MQTT session for stability
- CLIENT2HOST polling fallback for status
- Auto-detect device selection in config flow
- Delay refresh after SET to reduce UI flicker

## v0.1.3
- Read-before-write with readback after SET

## v0.1.2
- Keep last data on transient update failures

## v0.1.1
- Initial HACS release tag
