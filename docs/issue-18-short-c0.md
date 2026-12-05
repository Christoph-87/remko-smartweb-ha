# Issue #18: generic AC SET-frame construction

## Reproduced defect

The generic C0 reader consumes core fields through payload byte 16 and already treats frost-protection byte 21 as optional. Before this patch, the SET builder nevertheless rejected every payload shorter than 22 bytes. A complete 17–21-byte core could therefore be read successfully but could not produce a command, raising `Failed to build SET frame`.

The regression inputs are **synthetic shortened variants of an existing test fixture**, not captures from the reporter's MXW 204/524 devices. This reproduces a code defect consistent with the report; it does not yet prove the reporter's payload length or hardware acceptance.

## Narrow correction

- Accept complete generic C0 core status with at least 17 bytes; reject shorter core frames before reading fields.
- Keep the established 25-byte SET body, header, CRC and packet checksum unchanged. Preserve all existing long-frame output.
- Treat a missing optional frost byte as unset for ordinary commands. Do not activate frost protection from a short status that never supplied the feature byte.
- Include protocol and C0 payload length in build errors, without raw status, credentials or device identifiers.
- No new device protocol, value-ID mapping, transport, dependency or Home Assistant entity API is introduced.

## Verification and remaining hardware check

Tests cover power, target temperature and HVAC mode for each core length 17–21, command CRC/checksum/length, unchanged input, malformed-core rejection, long-frame golden output, optional frost behavior, and the mocked MQTT publish path. Existing local/cloud tests remain in the full suite.

Before considering issue #18 resolved, the reporter should test the candidate and confirm each basic command with **fresh device readback**, not only the Home Assistant pending state. If it still fails, provide the new protocol/payload-length error and redacted communication diagnostics; never credentials, SID/SK, MQTT topics or full account/config-entry dumps. A matching payload length alone does not establish that the device accepted the command. Do not close the issue solely because unit tests pass.

No production integration or physical climate settings were changed while developing this patch. Tests use Home Assistant stubs; live compatibility with HA 2026.12.0 and the reporter's firmware v1.2 remains to be confirmed.
