# Zyxel syslog fixtures

Every line here is a line Zyxel firewalls were published emitting, with only
addresses, device IDs, cookies and user names replaced (documentation
addresses from RFC 5737, zero-padded device IDs, `user1`). Nothing was
written from the parser's output.

| File | Line | Device and firmware | Published at |
| --- | --- | --- | --- |
| `cef.log` | 1 | USG FLEX 200, 5.36(ABUI.1), CEF/Syslog | Zyxel Community, "Syslog / CEF format" (discussion 16986) |
| `cef.log` | 2 | USG FLEX 100, 5.37(ABUH.1), CEF/Syslog | Zyxel Community, "syslog RFC3164 issue" (discussion 20891) |
| `cef.log` | 3 | USG FLEX 200, 5.36(ABUI.1), CEF/Syslog | Zyxel Community, "NWA50AX logging is buggy" (discussion 17057) |
| `vantage.log` | 1 | USG FLEX 100, 5.37, Syslog | Zyxel Community, "syslog RFC3164 issue" (discussion 20891); the year after the timestamp is the device's, as published |
| `vantage.log` | 2 | USG 310, Syslog | Netsurion, "Integration Guide Zyxel Firewall"; published without a priority or timestamp, so it stays without them |

None of these is a capture from a USG FLEX H (uOS) device: no uOS line has
been published that we could find. Zyxel's uOS user guide offers the same two
remote formats ("Syslog" and "CEF/Syslog"), the same log fields and the same
priority names, and the parser is built to those. A sanitised uOS capture
added here, with its model and firmware in this table, is the way to confirm
a device.
