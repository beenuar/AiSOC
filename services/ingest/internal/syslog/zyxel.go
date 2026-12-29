package syslog

import "strings"

// Zyxel firewalls (USG FLEX, ATP, and the uOS USG FLEX H series, Nebula
// managed or not) offer two remote log formats, and both arrive here.
//
// "CEF/Syslog" is CEF with DeviceVendor ZyXEL and the Zyxel category in
// `cat`; the CEF reader already splits it, so all it needs is the Zyxel
// template, which knows what `devID`, `dvchost` and the categories mean.
//
// "Syslog" (Zyxel's Vantage Report format) is a run of key="value" pairs:
//
//	src="192.0.2.5:50251" dst="192.0.2.66:8530" msg="Match default rule, DROP" note="ACCESS BLOCK" user="user1" devID="..." cat="Security Policy Control"
//
// Read as plain RFC 3164 it went wrong twice: `src="192.0.2.5` passed for a
// syslog tag (it is under 32 octets with no space), and the addresses kept
// their ports glued on. Firmware of the 5.3x generation also writes the year
// after the timestamp, which the header reader took for the hostname; that
// fix is in parseRFC3164Header because it is not Zyxel's alone.

// FormatZyxel is Zyxel's own "Syslog" format.
const FormatZyxel Format = "zyxel"

// ZyxelTemplateID is the inbox template both Zyxel formats are normalised with.
const ZyxelTemplateID = "zyxel-usg-flex"

func isZyxelCEF(msg *Message) bool {
	return msg.Format == FormatCEF && strings.EqualFold(strings.TrimSpace(msg.Extension["DeviceVendor"]), "zyxel")
}

// readZyxelSyslog recognises the Vantage format in an RFC 3164 or
// unstructured message and reads its pairs. The signature is the fixed
// opening Zyxel writes, src= then dst= then msg=, all quoted; a line that
// merely contains a quoted src is not taken for Zyxel's.
func readZyxelSyslog(msg *Message) {
	text := msg.Message
	host := ""
	if !strings.HasPrefix(text, `src="`) {
		// A line with no syslog header, as some collectors relay it, starts
		// with the device's name.
		first, tail, found := strings.Cut(text, " ")
		if !found || msg.Hostname != "" || strings.ContainsAny(first, `="`) || !strings.HasPrefix(tail, `src="`) {
			return
		}
		host, text = first, tail
	}
	if !strings.Contains(text, ` dst="`) || !strings.Contains(text, ` msg="`) {
		return
	}
	pairs := parseQuotedPairs(text)
	if pairs["src"] == "" && pairs["msg"] == "" {
		return
	}
	msg.Format = FormatZyxel
	if host != "" {
		msg.Hostname = host
	}
	for key, value := range pairs {
		msg.Extension[key] = value
	}
	for _, side := range [][2]string{{"src", "spt"}, {"dst", "dpt"}} {
		address, port := splitAddress(msg.Extension[side[0]])
		msg.Extension[side[0]] = address
		if port != "" && msg.Extension[side[1]] == "" {
			msg.Extension[side[1]] = port
		}
	}
	if text := msg.Extension["msg"]; text != "" {
		msg.Message = text
	}
}

// parseQuotedPairs reads `key="value" key=value` pairs. A quoted value runs
// to the next unescaped quote, so spaces, commas and `=` inside it stay in
// it; an unterminated quote takes the rest of the line rather than dropping
// it.
func parseQuotedPairs(s string) map[string]string {
	out := map[string]string{}
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		start := i
		for i < len(s) && isPairKeyByte(s[i]) {
			i++
		}
		if i == start || i >= len(s) || s[i] != '=' {
			for i < len(s) && s[i] != ' ' {
				i++
			}
			continue
		}
		key := s[start:i]
		i++
		if i < len(s) && s[i] == '"' {
			i++
			var value strings.Builder
			for i < len(s) {
				c := s[i]
				if c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					value.WriteByte(s[i+1])
					i += 2
					continue
				}
				i++
				if c == '"' {
					break
				}
				value.WriteByte(c)
			}
			out[key] = value.String()
			continue
		}
		valueStart := i
		for i < len(s) && s[i] != ' ' {
			i++
		}
		out[key] = s[valueStart:i]
	}
	return out
}

func isPairKeyByte(c byte) bool {
	return c == '_' || c == '-' || c == '.' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// splitAddress separates "192.0.2.5:443" and "[2001:db8::1]:443" into
// address and port. A bare IPv6 address has colons and no port, so it is
// returned whole.
func splitAddress(value string) (string, string) {
	if strings.HasPrefix(value, "[") {
		if end := strings.Index(value, "]:"); end > 0 && isDigits(value[end+2:]) {
			return value[1:end], value[end+2:]
		}
		return strings.TrimSuffix(strings.TrimPrefix(value, "["), "]"), ""
	}
	if strings.Count(value, ":") == 1 {
		if address, port, _ := strings.Cut(value, ":"); isDigits(port) {
			return address, port
		}
	}
	return value, ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
