package syslog

// : Which OCSF template each parsed format is projected through. CEF and
// : LEEF carry vendor, product and severity of their own, so projecting them
// : through the plain syslog template would throw that away and file an
// : ArcSight finding as an anonymous log line.
var templateForFormat = map[Format]string{
	FormatRFC5424:      "syslog",
	FormatRFC3164:      "syslog",
	FormatUnstructured: "syslog",
	FormatCEF:          "cef-syslog",
	FormatLEEF:         "leef-syslog",
	FormatZyxel:        ZyxelTemplateID,
}

// TemplateFor names the inbox template a parsed line is normalised with.
func TemplateFor(msg *Message) string {
	if msg.Format == FormatZyxel || isZyxelCEF(msg) {
		return ZyxelTemplateID
	}
	if id := templateForFormat[msg.Format]; id != "" {
		return id
	}
	return RequiredTemplateID
}
