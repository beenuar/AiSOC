package inbox

// StampCollector records which collector delivered an event, in
// metadata.collector.
//
// One forwarder often speaks for many machines: a Fluent Bit agent relaying
// Windows Event Forwarding, a syslog relay in front of a site's firewalls.
// The event's own host field names the machine; without this, nothing names
// the forwarder, so "which machines does this collector speak for" and "which
// collector went quiet" cannot be answered, and a silent collector looks
// exactly like a dozen healthy machines with nothing to say.
//
// The name is the ingest token's label: set by the operator when the token
// was minted, so it names the collector the way they think of it, and it
// cannot be set by whatever is on the other end of the connection. The kind
// says which route delivered it; the template, how it was read.
func StampCollector(ocsf map[string]any, kind string, tok *Token, templateID string) {
	if ocsf == nil || tok == nil {
		return
	}
	metadata, _ := ocsf["metadata"].(map[string]any)
	if metadata == nil {
		metadata = map[string]any{}
		ocsf["metadata"] = metadata
	}
	collector := map[string]any{"kind": kind, "template": templateID}
	if tok.Label != "" {
		collector["name"] = tok.Label
	}
	metadata["collector"] = collector
}
