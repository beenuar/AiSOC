package syslog

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"
)

// The fixtures are lines Zyxel firewalls were published emitting; their
// sources are in testdata/zyxel/README.md.
func fixtureLines(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "zyxel", name))
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()
	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if scanner.Text() != "" {
			lines = append(lines, scanner.Text())
		}
	}
	if len(lines) == 0 {
		t.Fatalf("fixture %s is empty", name)
	}
	return lines
}

func mustParse(t *testing.T, line string) *Message {
	t.Helper()
	msg, err := Parse(line)
	if err != nil {
		t.Fatalf("Parse(%q): %v", line, err)
	}
	return msg
}

func TestEveryZyxelLineGoesToTheZyxelTemplate(t *testing.T) {
	for _, name := range []string{"cef.log", "vantage.log"} {
		for _, line := range fixtureLines(t, name) {
			if got := TemplateFor(mustParse(t, line)); got != ZyxelTemplateID {
				t.Errorf("%s: template = %q, want %q for %q", name, got, ZyxelTemplateID, line)
			}
		}
	}
}

func TestOtherVendorsKeepTheirFormatsTemplate(t *testing.T) {
	cases := map[string]string{
		"<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8":                                                 "syslog",
		"<13>Sep 19 08:26:10 host CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|src=10.0.0.1 dst=2.1.2.2 spt=1232": "cef-syslog",
		`host src="not zyxel"`: "syslog",
	}
	for line, want := range cases {
		if got := TemplateFor(mustParse(t, line)); got != want {
			t.Errorf("template for %q = %q, want %q", line, got, want)
		}
	}
}

func TestZyxelCEFKeepsDeviceAddressesAndCategory(t *testing.T) {
	msg := mustParse(t, fixtureLines(t, "cef.log")[0])
	want := map[string]string{
		"DeviceVendor":  "ZyXEL",
		"DeviceProduct": "USG FLEX 200",
		"DeviceVersion": "5.36(ABUI.1)",
		"devID":         "000000000001",
		"dvchost":       "usgflex200",
		"src":           "198.51.100.7",
		"dst":           "203.0.113.9",
		"spt":           "500",
		"dpt":           "500",
		"cat":           "IKE",
	}
	for key, value := range want {
		if got := msg.Extension[key]; got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
	if msg.Hostname != "usgflex200" || msg.Severity != "info" {
		t.Errorf("host=%q severity=%q, want usgflex200 and info (priority 142)", msg.Hostname, msg.Severity)
	}
}

func TestZyxelCEFValueWithSpacesAndColonsStaysWhole(t *testing.T) {
	msg := mustParse(t, fixtureLines(t, "cef.log")[2])
	if got := msg.Extension["msg"]; got != "cpu:2,memory:39,sessions:237,uptime:7 days, 12:08:53" {
		t.Errorf("msg = %q", got)
	}
	if msg.Extension["cat"] != "System Monitoring" || msg.Extension["ZYlevel"] != "notice" || msg.Extension["ZYnote"] != "SYSTEM STATUS" {
		t.Errorf("cat=%q ZYlevel=%q ZYnote=%q", msg.Extension["cat"], msg.Extension["ZYlevel"], msg.Extension["ZYnote"])
	}
}

func TestZyxelSyslogFormatIsReadIntoFields(t *testing.T) {
	msg := mustParse(t, fixtureLines(t, "vantage.log")[1])
	if msg.Format != FormatZyxel {
		t.Fatalf("format = %q, want %q", msg.Format, FormatZyxel)
	}
	want := map[string]string{
		"src":   "192.0.2.5",
		"spt":   "50251",
		"dst":   "192.0.2.66",
		"dpt":   "8530",
		"msg":   "Match default rule, DROP",
		"note":  "ACCESS BLOCK",
		"user":  "user1",
		"devID": "000000000003",
		"cat":   "Security Policy Control",
	}
	for key, value := range want {
		if got := msg.Extension[key]; got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
	if msg.Hostname != "fw-site-a" {
		t.Errorf("hostname = %q, want fw-site-a", msg.Hostname)
	}
	if msg.Message != "Match default rule, DROP" {
		t.Errorf("message = %q", msg.Message)
	}
}

func TestAYearAfterTheTimestampIsTheYearNotTheHost(t *testing.T) {
	msg := mustParse(t, fixtureLines(t, "vantage.log")[0])
	if msg.Hostname != "usgflex100" {
		t.Errorf("hostname = %q, want usgflex100", msg.Hostname)
	}
	if msg.Timestamp != "2024-01-26T16:54:41Z" {
		t.Errorf("timestamp = %q, want the device's own year", msg.Timestamp)
	}
	if msg.AppName != "" {
		t.Errorf("app name = %q; src=\"0.0.0.0 is not a syslog tag", msg.AppName)
	}
	if msg.Extension["src"] != "0.0.0.0" || msg.Extension["spt"] != "0" {
		t.Errorf("src=%q spt=%q", msg.Extension["src"], msg.Extension["spt"])
	}
	if got := msg.Extension["msg"]; got != "name=wan,status=1000M/Full,TxPkts=172906055,RxPkts=224208875,Collision=0,TxB/s=8751,RxB/s=27903" {
		t.Errorf("msg = %q; pairs inside a quoted value are part of it", got)
	}
}

func TestAnAddressWithoutAPortIsLeftAlone(t *testing.T) {
	msg := mustParse(t, `fw src="2001:db8::1" dst="[2001:db8::2]:443" msg="x" cat="Security Policy Control"`)
	if msg.Extension["src"] != "2001:db8::1" || msg.Extension["spt"] != "" {
		t.Errorf("src=%q spt=%q; an IPv6 address has no port to split", msg.Extension["src"], msg.Extension["spt"])
	}
	if msg.Extension["dst"] != "2001:db8::2" || msg.Extension["dpt"] != "443" {
		t.Errorf("dst=%q dpt=%q", msg.Extension["dst"], msg.Extension["dpt"])
	}
}

func TestAQuoteInsideAValueEndsNothingEarly(t *testing.T) {
	msg := mustParse(t, `fw src="192.0.2.1:1" dst="192.0.2.2:2" msg="user \"a b\" denied" cat="User"`)
	if msg.Extension["msg"] != `user "a b" denied` || msg.Extension["cat"] != "User" {
		t.Errorf("msg=%q cat=%q", msg.Extension["msg"], msg.Extension["cat"])
	}
}

func TestATagStillParsesWhenItIsOne(t *testing.T) {
	// RFC 3164 §5.4, Example 1: the year handling must not touch an
	// ordinary line, and a real tag is still a tag.
	msg := mustParse(t, "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8")
	if msg.Hostname != "mymachine" || msg.AppName != "su" {
		t.Errorf("host=%q app=%q", msg.Hostname, msg.AppName)
	}
}
