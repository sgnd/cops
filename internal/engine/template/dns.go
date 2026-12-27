package template

import "strings"

// dnsQuery builds a minimal DNS query for one name, type A, class IN. The
// engine sends it over the guarded UDP connection and matches the reply's raw
// bytes. It encodes only what a template's dns block needs to ask a question;
// the reply is read as bytes, so a template's matchers judge it. A name that
// cannot be encoded gives an empty query, which the server ignores.
func dnsQuery(name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil
	}
	// Header: id 0x1234, flags 0x0100 (recursion desired), 1 question.
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0x00)       // root label
	msg = append(msg, 0x00, 0x01) // type A
	msg = append(msg, 0x00, 0x01) // class IN
	return msg
}
