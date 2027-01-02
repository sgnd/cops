package template

import (
	"crypto/rand"
	"encoding/binary"
	"strings"
)

// maxDatagram is the most one UDP datagram can hold.
const maxDatagram = 65535

// newDNSID is a random ID for a question, so that nobody else can guess it and
// answer in place of the host.
func newDNSID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

// dnsReplyID is the ID of a datagram that is a reply. ok is false for one that
// is shorter than a header or is a question.
func dnsReplyID(msg []byte) (id uint16, ok bool) {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return 0, false
	}
	return binary.BigEndian.Uint16(msg), true
}

// dnsQuery builds a minimal DNS query with this ID for one name, type A, class
// IN. The engine sends it over the guarded UDP connection and matches the
// reply's raw bytes. It encodes only what a template's dns block needs to ask
// a question; the reply is read as bytes, so a template's matchers judge it. A
// name that cannot be encoded gives nil.
func dnsQuery(id uint16, name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil
	}
	// Header: id, flags 0x0100 (recursion desired), 1 question.
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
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
