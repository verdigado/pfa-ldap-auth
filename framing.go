package main

import (
	"bufio"
	"fmt"
	"io"
	"net"

	ldap "github.com/vjeantet/ldapserver"
)

// maxLDAPMessageSize caps the size of a single LDAP request accepted from a
// client. Requests sent to this bridge (binds and searches) are tiny.
const maxLDAPMessageSize = 1 << 20

// The ldapserver library reads each LDAP message with single Read calls and
// ignores short reads. When a request arrives split over several TCP segments
// it decodes a zero padded message, silently drops it without replying (the
// client then waits until its read timeout) and loses the framing of the
// connection. It also panics, and thereby terminates the whole process, when
// a message does not start with an ASN.1 SEQUENCE tag.
//
// framedListener works around this by handing the library only complete
// messages: every message is delivered in exactly two Read calls, the first
// returning the tag and length octets and the second the complete body. This
// matches the way the library consumes its buffered reader, so it never
// observes a short read. Malformed input is reported as a read error, which
// makes the library close just that connection.
type framedListener struct {
	net.Listener
}

func (l framedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return c, err
	}
	return &framedConn{Conn: c, br: bufio.NewReader(c)}, nil
}

// withFramedListener is an ldap.Server option for ListenAndServe.
func withFramedListener(s *ldap.Server) {
	s.Listener = framedListener{Listener: s.Listener}
}

type framedConn struct {
	net.Conn
	br      *bufio.Reader
	pending []byte // bytes of the current chunk not yet handed out
	bodyLen int    // body length still to be read after a header chunk
	inBody  bool   // next chunk is the message body
}

func (c *framedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		if err := c.nextChunk(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// nextChunk reads either the header (tag and length octets) or the complete
// body of the next LDAP message into c.pending.
func (c *framedConn) nextChunk() error {
	if c.inBody {
		body := make([]byte, c.bodyLen)
		if _, err := io.ReadFull(c.br, body); err != nil {
			return err
		}
		c.pending = body
		c.inBody = false
		return nil
	}

	tag, err := c.br.ReadByte()
	if err != nil {
		return err
	}
	if tag != 0x30 {
		return fmt.Errorf("not an LDAP message: expected tag 0x30, got %#x", tag)
	}
	first, err := c.br.ReadByte()
	if err != nil {
		return err
	}
	header := []byte{tag, first}
	length := int(first & 0x7f)
	if first&0x80 != 0 {
		numBytes := length
		if numBytes == 0 || numBytes > 4 {
			return fmt.Errorf("unsupported LDAP message length encoding (%d length octets)", numBytes)
		}
		length = 0
		for i := 0; i < numBytes; i++ {
			b, err := c.br.ReadByte()
			if err != nil {
				return err
			}
			header = append(header, b)
			length = length<<8 | int(b)
		}
	}
	if length > maxLDAPMessageSize {
		return fmt.Errorf("LDAP message of %d bytes exceeds limit of %d bytes", length, maxLDAPMessageSize)
	}
	c.pending = header
	c.bodyLen = length
	c.inBody = length > 0
	return nil
}

// Write passes a response on to the client after repairing its message ID.
// The library hands over exactly one complete LDAP message per call.
func (c *framedConn) Write(p []byte) (int, error) {
	if _, err := c.Conn.Write(fixMessageID(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// fixMessageID repairs the message ID of an encoded LDAP message. The goldap
// encoder writes integers without the leading zero octet BER requires when
// the top bit of the first octet is set, so a message ID of 128 is sent as
// 0x80, which every client decodes as -128. The client cannot match such a
// response to its request and waits until its read timeout: on any
// connection, the requests with message IDs 128 to 255 (and 32768 to 65535,
// ...) appear to be never answered. Anything unexpected is returned unchanged.
func fixMessageID(p []byte) []byte {
	if len(p) < 5 || p[0] != 0x30 {
		return p
	}
	hdrLen, bodyLen := 2, int(p[1])
	if p[1]&0x80 != 0 {
		numBytes := int(p[1] & 0x7f)
		if numBytes == 0 || numBytes > 4 || len(p) < 2+numBytes {
			return p
		}
		bodyLen = 0
		for _, b := range p[2 : 2+numBytes] {
			bodyLen = bodyLen<<8 | int(b)
		}
		hdrLen = 2 + numBytes
	}
	body := p[hdrLen:]
	if bodyLen != len(body) || len(body) < 3 || body[0] != 0x02 {
		return p
	}
	idLen := int(body[1])
	if idLen == 0 || idLen > 4 || len(body) < 2+idLen || body[2]&0x80 == 0 {
		return p
	}

	newBodyLen := len(body) + 1
	out := make([]byte, 0, newBodyLen+6)
	out = append(out, 0x30)
	if newBodyLen < 0x80 {
		out = append(out, byte(newBodyLen))
	} else {
		var lenBytes []byte
		for n := newBodyLen; n > 0; n >>= 8 {
			lenBytes = append([]byte{byte(n)}, lenBytes...)
		}
		out = append(out, 0x80|byte(len(lenBytes)))
		out = append(out, lenBytes...)
	}
	out = append(out, 0x02, byte(idLen+1), 0x00)
	out = append(out, body[2:]...)
	return out
}
