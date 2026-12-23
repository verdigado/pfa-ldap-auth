package main

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ldapclient "github.com/go-ldap/ldap/v3"
	ldap "github.com/vjeantet/ldapserver"
)

func TestMailboxMapConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				m := fmt.Sprintf("user%d@example.com", i)
				u := UUIDv4FromString(m)
				addMailboxMapEntry(u, m)
				if got, ok := getMailboxMapEntry(u[:16]); !ok || got != m {
					t.Errorf("lookup %s: got %q %v", u[:16], got, ok)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if n := mailboxMapLen(); n != 2000 {
		t.Errorf("expected 2000 deduplicated entries, got %d", n)
	}
}

// splitConn writes every message in several TCP segments, like a request that
// was fragmented on its way to the server.
type splitConn struct {
	net.Conn
	chunk int
}

func (c splitConn) Write(p []byte) (int, error) {
	for off := 0; off < len(p); off += c.chunk {
		end := min(off+c.chunk, len(p))
		if _, err := c.Conn.Write(p[off:end]); err != nil {
			return off, err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return len(p), nil
}

func startTestServer(t *testing.T, framed bool) string {
	t.Helper()
	ldap.Logger = ldap.DiscardingLogger
	server := ldap.NewServer()
	routes := ldap.NewRouteMux()
	routes.Search(func(w ldap.ResponseWriter, m *ldap.Message) {
		w.Write(ldap.NewSearchResultDoneResponse(ldap.LDAPResultSuccess))
	})
	routes.Abandon(handleAbandon)
	server.Handle(routes)
	addr := make(chan string, 1)
	go server.ListenAndServe("127.0.0.1:0", func(s *ldap.Server) {
		if framed {
			withFramedListener(s)
		}
		addr <- s.Listener.Addr().String()
	})
	t.Cleanup(server.Stop)
	return <-addr
}

func search(t *testing.T, addr string, chunk int, filter string) error {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := ldapclient.NewConn(splitConn{Conn: raw, chunk: chunk}, false)
	conn.Start()
	defer conn.Close()
	conn.SetTimeout(2 * time.Second)
	_, err = conn.Search(ldapclient.NewSearchRequest("dc=example,dc=com",
		ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
		filter, []string{"cn"}, nil))
	return err
}

// A search request that arrives in several TCP segments must still be
// answered. Without the framed listener the library drops it silently.
func TestFragmentedRequestIsAnswered(t *testing.T) {
	addr := startTestServer(t, true)
	for _, chunk := range []int{1, 7, 1 << 20} {
		if err := search(t, addr, chunk, "(objectGUID=af19af2b-e5dd-40)"); err != nil {
			t.Errorf("chunk size %d: %v", chunk, err)
		}
	}
	// A request larger than the library's 4096 byte read buffer.
	big := "(cn=" + strings.Repeat("a", 10000) + ")"
	if err := search(t, addr, 1000, big); err != nil {
		t.Errorf("large request: %v", err)
	}
}

// Bytes that are not LDAP (TLS handshake, HTTP probe, port scan) must only
// close that connection and not take the server down.
func TestGarbageDoesNotKillServer(t *testing.T) {
	addr := startTestServer(t, true)
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	raw.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := raw.Read(make([]byte, 1)); err == nil {
		t.Error("expected the server to close the connection")
	}
	raw.Close()
	if err := search(t, addr, 1<<20, "(cn=a)"); err != nil {
		t.Errorf("server no longer answers after garbage input: %v", err)
	}
}

// Abandon requests racing with searches on one connection must not crash the
// server (the library's default abandon handling is a data race).
func TestAbandonIsIgnored(t *testing.T) {
	addr := startTestServer(t, true)
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := ldapclient.NewConn(raw, false)
	conn.Start()
	defer conn.Close()
	conn.SetTimeout(5 * time.Second)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				// AbandonRequest for message id 1, raw BER.
				raw.Write([]byte{0x30, 0x06, 0x02, 0x01, 0x7f, 0x50, 0x01, 0x01})
				if _, err := conn.Search(ldapclient.NewSearchRequest("dc=example,dc=com",
					ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
					"(cn=a)", []string{"cn"}, nil)); err != nil {
					t.Errorf("search: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Every request on a long lived connection must be answered with a message
// ID the client can match, also once the ID no longer fits into 7 bits.
func TestManyRequestsOnOneConnection(t *testing.T) {
	addr := startTestServer(t, true)
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := ldapclient.NewConn(raw, false)
	conn.Start()
	defer conn.Close()
	conn.SetTimeout(2 * time.Second)
	for i := 1; i <= 300; i++ {
		if _, err := conn.Search(ldapclient.NewSearchRequest("dc=example,dc=com",
			ldapclient.ScopeWholeSubtree, ldapclient.NeverDerefAliases, 0, 0, false,
			"(cn=a)", []string{"cn"}, nil)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
}

func TestFixMessageID(t *testing.T) {
	cases := []struct{ in, want string }{
		{"\x30\x05\x02\x01\x7f\x65\x00", "\x30\x05\x02\x01\x7f\x65\x00"},
		{"\x30\x05\x02\x01\x80\x65\x00", "\x30\x06\x02\x02\x00\x80\x65\x00"},
		{"\x30\x06\x02\x02\x80\x00\x65\x00", "\x30\x07\x02\x03\x00\x80\x00\x65\x00"},
		{"\x30\x06\x02\x02\x01\x00\x65\x00", "\x30\x06\x02\x02\x01\x00\x65\x00"},
	}
	for _, c := range cases {
		if got := string(fixMessageID([]byte(c.in))); got != c.want {
			t.Errorf("fixMessageID(%x) = %x, want %x", c.in, got, c.want)
		}
	}
	// Body growing from 127 to 128 bytes switches to the long length form.
	in := append([]byte{0x30, 0x7f, 0x02, 0x01, 0xff}, make([]byte, 124)...)
	got := fixMessageID(in)
	if len(got) != 131 || got[1] != 0x81 || got[2] != 0x80 || got[4] != 0x02 || got[5] != 0x00 {
		t.Errorf("long form: got % x", got[:8])
	}
}
