package cdt

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestTLSLeaseMixedProfilesFIN(t *testing.T) {
	crt := testCert(t)
	keys, err := NewSecretSet([]byte("tls-lease-mixed-application-key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ client, server string }{
		{"throughput", "video"}, {"video", "throughput"}, {"throughput", "throughput"},
	} {
		t.Run(tt.client+"-"+tt.server, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			type result struct {
				s   *Session
				err error
			}
			out := make(chan result, 1)
			go func() {
				s, err := NewSessionTLS(tls.Server(a, &tls.Config{
					Certificates: []tls.Certificate{crt}, NextProtos: TLSStreamALPNs(),
				}), &Shaper{Profile: tt.server}, keys, false, time.Second)
				out <- result{s, err}
			}()
			client, err := NewSessionTLS(tls.Client(b, &tls.Config{
				NextProtos: TLSStreamALPNs(), InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 1 && bytes.Equal(cs.PeerCertificates[0].Raw, crt.Certificate[0]) {
						return nil
					}
					return errors.New("fixture pin mismatch")
				},
			}), &Shaper{Profile: tt.client}, keys, true, time.Second)
			rr := <-out
			if err != nil || rr.err != nil {
				t.Fatalf("setup: client=%v server=%v", err, rr.err)
			}
			defer func() { a.Close(); b.Close(); client.Close(); rr.s.Close() }()
			if client.tlsLease != (tt.client == "throughput") || rr.s.tlsLease != (tt.server == "throughput") {
				t.Fatal("ownership path not profile-local")
			}
			c, err := client.OpenStream([]byte("local-fixture"))
			if err != nil {
				t.Fatal(err)
			}
			s, err := rr.s.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			request := bytes.Repeat([]byte("request{ordered}"), 22_701)
			reply := bytes.Repeat([]byte("reply[ordered]"), 28_311)
			exchange := func(from, to *Stream, want []byte, receipt bool) {
				t.Helper()
				fin := make(chan error, 1)
				read := make(chan error, 1)
				go func() {
					n, err := from.CopyFrom(bytes.NewReader(want))
					if err != nil || n != int64(len(want)) {
						fin <- errors.New("source copy failed")
						return
					}
					if receipt {
						fin <- from.CloseWriteAndWait()
					} else {
						fin <- from.CloseWrite()
					}
				}()
				go func() {
					var got bytes.Buffer
					n, err := to.CopyTo(&got)
					if err == nil && (n != int64(len(want)) || !bytes.Equal(got.Bytes(), want)) {
						err = errors.New("destination payload mismatch")
					}
					read <- err
				}()
				for _, ch := range []chan error{read, fin} {
					select {
					case err := <-ch:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(3 * time.Second):
						t.Fatal("data or FIN did not drain")
					}
				}
			}
			exchange(s, c, reply, false)
			exchange(c, s, request, true)
		})
	}
}

func TestTLSLeaseQueueDrainsOnTeardown(t *testing.T) {
	s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
	st := newStream(s, 1, nil)
	s.streams[st.id] = st
	rec := takeTLSReceiveRecord(tlsWireHeader + tlsSendHeader + 128 + sealedOverhead)
	st.tlsTx <- struct{}{}
	if err := st.queueTLSData(rec, 128); err != nil {
		rec.release()
		t.Fatal(err)
	}
	if len(st.tlsTx) != 1 || len(s.sendCh) != 1 {
		t.Fatal("fixture did not queue owned record")
	}
	close(s.closed) // simulated writer retirement, not a real tls.Conn
	s.drainTLSData()
	if len(st.tlsTx) != 0 || len(s.sendCh) != 0 {
		t.Fatal("teardown retained send slot or record")
	}
	// A record that races retirement must remain owned by its caller.
	rec = takeTLSReceiveRecord(tlsWireHeader + tlsSendHeader + 128 + sealedOverhead)
	st.tlsTx <- struct{}{}
	if err := st.queueTLSData(rec, 128); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("late admission: %v", err)
	}
	rec.release()
	<-st.tlsTx
	if len(s.sendCh) != 0 {
		t.Fatal("retired queue accepted a new owned record")
	}
}

type tlsLeaseReader struct{ *bytes.Reader }

func (tlsLeaseReader) Write([]byte) (int, error)       { return 0, io.ErrClosedPipe }
func (tlsLeaseReader) Close() error                    { return nil }
func (tlsLeaseReader) Ping() error                     { return nil }
func (tlsLeaseReader) SetReadDeadline(time.Time) error { return nil }

func TestTLSLeaseEnvelopeBoundsAndReceiveCleanup(t *testing.T) {
	var h [8]byte
	binary.BigEndian.PutUint32(h[:], 1)
	binary.BigEndian.PutUint32(h[4:], maxEnvelope)
	if _, rec, err := readTLSRecord(tlsLeaseReader{bytes.NewReader(h[:])}, nil, new([8]byte)); rec != nil || !errors.Is(err, errBadEnvelope) {
		t.Fatalf("invalid envelope returned lease=%v error=%v", rec != nil, err)
	}

	s := newSessionCore(tlsStream{}, nil, &Shaper{Profile: "throughput"})
	st := newStream(s, 1, nil)
	s.streams[st.id] = st
	rec := takeTLSReceiveRecord(32 << 10)
	rec.r, rec.w = tlsSendHeader, len(rec.buf)
	if !st.deliverTLSRecord(frame{typ: tData, sid: st.id, pay: rec.buf[rec.r:rec.w]}, rec) {
		rec.release()
		t.Fatal("fixture did not retain lease")
	}
	if st.tlsRx.bytes != (32<<10)-tlsSendHeader || st.tlsRx.cap == 0 {
		t.Fatal("retained record accounting incorrect")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st.tlsRx.bytes != 0 || st.tlsRx.cap != 0 || st.tlsRx.head != nil || st.tlsRx.tail != nil {
		t.Fatal("close did not release received lease")
	}
}
