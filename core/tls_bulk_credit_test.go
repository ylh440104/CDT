package cdt

import "testing"

func TestInitialTLSBulkSendCredit(t *testing.T) {
	const baseline = 4 * 1024 * 1024
	cases := []struct {
		name    string
		conn    Conn
		profile string
		enabled bool
		payload string
		want    int32
	}{
		{"default", tlsStream{}, "throughput", false, "127.0.0.1:1", baseline},
		{"owned TCP", tlsStream{}, "throughput", true, "127.0.0.1:1", baseline + 512*1024},
		{"owned UDP", tlsStream{}, "throughput", true, "udp://127.0.0.1:1", baseline},
		{"owned video", tlsStream{}, "video", true, "127.0.0.1:1", baseline},
		{"other transport", nil, "throughput", true, "127.0.0.1:1", baseline},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			session := newSessionCore(tt.conn, nil, &Shaper{Profile: tt.profile, TLSBulkCredit: tt.enabled})
			if stream := newStream(session, 1, []byte(tt.payload)); stream.win != tt.want {
				t.Fatalf("initial send credit = %d, want %d", stream.win, tt.want)
			}
			if maxBuffer != 2*baseline || int(tt.want) >= maxBuffer {
				t.Fatalf("receive limit must remain %d and exceed the initial send credit; got %d", 2*baseline, maxBuffer)
			}
		})
	}
}
