package cdt

import (
	"net"
)

func relayUDP(st *Stream, addr string) {
	u, err := net.Dial("udp", addr)
	if err != nil {
		return
	}
	defer u.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := u.Read(buf)
			if err != nil {
				st.Close()
				return
			}
			if err := st.WritePacket(buf[:n]); err != nil {
				return
			}
		}
	}()
	for {
		p, err := st.ReadPacket()
		if err != nil {
			return
		}
		if _, err := u.Write(p); err != nil {
			return
		}
	}
}
