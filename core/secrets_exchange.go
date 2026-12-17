package cdt

// exchangeSet dispatches to the client or server handshake with an explicit
// rotation set.
func exchangeSet(c Conn, set *SecretSet, client bool) (c2s, s2c []byte, err error) {
	if set == nil || set.Len() == 0 {
		return nil, nil, errSecretEmpty
	}
	if client {
		return exchangeClient(c, set)
	}
	return exchangeServer(c, set)
}
