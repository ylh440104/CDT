package main

func canPrewarmOwnedTLS(c config) bool {
	return c.transport == "tls" && len(c.eps) == 1 && c.conns == 1 &&
		!c.noReuse && len(c.upEps) == 0
}
