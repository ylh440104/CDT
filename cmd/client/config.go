package main

import (
	"strings"
	"time"

	"cdt/core"
)

type config struct {
	eps        []string
	sni        string
	sniPool    []string
	path       string
	transport  string
	quicServer string
	sctpServer string
	sctpEncap  int
	multipath  int
	flvPath    string
	secret     string
	pin        string
	tofu       string
	cdn        bool
	socksUser  string
	socksPass  string
	conns      int
	padMin     int
	padMax     int
	jitter     int
	profile    string
	rate       int
	budget     int64
	maxAge     int
	dialJitter int
	dialTO     time.Duration
	probeEvery int
	upEps      []string
	upSniPool  []string
	upProfile  string
	upTrans    string
	upRate     int
	noReuse    bool
	rateMod    bool
	sniSplit   int
	sniDisord  bool
	sniDelay   time.Duration
	hopFrom    int
	hopTo      int
	family     string
	echConfig  string
	secretSet  *cdt.SecretSet

	tlsBulkCredit bool
}

func splitList(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
