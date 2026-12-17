package diag

import "testing"

func outcome(name string, kind Kind) Outcome {
	return Outcome{Name: name, Kind: kind}
}

func TestClassifyLocalNetwork(t *testing.T) {
	v, _ := Classify([]Outcome{outcome("inside", KindTimeout), outcome("outside", KindTimeout), outcome("server-tcp", KindTimeout)})
	if v != "local-network" {
		t.Fatalf("got %s", v)
	}
}

func TestClassifyBlockedPath(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindTimeout),
		outcome("server-tcp", KindTimeout),
	})
	if v != "blocked-path" {
		t.Fatalf("got %s", v)
	}
}

func TestClassifyServerBlackholed(t *testing.T) {
	v, advice := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindOK),
		outcome("server-tcp", KindTimeout),
	})
	if v != "server-unreachable" {
		t.Fatalf("got %s", v)
	}
	if len(advice) == 0 {
		t.Fatal("expected advice")
	}
}

func TestClassifySilentDrop(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindOK),
		outcome("server-tcp", KindOK),
		outcome("server-tls", KindTimeout),
	})
	if v != "silent-drop" {
		t.Fatalf("got %s", v)
	}
}

func TestClassifyResetInjected(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindOK),
		outcome("server-tcp", KindOK),
		outcome("server-tls", KindReset),
	})
	if v != "reset-injected" {
		t.Fatalf("got %s", v)
	}
}

func TestClassifyPortClosed(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindOK),
		outcome("server-tcp", KindRefused),
	})
	if v != "server-port-closed" {
		t.Fatalf("got %s", v)
	}
}

func TestClassifyHealthy(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindOK),
		outcome("server-tcp", KindOK),
		outcome("server-tls", KindOK),
	})
	if v != "ok" {
		t.Fatalf("got %s", v)
	}
}

func TestClassifyExternalDegraded(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindTimeout),
	})
	if v != "external-degraded" {
		t.Fatalf("got %s", v)
	}
}

func TestOptionsDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.Inside == "" || o.Outside == "" || o.Timeout <= 0 {
		t.Fatal("defaults missing")
	}
}

func TestHostOf(t *testing.T) {
	if hostOf("1.2.3.4:443") != "1.2.3.4" {
		t.Fatal("host split failed")
	}
	if hostOf("example.com") != "example.com" {
		t.Fatal("bare host changed")
	}
}

func TestClassifyClientHelloDropped(t *testing.T) {
	v, _ := Classify([]Outcome{
		outcome("inside", KindOK),
		outcome("outside", KindOK),
		outcome("server-tcp", KindOK),
		{Name: "server-tls", Kind: KindTLS, Detail: "EOF"},
	})
	if v != "clienthello-dropped" {
		t.Fatalf("got %s", v)
	}
}
