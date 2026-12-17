package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"cdtun/tun2socks"
)

func main() {
	name := flag.String("tun", "tun0", "")
	gateway := flag.String("gateway", "10.7.0.1", "")
	mtu := flag.Int("mtu", 1500, "")
	socks := flag.String("socks", "127.0.0.1:1080", "")
	setup := flag.Bool("setup", false, "")
	ruleFile := flag.String("rule-file", "", "routing rules file ('<direct|proxy> <cidr|domain>' per line)")
	ruleDefault := flag.String("rule-default", "proxy", "action for unmatched destinations: proxy or direct")
	flag.Parse()

	rules, err := loadRules(*ruleFile, *ruleDefault)
	if err != nil {
		log.Fatalf("cdt-tun: %v", err)
	}
	d := &tun2socks.SocksDialer{Addr: *socks}
	var dialer tun2socks.Dialer = d
	if rules != nil {
		dialer = &tun2socks.Router{Dialer: d, Rules: rules}
		log.Printf("cdt-tun: %d routing rules, default %s", rules.Count(), *ruleDefault)
	} else {
		log.Printf("cdt-tun: global mode, all traffic through %s", *socks)
	}
	st, err := tun2socks.New(tun2socks.Options{
		MTU:     *mtu,
		Gateway: *gateway,
		Dialer:  dialer,
	})
	if err != nil {
		log.Fatal(err)
	}
	f, err := tun2socks.OpenTUN(*name)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	if *setup {
		if err := tun2socks.Setup(*name, *gateway, *mtu); err != nil {
			log.Printf("cdt-tun: setup warning: %v", err)
		}
	}

	tun2socks.Pump(f, st.Endpoint(), st.MTU())
	log.Printf("cdt-tun: %s up, gateway=%s, socks=%s", *name, *gateway, *socks)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	if *setup {
		tun2socks.Teardown(*name)
	}
}

func loadRules(path, def string) (*tun2socks.Rules, error) {
	action, err := tun2socks.ParseAction(def)
	if err != nil {
		return nil, err
	}
	if path == "" {
		if action == tun2socks.Proxy {
			return nil, nil
		}
		return tun2socks.NewRules(action), nil
	}
	rules, err := tun2socks.LoadRules(path)
	if err != nil {
		return nil, err
	}
	return rules, nil
}
