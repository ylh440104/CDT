package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"cdt/internal/redir"
	"cdt/route"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:7891", "")
	socks := flag.String("socks", "127.0.0.1:1080", "")
	printRules := flag.Bool("rules", false, "")
	ruleFile := flag.String("rule-file", "", "routing rules file ('<direct|proxy> <cidr|domain>' per line)")
	ruleDefault := flag.String("rule-default", "proxy", "action for unmatched destinations: proxy or direct")
	flag.Parse()

	rules, rerr := loadRules(*ruleFile, *ruleDefault)
	if rerr != nil {
		log.Fatalf("cdt-redir: %v", rerr)
	}

	if *printRules {
		fmt.Printf("iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner 0 -m addrtype ! --dst-type LOCAL -j REDIRECT --to-ports %s\n", portOf(*listen))
		fmt.Println("ip6tables -t nat -A OUTPUT -p tcp -j REDIRECT --to-ports " + portOf(*listen))
		return
	}

	srv := &redir.Server{
		Listen: *listen,
		Socks:  &redir.Socks{Addr: *socks},
		Rules:  rules,
		Log:    log.New(os.Stderr, "", log.LstdFlags),
	}
	log.Printf("cdt-redir: listen=%s socks=%s", *listen, *socks)
	log.Fatal(srv.Run())
}

func portOf(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[i+1:]
		}
	}
	return addr
}

func loadRules(path, def string) (*route.Rules, error) {
	if path == "" {
		action, err := route.ParseAction(def)
		if err != nil {
			return nil, err
		}
		return route.New(action), nil
	}
	return route.Load(path)
}
