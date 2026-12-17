package main

import (
	"fmt"
	"strings"
)

type warning struct {
	field string
	msg   string
}

func validate(cfg config) []warning {
	var out []warning
	live := cfg.profile == "live" || cfg.profile == "video"
	small := cfg.profile == "chat" || cfg.profile == "api"

	if live && cfg.rate <= 0 {
		out = append(out, warning{"profile", profileRateAdvice(cfg.profile)})
	}
	if live && cfg.rate > 30_000_000 {
		out = append(out, warning{"rate", "video/live profile above 30MB/s is not a plausible media rate"})
	}
	if small && cfg.rate > 2_000_000 {
		out = append(out, warning{"rate", "chat/api profile above 2MB/s contradicts the identity"})
	}
	if cfg.transport == "flv" && small {
		out = append(out, warning{"transport", "flv carries a media identity, chat/api profile contradicts it"})
	}
	if cfg.transport == "ws" && cfg.profile == "live" {
		out = append(out, warning{"transport", "live profile expects flv transport"})
	}
	for _, s := range cfg.sniPool {
		if strings.HasPrefix(s, "www.") && cfg.profile == "live" {
			out = append(out, warning{"sni-pool", "www host cannot serve a live media stream: " + s})
		}
	}
	return out
}

func profileRateAdvice(profile string) string {
	if profile == "live" {
		return "live profile needs -rate, a constant bitrate is the whole point"
	}
	return "video profile needs -rate, otherwise the flow is a machine-like full-speed stream"
}

func reportWarnings(ws []warning, strict bool) bool {
	for _, w := range ws {
		if strict {
			fmt.Printf("cdt: fatal: %s: %s\n", w.field, w.msg)
		} else {
			fmt.Printf("cdt: warning: %s: %s\n", w.field, w.msg)
		}
	}
	return strict && len(ws) > 0
}
