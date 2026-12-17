package cdt

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Camo struct {
	up      *httputil.ReverseProxy
	page    []byte
	panel   []byte
	api     string
	etag    string
	lastMod string
}

func NewCamo(upstream string, secret []byte) *Camo {
	c := &Camo{api: DeriveAPIBase(secret)}
	if upstream != "" {
		if u, err := url.Parse(upstream); err == nil {
			c.up = httputil.NewSingleHostReverseProxy(u)
		}
	}
	c.page = []byte(DeriveCamoPage(secret))
	c.panel = []byte(DerivePanelPage(secret))
	sum := sha256.Sum256(c.page)
	c.etag = "\"" + hex.EncodeToString(sum[:8]) + "\""
	c.lastMod = time.Unix(1700000000, 0).UTC().Format(http.TimeFormat)
	return c
}

func (c *Camo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Server", "nginx")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "no-referrer-when-downgrade")
	h.Set("Permissions-Policy", "geolocation=(), microphone=()")

	if c.up != nil {
		c.up.ServeHTTP(w, r)
		return
	}

	if strings.HasPrefix(r.URL.Path, c.api+"/") {
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		if r.URL.Path == c.api+"/status" {
			w.Write([]byte(`{"status":"ok","mode":"edge"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}

	switch r.URL.Path {
	case "/", "/index.html":
		// An IP-derived hostname never belongs to a company homepage, so those
		// visitors get the plain service panel instead.
		body := c.page
		if isIPEncodedHost(r.Host) {
			body = c.panel
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "max-age=300")
		h.Set("Last-Modified", c.lastMod)
		h.Set("ETag", c.etag)
		h.Set("Accept-Ranges", "bytes")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Header.Get("If-None-Match") == c.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write(body)
	case "/favicon.ico":
		h.Set("Content-Type", "image/png")
		h.Set("Cache-Control", "public, max-age=604800")
		h.Set("ETag", c.etag)
		w.Write(faviconPNG)
	case "/robots.txt":
		h.Set("Content-Type", "text/plain")
		w.Write([]byte("User-agent: *\nDisallow: " + c.api + "/\n"))
	default:
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<!doctype html><html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n"))
	}
}
