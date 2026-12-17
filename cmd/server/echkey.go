package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"cdt/core"
)

type echFile struct {
	PublicName string `json:"public_name"`
	Config     string `json:"config_b64"`
	List       string `json:"list_b64"`
	PrivateKey string `json:"private_key_b64"`
}

// loadOrCreateECHKey keeps the ECH key stable across restarts so clients do not
// have to be reconfigured every time the server is bounced.
func loadOrCreateECHKey(path, publicName string) (*cdt.ECHKey, error) {
	if path == "" {
		return cdt.GenerateECHKey(publicName, 64)
	}
	if b, err := os.ReadFile(path); err == nil {
		var f echFile
		if json.Unmarshal(b, &f) == nil && f.PublicName == publicName && f.Config != "" && f.PrivateKey != "" {
			cfg, err1 := base64.StdEncoding.DecodeString(f.Config)
			list, err2 := base64.StdEncoding.DecodeString(f.List)
			priv, err3 := base64.StdEncoding.DecodeString(f.PrivateKey)
			if err1 == nil && err2 == nil && err3 == nil {
				if _, _, _, perr := cdt.ParseECHConfig(cfg); perr == nil {
					log.Printf("cdt: ECH key loaded")
					return &cdt.ECHKey{Config: cfg, List: list, PrivateKey: priv, PublicName: publicName}, nil
				}
			}
			log.Printf("cdt: ech key file is unusable, generating a new key")
		}
	}
	key, err := cdt.GenerateECHKey(publicName, 64)
	if err != nil {
		return nil, err
	}
	f := echFile{
		PublicName: publicName,
		Config:     base64.StdEncoding.EncodeToString(key.Config),
		List:       base64.StdEncoding.EncodeToString(key.List),
		PrivateKey: base64.StdEncoding.EncodeToString(key.PrivateKey),
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, fmt.Errorf("write ech key: %w", err)
	}
	log.Printf("cdt: ECH key written")
	return key, nil
}
