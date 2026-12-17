// Package ownedcfg validates operator-provided inputs for explicit owned TLS.
// Its errors are safe to send to an ordinary process log: they intentionally
// carry no OS error strings, configured paths, addresses, or credentials.
package ownedcfg

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"cdt/core"
)

const (
	MaxSecretBytes = 4096
	MaxPrevious    = 16
	maxWindow      = 8
	minBytes       = 16
)

var (
	errCredentialSource = errors.New("cdt: exactly one of -secret-file or -secret is required for owned TLS")
	errSecretLength     = errors.New("expected at least 16 non-blank bytes and at most 4096 total bytes")
	errFile             = errors.New("cannot open/read a stable regular credential file")
	errSize             = errors.New("credential file exceeds 4096 bytes")
	errRotation         = errors.New("cdt: owned TLS requires -rotate-period >= 0 and -rotate-window from 0 to 8")
	errRotationConflict = errors.New("cdt: owned TLS manual previous keys cannot be combined with -rotate-period")
	errOldList          = errors.New("cdt: owned TLS -secret-old-file needs 1 to 16 non-empty paths")
)

type Inputs struct {
	Inline, File, Previous string
	Period                 time.Duration
	Window                 int
}

// Load preserves the existing active-key and rotation derivation behavior for
// valid configurations. All named files must be usable; there is no fallback.
func Load(in Inputs) (primary string, keys *cdt.SecretSet, err error) {
	if (in.Inline == "") == (in.File == "") {
		return "", nil, errCredentialSource
	}
	if in.Period < 0 || in.Window < 0 || in.Window > maxWindow {
		return "", nil, errRotation
	}
	if in.Previous != "" && in.Period > 0 {
		return "", nil, errRotationConflict
	}
	var old []string
	if in.Previous != "" {
		old = strings.Split(in.Previous, ",")
		if len(old) > MaxPrevious {
			return "", nil, errOldList
		}
		for i := range old {
			old[i] = strings.TrimSpace(old[i])
			if old[i] == "" {
				return "", nil, errOldList
			}
		}
	}
	if in.File != "" {
		primary, err = readSecret(in.File)
	} else {
		// Preserve raw inline master input for the existing round derivation.
		primary, err = in.Inline, checkSecret(in.Inline)
	}
	if err != nil {
		return "", nil, fmt.Errorf("cdt: owned TLS primary credential: %w", err)
	}
	if in.Period > 0 {
		keys, err = cdt.RotatingSecrets([]byte(primary), in.Period, in.Window)
	} else {
		buf := [][]byte{[]byte(primary)}
		for i, path := range old {
			key, ferr := readSecret(path)
			if ferr != nil {
				return "", nil, fmt.Errorf("cdt: owned TLS previous credential %d: %w", i+1, ferr)
			}
			buf = append(buf, []byte(key))
		}
		keys, err = cdt.NewSecretSet(buf...)
	}
	if err != nil {
		return "", nil, errors.New("cdt: owned TLS could not construct the configured key set")
	}
	return primary, keys, nil
}

func checkSecret(s string) error {
	if len(s) > MaxSecretBytes || len(strings.TrimSpace(s)) < minBytes {
		return errSecretLength
	}
	return nil
}

func readSecret(path string) (string, error) {
	before, err := os.Stat(path)
	if err != nil || !before.Mode().IsRegular() {
		return "", errFile
	}
	if before.Size() > MaxSecretBytes {
		return "", errSize
	}
	f, err := openFile(path)
	if err != nil {
		return "", errFile
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return "", errFile
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSecretBytes+1))
	defer clear(b)
	if err != nil {
		return "", errFile
	}
	if len(b) > MaxSecretBytes {
		return "", errSize
	}
	value := strings.TrimSpace(string(b))
	if err := checkSecret(value); err != nil {
		return "", err
	}
	return value, nil
}
