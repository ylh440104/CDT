package ownedcfg

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cdt/core"
)

func localFile(t *testing.T, name, body string) string {
	t.Helper()
	target := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(target, []byte(body), 0o600); err != nil {
		t.Fatal("could not write fixture")
	}
	return target
}

func TestOwnedConfigLoadsBothSupportedRotationPolicies(t *testing.T) {
	primary := "fixture-primary-credential-v1"
	previous := "fixture-previous-credential-v0"
	file := localFile(t, "current", " "+primary+"\n")
	old := localFile(t, "previous", previous+"\n")
	got, set, err := Load(Inputs{File: file, Previous: old, Window: 1})
	if err != nil || got != primary || set.Len() != 2 {
		t.Fatal("manual credential load", err)
	}
	current, id := set.Current()
	if string(current) != primary || id != cdt.SecretID([]byte(primary)) {
		t.Fatal("primary selection")
	}
	if key, ok := set.Lookup(cdt.SecretID([]byte(previous))); !ok || string(key) != previous {
		t.Fatal("previous selection")
	}
	period := time.Duration(1 << 62)
	for _, tc := range []Inputs{
		{File: file, Period: period, Window: 1},
		{Inline: " " + primary + " ", Period: period, Window: 1},
	} {
		master, group, err := Load(tc)
		if err != nil || group.Len() != 3 {
			t.Fatal("clock credential load", err)
		}
		if tc.Inline != "" && master != tc.Inline {
			t.Fatal("inline master derivation changed")
		}
		expected, err := cdt.RotatingSecrets([]byte(master), period, 1)
		if err != nil {
			t.Fatal("baseline key construction")
		}
		a, ida := group.Current()
		b, idb := expected.Current()
		if string(a) != string(b) || ida != idb {
			t.Fatal("clock derivation changed")
		}
	}
}

func TestOwnedConfigBoundariesAndRedaction(t *testing.T) {
	const pathTag = "local-config-path-marker"
	const valueTag = "local-operator-value-marker"
	q := localFile(t, pathTag, "fixture-credential-0123456789\n")
	blank := localFile(t, pathTag, "  \r\n\t")
	small := localFile(t, pathTag, "tiny")
	full := localFile(t, pathTag, strings.Repeat("x", MaxSecretBytes))
	over := localFile(t, pathTag, strings.Repeat("x", MaxSecretBytes+1))
	absent := filepath.Join(t.TempDir(), pathTag)
	longList := strings.TrimSuffix(strings.Repeat(q+",", MaxPrevious+1), ",")
	for _, tc := range []struct {
		name   string
		in     Inputs
		wanted error
	}{
		{"single-source", Inputs{Inline: valueTag, File: q}, errCredentialSource},
		{"no-source", Inputs{}, errCredentialSource},
		{"missing-file", Inputs{File: absent}, errFile},
		{"empty-file", Inputs{File: blank}, errSecretLength},
		{"short-file", Inputs{File: small}, errSecretLength},
		{"directory", Inputs{File: t.TempDir()}, errFile},
		{"file-bound", Inputs{File: over}, errSize},
		{"previous-file", Inputs{File: q, Previous: absent}, errFile},
		{"previous-empty", Inputs{File: q, Previous: blank}, errSecretLength},
		{"previous-list", Inputs{File: q, Previous: q + ","}, errOldList},
		{"previous-cap", Inputs{File: q, Previous: longList}, errOldList},
		{"mixed-rotations", Inputs{File: q, Previous: q, Period: time.Hour}, errRotationConflict},
		{"period", Inputs{File: q, Period: -time.Minute}, errRotation},
		{"window-upper", Inputs{File: q, Window: 9}, errRotation},
		{"window-lower", Inputs{File: q, Window: -1}, errRotation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, set, err := Load(tc.in)
			if got != "" || set != nil || !errors.Is(err, tc.wanted) {
				t.Fatal("configuration must fail safely", err)
			}
			if out := err.Error(); strings.Contains(out, pathTag) || strings.Contains(out, valueTag) {
				t.Fatal("configuration detail reached error")
			}
		})
	}
	got, set, err := Load(Inputs{File: full})
	if err != nil || len(got) != MaxSecretBytes || set.Len() != 1 {
		t.Fatal("last supported byte", err)
	}
}

func TestOwnedConfigSymlinkToARegularMountedCredential(t *testing.T) {
	target := localFile(t, "fixture", "fixture-credential-0123456789\n")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symbolic links unavailable in fixture")
	}
	if _, set, err := Load(Inputs{File: link}); err != nil || set.Len() != 1 {
		t.Fatal("regular credential symlink", err)
	}
}
