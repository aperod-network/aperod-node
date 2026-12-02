package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const safeValidatorInstallProfile = `network: mainnet
data_dir: state/mainnet
consensus:
  non_validator: true
api:
  enabled: true
  listen_addr: 127.0.0.1:8545
`

// These are profile-policy fixtures, not a signed Mainnet release, a working
// CLI, a clean-server rehearsal or evidence that a validator received rewards.
func installProfileFixture(t *testing.T, profile string) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"bin", "config"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "aperod"), []byte("policy fixture only"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "node.yaml"), []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestValidatorInstallProfileAllowsExplicitObserver(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8545", "[::1]:8545"} {
		t.Run(address, func(t *testing.T) {
			profile := strings.ReplaceAll(safeValidatorInstallProfile, "127.0.0.1:8545", `"`+address+`"`)
			if err := checkValidatorInstallProfile(installProfileFixture(t, profile), address); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidatorInstallProfileRejectsUnsafePublicProfile(t *testing.T) {
	cases := map[string]string{
		"other network":       strings.ReplaceAll(safeValidatorInstallProfile, "network: mainnet", "network: testnet"),
		"external state":      strings.ReplaceAll(safeValidatorInstallProfile, "state/mainnet", "/var/lib/existing-chain"),
		"implicit signing":    strings.ReplaceAll(safeValidatorInstallProfile, "  non_validator: true\n", ""),
		"signing":             strings.ReplaceAll(safeValidatorInstallProfile, "non_validator: true", "non_validator: false"),
		"copied key path":     strings.ReplaceAll(safeValidatorInstallProfile, "  non_validator: true", "  non_validator: true\n  validator_key: /run/existing-producer/key"),
		"copied view key":     strings.ReplaceAll(safeValidatorInstallProfile, "  non_validator: true", "  non_validator: true\n  view_key: unexpected"),
		"copied reward":       strings.ReplaceAll(safeValidatorInstallProfile, "  non_validator: true", "  non_validator: true\n  reward_address: unexpected"),
		"copied API key":      safeValidatorInstallProfile + "  key: unexpected\n",
		"copied P2P identity": safeValidatorInstallProfile + "p2p:\n  identity_key: /run/existing-node/p2p.key\n",
		"disabled API":        strings.ReplaceAll(safeValidatorInstallProfile, "enabled: true", "enabled: false"),
		"implicit API":        strings.ReplaceAll(safeValidatorInstallProfile, "  enabled: true\n", ""),
		"public bind":         strings.ReplaceAll(safeValidatorInstallProfile, "127.0.0.1:8545", "0.0.0.0:8545"),
		"hostname":            strings.ReplaceAll(safeValidatorInstallProfile, "127.0.0.1:8545", "localhost:8545"),
		"zero port":           strings.ReplaceAll(safeValidatorInstallProfile, ":8545", ":0"),
		"overflow port":       strings.ReplaceAll(safeValidatorInstallProfile, ":8545", ":65536"),
		"duplicate mode":      strings.ReplaceAll(safeValidatorInstallProfile, "  non_validator: true", "  non_validator: true\n  non_validator: false"),
	}
	for name, profile := range cases {
		t.Run(name, func(t *testing.T) {
			if err := checkValidatorInstallProfile(installProfileFixture(t, profile), "127.0.0.1:8545"); err == nil {
				t.Fatal("unsafe installation profile accepted")
			}
		})
	}
}

func TestValidatorInstallProfileRequiresSafeCLIArtifact(t *testing.T) {
	for _, name := range []string{"absent", "empty", "directory", "symlink", "not executable", "writable"} {
		t.Run(name, func(t *testing.T) {
			root := installProfileFixture(t, safeValidatorInstallProfile)
			cli := filepath.Join(root, "bin", "aperod")
			if err := os.Remove(cli); err != nil {
				t.Fatal(err)
			}
			var err error
			switch name {
			case "empty":
				err = os.WriteFile(cli, nil, 0700)
			case "directory":
				err = os.Mkdir(cli, 0700)
			case "symlink":
				err = os.Symlink(filepath.Join(root, "config", "node.yaml"), cli)
			case "not executable":
				err = os.WriteFile(cli, []byte("fixture"), 0600)
			case "writable":
				err = os.WriteFile(cli, []byte("fixture"), 0777)
			}
			if err != nil {
				t.Fatal(err)
			}
			// Defeat the process umask in the write-permission negative control.
			if name == "writable" {
				if err := os.Chmod(cli, 0777); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkValidatorInstallProfile(root, "127.0.0.1:8545"); err == nil {
				t.Fatal("unsafe CLI artifact accepted")
			}
		})
	}
}

func TestValidatorInstallProfileRejectsUnsafeExpectedEndpoint(t *testing.T) {
	for _, address := range []string{"0.0.0.0:8545", "localhost:8545", "127.0.0.1:0", "127.0.0.1:65536"} {
		t.Run(address, func(t *testing.T) {
			profile := strings.ReplaceAll(safeValidatorInstallProfile, "127.0.0.1:8545", address)
			if err := checkValidatorInstallProfile(installProfileFixture(t, profile), address); err == nil {
				t.Fatal("non-loopback or invalid endpoint accepted even when explicitly selected")
			}
		})
	}
	for _, address := range []string{"", "127.0.0.1:9545"} {
		if err := checkValidatorInstallProfile(installProfileFixture(t, safeValidatorInstallProfile), address); err == nil {
			t.Fatal("absent or mismatched endpoint pin accepted")
		}
	}
}

func TestValidatorInstallAPIPinCannotBeSilentlyIgnored(t *testing.T) {
	err := runRelease("release-preflight", []string{
		"--payload", filepath.Join(t.TempDir(), "not-opened"),
		"--manifest", filepath.Join(t.TempDir(), "not-opened.json"),
		"--source-commit", strings.Repeat("a", 40),
		"--authority-fork-sha256", strings.Repeat("b", 64),
		"--avm-activation-height", "1",
		"--validator-install-api-listen", "127.0.0.1:8545",
	})
	if err == nil || !strings.Contains(err.Error(), "requires --validator-install-profile") {
		t.Fatalf("endpoint pin was not rejected before file access: %v", err)
	}
}
