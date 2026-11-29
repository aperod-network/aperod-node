package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLifecycleGuestAuthenticatedPackageBootstrap(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("fixtures", "node-lifecycle", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	valid := func(text string) bool {
		bundle := strings.Index(text, "COPY --from=toolchain /etc/ssl/certs/ca-certificates.crt ")
		apt := strings.Index(text, "apt-get ")
		if bundle < 0 || apt <= bundle {
			return false
		}
		for _, required := range []string{"https://archive.ubuntu.com/ubuntu",
			"https://security.ubuntu.com/ubuntu", "Acquire::Retries=3",
			"APT::Update::Error-Mode=any update", "Acquire::https::Timeout=15",
			"https://azure.archive.ubuntu.com/ubuntu|https://azure.archive.ubuntu.com/ubuntu",
			`case "$UBUNTU_ARCHIVE|$UBUNTU_SECURITY" in`,
			`*) echo "Unreviewed Ubuntu mirror pair" >&2; exit 1`} {
			if !strings.Contains(text, required) {
				return false
			}
		}
		for _, forbidden := range []string{"--allow-unauthenticated", "[trusted=yes]",
			"Verify-Peer=false", "Verify-Host=false", "AllowUnauthenticated=true"} {
			if strings.Contains(text, forbidden) {
				return false
			}
		}
		return true
	}
	text := string(raw)
	if !valid(text) {
		t.Fatal("guest package bootstrap must use authenticated HTTPS and fail closed")
	}
	for name, changed := range map[string]string{
		"missing trust bootstrap": strings.ReplaceAll(text,
			"COPY --from=toolchain /etc/ssl/certs/ca-certificates.crt ", "COPY /missing-ca "),
		"HTTP archive": strings.ReplaceAll(text, "https://archive.ubuntu.com/ubuntu",
			"http://archive.ubuntu.com/ubuntu"),
		"HTTP security archive": strings.ReplaceAll(text, "https://security.ubuntu.com/ubuntu",
			"http://security.ubuntu.com/ubuntu"),
		"partial indexes accepted": strings.ReplaceAll(text, "APT::Update::Error-Mode=any update", "update"),
		"unreviewed mirror":        strings.ReplaceAll(text, "https://azure.archive.ubuntu.com/ubuntu", "https://unreviewed.invalid/ubuntu"),
		"unbounded apt":            strings.ReplaceAll(text, "Acquire::https::Timeout=15", ""),
		"authentication bypass":    text + "\nRUN apt-get --allow-unauthenticated install unsafe\n",
	} {
		if valid(changed) {
			t.Fatalf("negative control accepted: %s", name)
		}
	}
}

func TestLifecycleKeepsIsolatedNetworking(t *testing.T) {
	raw, err := os.ReadFile("test-node-service-lifecycle.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	probe := strings.Index(text, "curl --proto '=https'")
	build := strings.Index(text, "docker build --build-arg ")
	start := strings.Index(text, "CONTAINER=\"$(docker run ")
	end := strings.Index(text, "\nfor _ in")
	if probe < 0 || build <= probe || start <= build || end <= start {
		t.Fatal("expected bounded host HTTPS probe before build, then a separate runtime guest")
	}
	for _, hostNetwork := range []string{"--network=host", "--network host"} {
		if strings.Contains(text, hostNetwork) {
			t.Fatal("host networking must not bypass build or runtime guest isolation")
		}
	}
}

func TestLifecycleMirrorFailover(t *testing.T) {
	raw, err := os.ReadFile("test-node-service-lifecycle.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "select_ubuntu_mirrors() {")
	end := strings.Index(text, "# End mirror selection.")
	if start < 0 || end <= start {
		t.Fatal("missing testable mirror selector")
	}
	selector := text[start:end]
	for _, tc := range []struct {
		name, rejected, selected string
		wantSuccess              bool
	}{
		{"public reachable", "none", "https://archive.ubuntu.com/ubuntu|https://security.ubuntu.com/ubuntu", true},
		{"archive unavailable", "public", "https://azure.archive.ubuntu.com/ubuntu|https://azure.archive.ubuntu.com/ubuntu", true},
		{"security unavailable", "security", "https://azure.archive.ubuntu.com/ubuntu|https://azure.archive.ubuntu.com/ubuntu", true},
		{"azure missing security suite", "azure-security", "", false},
		{"all mirrors unavailable", "all", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stub := `#!/usr/bin/env bash
set -euo pipefail
url="${!#}"
[[ "$*" == *"--proto =https --tlsv1.2 --fail"* ]]
[[ "$*" == *"--connect-timeout 5 --max-time 10"* ]]
printf '%s\n' "$url" >> "$MIRROR_CALLS"
case "$REJECT" in
  all) exit 28 ;;
  public) [[ "$url" == https://azure.archive.ubuntu.com/* ]] ;;
  security) [[ "$url" != https://security.ubuntu.com/* ]] ;;
  azure-security)
    [[ "$url" == https://azure.archive.ubuntu.com/* && "$url" != */noble-security/InRelease ]] ;;
  none) exit 0 ;;
  *) exit 99 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(dir, "calls")
			cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+selector+
				"\nselect_ubuntu_mirrors\nprintf 'SELECTED=%s|%s\\n' \"$UBUNTU_ARCHIVE\" \"$UBUNTU_SECURITY\"")
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "REJECT="+tc.rejected, "MIRROR_CALLS="+calls)
			output, runErr := cmd.CombinedOutput()
			if (runErr == nil) != tc.wantSuccess {
				t.Fatalf("success=%v, output=%s", runErr == nil, output)
			}
			if tc.wantSuccess && !strings.Contains(string(output), "SELECTED="+tc.selected+"\n") {
				t.Fatalf("unexpected mirror pair: %s", output)
			}
			if !tc.wantSuccess && strings.Contains(string(output), "SELECTED=") {
				t.Fatal("unreachable mirror was selected")
			}
			if tc.wantSuccess {
				got, err := os.ReadFile(calls)
				if err != nil {
					t.Fatal(err)
				}
				entries := strings.Fields(string(got))
				if len(entries) < 4 {
					t.Fatal("not all suites probed")
				}
				for i, suite := range []string{"noble", "noble-updates", "noble-backports", "noble-security"} {
					if !strings.HasSuffix(entries[len(entries)-4+i], "/"+suite+"/InRelease") {
						t.Fatalf("missing suite probe: %s", suite)
					}
				}
			}
		})
	}
}

// These are host-service tests, not consensus or production rehearsals.
// Opt-in requires actual complete coverage: unavailable Docker is a failure,
// never a successful skipped subprocess.
func runNodeLifecycle(t *testing.T, mode string) {
	t.Helper()
	if os.Getenv("APEROD_RUN_DOCKER_E2E") != "1" {
		t.Skip("Set APEROD_RUN_DOCKER_E2E=1 for the disposable CI systemd guest")
	}
	cmd := exec.Command("bash", filepath.Join(".", "test-node-service-lifecycle.sh"), mode)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Incomplete or failed real host lifecycle (%s): %v", mode, err)
	}
}

func TestInstallValidatorLifecycleE2E(t *testing.T) {
	runNodeLifecycle(t, "validator")
}
