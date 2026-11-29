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
			"APT::Update::Error-Mode=any update"} {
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
		"authentication bypass":    text + "\nRUN apt-get --allow-unauthenticated install unsafe\n",
	} {
		if valid(changed) {
			t.Fatalf("negative control accepted: %s", name)
		}
	}
}

func TestLifecycleHostNetworkingIsBuildOnly(t *testing.T) {
	raw, err := os.ReadFile("test-node-service-lifecycle.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	probe := strings.Index(text, "curl --proto '=https'")
	build := strings.Index(text, "docker build --network=host ")
	start := strings.Index(text, "CONTAINER=\"$(docker run ")
	end := strings.Index(text, "\nfor _ in")
	if probe < 0 || build <= probe || start <= build || end <= start {
		t.Fatal("expected bounded host HTTPS probe before build, then a separate runtime guest")
	}
	for _, hostNetwork := range []string{"--network=host", "--network host"} {
		if strings.Contains(text[start:end], hostNetwork) {
			t.Fatal("host networking must not be passed to the runtime service guest")
		}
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
