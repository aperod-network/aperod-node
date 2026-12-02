package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/aperod/aperod/internal/checkedio"
)

// checkValidatorInstallProfile is an additional stage-one installation policy,
// not validator admission or payout verification. Call it only after verifying
// the signed payload. Installation must not copy a producer's identity/secrets
// or start signing before the operator's own collateral is admitted.
func checkValidatorInstallProfile(root, expectedAPI string) error {
	cli := filepath.Join(root, "bin", "aperod")
	// #nosec G703 -- Fixed CLI member of the operator-selected payload; caller verifies the complete signed tree first.
	info, err := os.Lstat(cli)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("validator installation requires a regular nonempty bin/aperod CLI")
	}
	if info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errors.New("validator installation requires an executable, non-writable-by-group-or-others CLI without set-ID bits")
	}
	profilePath := filepath.Join(root, "config", "node.yaml")
	// #nosec G304 G703 -- Fixed signed-payload member beneath the offline operator's selected root.
	file, err := os.Open(profilePath)
	if err != nil {
		return errors.New("read signed validator installation profile")
	}
	defer checkedio.LogClose(slog.Default(), file, "validator installation profile")
	const maxProfile = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(file, maxProfile+1))
	if err != nil || len(raw) > maxProfile {
		return errors.New("invalid or oversized validator installation profile")
	}
	var profile struct {
		Network   string `yaml:"network"`
		DataDir   string `yaml:"data_dir"`
		Consensus struct {
			NonValidator *bool  `yaml:"non_validator"`
			ValidatorKey string `yaml:"validator_key"`
			ViewKey      string `yaml:"view_key"`
			Reward       string `yaml:"reward_address"`
		} `yaml:"consensus"`
		API struct {
			Enabled *bool  `yaml:"enabled"`
			Listen  string `yaml:"listen_addr"`
			Key     string `yaml:"key"`
		} `yaml:"api"`
		P2P struct {
			IdentityKey string `yaml:"identity_key"`
		} `yaml:"p2p"`
	}
	if err := yaml.Unmarshal(raw, &profile); err != nil {
		return errors.New("invalid validator installation YAML")
	}
	if profile.Network != "mainnet" || profile.DataDir != releaseState {
		return errors.New("validator installation must select Mainnet and bundle-local state/mainnet")
	}
	if profile.Consensus.NonValidator == nil || !*profile.Consensus.NonValidator {
		return errors.New("validator installation must explicitly start with consensus.non_validator: true")
	}
	if profile.Consensus.ValidatorKey != "" || profile.Consensus.ViewKey != "" ||
		profile.Consensus.Reward != "" || profile.API.Key != "" || profile.P2P.IdentityKey != "" {
		return errors.New("public installation profile must not copy a validator key path, view key, reward destination, API key or P2P identity key path")
	}
	if profile.API.Enabled == nil || !*profile.API.Enabled {
		return errors.New("validator installation requires an explicitly enabled local API")
	}
	if expectedAPI == "" || profile.API.Listen != expectedAPI {
		return errors.New("validator installation API differs from the independently selected local endpoint")
	}
	host, port, err := net.SplitHostPort(profile.API.Listen)
	if err != nil {
		return errors.New("validator installation API requires a literal loopback IP and valid port")
	}
	ip := net.ParseIP(host)
	number, err := strconv.ParseUint(port, 10, 16)
	if ip == nil || !ip.IsLoopback() || err != nil || number == 0 ||
		strconv.FormatUint(number, 10) != port {
		return errors.New("validator installation API must use a literal loopback IP and a port from 1 to 65535")
	}
	return nil
}
