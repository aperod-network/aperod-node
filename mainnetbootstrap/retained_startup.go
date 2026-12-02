package mainnetbootstrap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// These pins preserve only the existing H4105317 startup statement, observed
// identically on both Mainnet nodes before preparing the new operator release.
// They do not authorize a new checkpoint, new registry, or release signature.
// The digest covers json.Marshal(Statement), including every optional anchor.
const (
	retainedBootstrapOperator = "b4c0efdb8b08110d933461c61a24892a9eeb1eb810bd2c3e1d31012f448b50df"
	retainedStartupSHA256     = "876f3d349cc6c302cc1d35118e6d6d8b6983591f4b227aed03b9f76cfc5efb84"
)

func (s Statement) validateRetainedStartupStatement() error {
	if err := s.validateWithAuthority(retainedBootstrapOperator); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != retainedStartupSHA256 {
		return errors.New("former Mainnet operator is limited to the exact retained startup statement")
	}
	return nil
}
