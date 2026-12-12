//go:build js && wasm

package main

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"syscall/js"

	"filippo.io/edwards25519"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/wallet"
)

// Threshold secrets remain encrypted while crossing the JS boundary. Public
// protocol messages are JSON-serializable and can be copied between peers.
type thresholdWasmRequest struct {
	Index             int                                `json:"index"`
	Threshold         int                                `json:"threshold"`
	Total             int                                `json:"total"`
	ToIndex           int                                `json:"to_index"`
	Password          string                             `json:"password"`
	RecipientPassword string                             `json:"recipient_password"`
	EncryptedState    string                             `json:"encrypted_state"`
	EncryptedShare    string                             `json:"encrypted_share"`
	EncryptedNonce    string                             `json:"encrypted_nonce"`
	Commitments       []wallet.DKGCommitment             `json:"commitments"`
	ReceivedShares    []thresholdWasmEncryptedShare      `json:"received_shares"`
	EncryptedViewKey  string                             `json:"encrypted_view_key"`
	ViewPassword      string                             `json:"view_password"`
	Network           int                                `json:"network"`
	Session           wallet.ThresholdCLSAGSession       `json:"session"`
	PartialKIs        []wallet.ThresholdPartialKeyImage  `json:"partial_kis"`
	Round1s           []wallet.ThresholdRound1Commitment `json:"round1s"`
	Round2s           []wallet.ThresholdRound2Share      `json:"round2s"`
	DecoyResponses    [][32]byte                         `json:"decoy_responses"`
}

type thresholdWasmEncryptedShare struct {
	Envelope string `json:"envelope"`
	Password string `json:"password"`
}

func thresholdOperation(_ js.Value, args []js.Value) any {
	if len(args) < 2 || args[0].Type() != js.TypeString || args[1].Type() != js.TypeString {
		return promiseResult(nil, fmt.Errorf("threshold operation and JSON request are required"))
	}
	var req thresholdWasmRequest
	if err := json.Unmarshal([]byte(args[1].String()), &req); err != nil {
		return promiseResult(nil, fmt.Errorf("threshold request is invalid: %w", err))
	}
	result, err := runThresholdOperation(args[0].String(), req)
	if err != nil {
		return promiseResult(nil, err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return promiseResult(nil, fmt.Errorf("encode threshold result: %w", err))
	}
	return promiseResult(js.Global().Get("JSON").Call("parse", string(raw)), nil)
}

func runThresholdOperation(op string, req thresholdWasmRequest) (any, error) {
	switch op {
	case "generate_view_key":
		viewKey, err := randomThresholdScalar()
		if err != nil {
			return nil, err
		}
		defer clear(viewKey[:])
		viewPub, err := crypto.PublicKeyFromPrivate(viewKey)
		if err != nil {
			return nil, err
		}
		envelope, err := wallet.EncryptThresholdPayload(viewKey[:], req.Password)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"encrypted_view_key": envelope,
			"shared_view_pub":    hex.EncodeToString(viewPub[:]),
		}, nil

	case "dkg_init":
		dkg, err := wallet.NewDKGParticipant(req.Index, req.Threshold, req.Total)
		if err != nil {
			return nil, err
		}
		defer dkg.Destroy()
		state := dkg.ExportState()
		defer clearDKGState(&state)
		raw, err := json.Marshal(state)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		encrypted, err := wallet.EncryptThresholdPayload(raw, req.Password)
		if err != nil {
			return nil, err
		}
		return map[string]any{"commitment": dkg.Round1Commitment(), "encrypted_state": encrypted}, nil

	case "dkg_share":
		state, err := decryptDKGState(req.EncryptedState, req.Password)
		if err != nil {
			return nil, err
		}
		dkg, err := wallet.ImportDKGParticipantState(state)
		if err != nil {
			return nil, err
		}
		defer dkg.Destroy()
		share, err := dkg.ShareFor(req.ToIndex)
		if err != nil {
			return nil, err
		}
		defer clear(share.Value[:])
		raw, err := json.Marshal(share)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		envelope, err := wallet.EncryptThresholdPayload(raw, req.RecipientPassword)
		if err != nil {
			return nil, err
		}
		return map[string]any{"from_index": share.FromIndex, "to_index": share.ToIndex, "envelope": envelope}, nil

	case "dkg_finalize":
		state, err := decryptDKGState(req.EncryptedState, req.Password)
		if err != nil {
			return nil, err
		}
		dkg, err := wallet.ImportDKGParticipantState(state)
		if err != nil {
			return nil, err
		}
		defer dkg.Destroy()
		defer clearDKGState(&state)
		if req.Network < 0 || req.Network > 255 {
			return nil, fmt.Errorf("network byte is outside 0..255")
		}
		viewBytes, err := wallet.DecryptThresholdPayload(req.EncryptedViewKey, req.ViewPassword)
		if err != nil || len(viewBytes) != 32 {
			return nil, fmt.Errorf("shared view key package is invalid")
		}
		defer clear(viewBytes)
		var viewPriv crypto.Scalar32
		copy(viewPriv[:], viewBytes)
		if _, err := crypto.ScalarFromBytes(viewPriv[:]); err != nil {
			return nil, fmt.Errorf("shared view key is not a canonical scalar")
		}
		shares := make([]wallet.DKGPrivateShare, len(req.ReceivedShares))
		defer func() {
			for i := range shares {
				clear(shares[i].Value[:])
			}
		}()
		for i, encrypted := range req.ReceivedShares {
			raw, err := wallet.DecryptThresholdPayload(encrypted.Envelope, encrypted.Password)
			if err != nil {
				return nil, fmt.Errorf("decrypt DKG share %d: %w", i+1, err)
			}
			if err := json.Unmarshal(raw, &shares[i]); err != nil {
				clear(raw)
				return nil, fmt.Errorf("decode DKG share %d: %w", i+1, err)
			}
			clear(raw)
		}
		final, err := dkg.Finalize(req.Commitments, shares, viewPriv, crypto.NetworkByte(req.Network))
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(final)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		envelope, err := wallet.EncryptThresholdPayload(raw, req.Password)
		if err != nil {
			return nil, err
		}
		defer clear(final.SecretShare[:])
		defer clear(final.SharedViewPriv[:])
		return map[string]any{
			"encrypted_share": envelope,
			"address":         final.Address.String(),
			"group_spend_pub": hex.EncodeToString(final.GroupSpendPub[:]),
			"shared_view_pub": hex.EncodeToString(final.SharedViewPub[:]),
			"index":           final.Index,
			"threshold":       final.Threshold,
			"total":           final.Total,
		}, nil

	case "partial_ki", "round1", "round2":
		share, err := decryptThresholdShare(req.EncryptedShare, req.Password)
		if err != nil {
			return nil, err
		}
		defer clearThresholdShare(&share)
		signer := wallet.NewThresholdCLSAGSigner(share)
		defer signer.Destroy()
		switch op {
		case "partial_ki":
			return signer.PartialKeyImage(req.Session)
		case "round1":
			commitment, nonce, err := signer.Round1WithState(req.Session)
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(nonce)
			if err != nil {
				return nil, err
			}
			defer clear(raw)
			defer clear(nonce.D[:])
			defer clear(nonce.E[:])
			envelope, err := wallet.EncryptThresholdPayload(raw, req.Password)
			if err != nil {
				return nil, err
			}
			return map[string]any{"commitment": commitment, "encrypted_nonce": envelope}, nil
		case "round2":
			raw, err := wallet.DecryptThresholdPayload(req.EncryptedNonce, req.Password)
			if err != nil {
				return nil, err
			}
			defer clear(raw)
			var nonce wallet.ThresholdPendingNonceState
			if err := json.Unmarshal(raw, &nonce); err != nil {
				return nil, fmt.Errorf("decode pending nonce: %w", err)
			}
			result, err := signer.Round2WithState(req.Session, &nonce, req.PartialKIs, req.Round1s, req.DecoyResponses)
			return result, err
		}

	case "aggregate_ki":
		share, err := decryptThresholdShare(req.EncryptedShare, req.Password)
		if err != nil {
			return nil, err
		}
		defer clearThresholdShare(&share)
		ki, err := wallet.AggregateThresholdKeyImage(req.Session, share.GroupSpendPub, share.ParticipantPubs, req.PartialKIs)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key_image": hex.EncodeToString(ki[:])}, nil

	case "generate_decoys":
		return wallet.GenerateThresholdDecoyResponses(req.Session.RealIdx)

	case "combine":
		share, err := decryptThresholdShare(req.EncryptedShare, req.Password)
		if err != nil {
			return nil, err
		}
		defer clearThresholdShare(&share)
		sig, err := wallet.CombineThresholdCLSAG(req.Session, share.GroupSpendPub, share.ParticipantPubs,
			req.PartialKIs, req.Round1s, req.DecoyResponses, req.Round2s)
		if err != nil {
			return nil, err
		}
		return sig, nil
	default:
		return nil, fmt.Errorf("unsupported threshold operation %q", op)
	}
	return nil, fmt.Errorf("threshold operation did not produce a result")
}

func randomThresholdScalar() (crypto.Scalar32, error) {
	for attempt := 0; attempt < 4; attempt++ {
		var entropy [64]byte
		if _, err := cryptorand.Read(entropy[:]); err != nil {
			return crypto.Scalar32{}, fmt.Errorf("generate shared view key: %w", err)
		}
		scalar, err := edwards25519.NewScalar().SetUniformBytes(entropy[:])
		clear(entropy[:])
		if err != nil {
			return crypto.Scalar32{}, fmt.Errorf("generate shared view key: %w", err)
		}
		if scalar.Equal(edwards25519.NewScalar()) == 0 {
			var out crypto.Scalar32
			copy(out[:], scalar.Bytes())
			scalar.Set(edwards25519.NewScalar())
			return out, nil
		}
		scalar.Set(edwards25519.NewScalar())
	}
	return crypto.Scalar32{}, fmt.Errorf("generate shared view key: unable to sample non-zero scalar")
}

func decryptDKGState(envelope, password string) (wallet.DKGParticipantState, error) {
	raw, err := wallet.DecryptThresholdPayload(envelope, password)
	if err != nil {
		return wallet.DKGParticipantState{}, err
	}
	defer clear(raw)
	var state wallet.DKGParticipantState
	if err := json.Unmarshal(raw, &state); err != nil {
		return wallet.DKGParticipantState{}, fmt.Errorf("decode DKG state: %w", err)
	}
	return state, nil
}

func decryptThresholdShare(envelope, password string) (wallet.ThresholdParticipantShare, error) {
	raw, err := wallet.DecryptThresholdPayload(envelope, password)
	if err != nil {
		return wallet.ThresholdParticipantShare{}, err
	}
	defer clear(raw)
	var share wallet.ThresholdParticipantShare
	if err := json.Unmarshal(raw, &share); err != nil {
		return wallet.ThresholdParticipantShare{}, fmt.Errorf("decode threshold share: %w", err)
	}
	return share, nil
}

func clearDKGState(state *wallet.DKGParticipantState) {
	if state == nil {
		return
	}
	for i := range state.Coeffs {
		clear(state.Coeffs[i][:])
	}
}

func clearThresholdShare(share *wallet.ThresholdParticipantShare) {
	if share == nil {
		return
	}
	clear(share.SecretShare[:])
	clear(share.SharedViewPriv[:])
}
