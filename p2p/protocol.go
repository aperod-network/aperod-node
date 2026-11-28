// Package p2p implements the Aperod peer-to-peer networking layer.
// Uses a simple length-prefixed JSON framing over TCP.
// Replace with libp2p for production once core is stable.
package p2p

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/aperod/aperod/crypto"
)

// MessageType identifies the purpose of a network message.
type MessageType uint8

// Message type identifiers are encoded in the P2P frame's type byte.
const (
	MsgPing       MessageType = 0x01
	MsgPong       MessageType = 0x02
	MsgGetHeaders MessageType = 0x10
	MsgHeaders    MessageType = 0x11
	MsgGetBlock   MessageType = 0x12
	MsgBlock      MessageType = 0x13
	MsgTx         MessageType = 0x20
	MsgVote       MessageType = 0x30
	MsgGetPeers   MessageType = 0x40
	MsgPeers      MessageType = 0x41
)

// MaxMessageSize is the maximum allowed message size (10 MB).
const MaxMessageSize = 10 * 1024 * 1024

const (
	maxControlPayloadBytes         = 64 * 1024
	maxHeadersPayloadBytes         = 1 * 1024 * 1024
	maxPeersPayloadBytes           = 16 * 1024
	maxHeadersPerMessage           = 500
	maxKnownHashesPerHeaderRequest = 32
)

func maxMessagePayloadBytes(msgType MessageType) uint32 {
	switch msgType {
	case MsgBlock, MsgTx:
		return MaxMessageSize - 1 // MaxMessageSize includes the type byte.
	case MsgHeaders:
		return maxHeadersPayloadBytes
	case MsgPeers:
		return maxPeersPayloadBytes
	case MsgPing, MsgPong, MsgGetHeaders, MsgGetBlock, MsgVote, MsgGetPeers:
		return maxControlPayloadBytes
	default:
		// Keep malformed/unknown-message handling bounded while allowing the
		// dispatcher to return its normal unknown-type error.
		return 4 * 1024
	}
}

// DialTimeout for outbound connections.
const DialTimeout = 5 * time.Second

// ReadTimeout for incoming messages.
// 30 s gives peers enough headroom to survive network jitter, a brief block
// gap, or a short maintenance window without being disconnected.  The
// keepalive goroutine in host.go sends a MsgPing every 10 s, so the deadline
// is renewed well before it would fire during normal idle operation.
// Slowloris-style stalls are still capped by the header read deadline applied
// inside ReadMsg itself.
const ReadTimeout = 30 * time.Second

// WriteTimeout for outbound writes — prevents a slow peer from blocking the goroutine.
const WriteTimeout = 10 * time.Second

// Envelope wraps every network message with a type tag and length-prefixed body.
type Envelope struct {
	Type    MessageType `json:"t"`
	Payload []byte      `json:"p"`
}

// ─── Message payloads ─────────────────────────────────────────────────────────

// PingMsg is sent on connect and periodically to maintain the connection.
type PingMsg struct {
	NodeID    string `json:"node_id"`
	Height    uint64 `json:"height"`
	UserAgent string `json:"ua"`
	Timestamp int64  `json:"ts"`
}

// PeersMsg is the response to MsgGetPeers.
type PeersMsg struct {
	Addrs []string `json:"addrs"` // "host:port" list
}

// GetHeadersMsg requests headers starting after KnownHashes (up to Limit).
type GetHeadersMsg struct {
	KnownHashes []crypto.Hash32 `json:"known"` // tail of local chain
	Limit       int             `json:"limit"`
}

// HeadersMsg contains a slice of serialized block headers.
type HeadersMsg struct {
	Headers []SerializedHeader `json:"headers"`
}

// SerializedHeader is a JSON-friendly block header.
type SerializedHeader struct {
	Version      uint32   `json:"version,omitempty"`
	WitnessRoot  [32]byte `json:"witness_root,omitzero"`
	Height       uint64   `json:"height"`
	Hash         [32]byte `json:"hash"`
	PrevHash     [32]byte `json:"prev_hash"`
	MerkleRoot   [32]byte `json:"merkle_root"`
	Timestamp    int64    `json:"timestamp"`
	Round        uint32   `json:"round"`
	ValidatorPub []byte   `json:"validator_pub"`
	Signature    []byte   `json:"sig"`
	OraclePrice  uint64   `json:"oracle_price"`
	BaseFee      uint64   `json:"base_fee"`
}

// GetBlockMsg requests a specific block by hash.
type GetBlockMsg struct {
	Hash crypto.Hash32 `json:"hash"`
}

// VoteMsg carries a consensus finalization vote.
type VoteMsg struct {
	BlockHash    crypto.Hash32 `json:"block_hash"`
	Height       uint64        `json:"height"`
	Version      uint8         `json:"version,omitempty"`
	ValidatorPub []byte        `json:"validator_pub"`
	Signature    []byte        `json:"sig"`
}

// ─── Framing ──────────────────────────────────────────────────────────────────

// WriteMsg encodes and sends a message over conn.
// Format: [4-byte big-endian length][msgType byte][JSON body].
func WriteMsg(conn net.Conn, msgType MessageType, payload interface{}) error {
	return writeMsg(conn, msgType, payload)
}

// ReadMsg reads the next message from conn (exported alias for tests).
func ReadMsg(conn net.Conn) (MessageType, []byte, error) {
	return readMsg(conn)
}

func writeMsg(conn net.Conn, msgType MessageType, payload interface{}) error {
	_, err := writeMsgN(conn, msgType, payload)
	return err
}

// writeMsgN is writeMsg with byte accounting: it returns the number of bytes
// actually written to conn alongside the error.  Callers that may want to
// retry a failed send MUST inspect n — a retry on the same stream is only
// safe when n == 0 (nothing reached the wire, framing intact).  Any partial
// write (0 < n < frame size) leaves an unfinished frame on the stream; a
// subsequent send would inject a new length prefix into the middle of the
// old frame and permanently desynchronize the receiver's parser, so the
// only safe recovery is closing the connection.
//
// The 4-byte length prefix and the body are written with a single
// conn.Write call so a successful write is always a complete frame.
func writeMsgN(conn net.Conn, msgType MessageType, payload interface{}) (int, error) {
	if err := conn.SetWriteDeadline(time.Now().Add(WriteTimeout)); err != nil {
		return 0, fmt.Errorf("set write deadline: %w", err)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("marshal: %w", err)
	}
	// Bound the native-int arithmetic directly, before adding the type byte
	// and length prefix. The wire cap fits even a 32-bit int.
	if len(data) > MaxMessageSize-1 || uint64(len(data)) > uint64(maxMessagePayloadBytes(msgType)) {
		return 0, fmt.Errorf("message payload too large for type 0x%02x: %d bytes",
			msgType, len(data))
	}

	// [4-byte length prefix][1-byte type][payload], in one bounded buffer
	// and one Write call. Avoid a second allocation/copy for the body.
	bodySize := len(data) + 1
	frame := make([]byte, 4+bodySize)
	// #nosec G115 -- the direct payload guard bounds bodySize to [1, 10 MiB], well within uint32.
	binary.BigEndian.PutUint32(frame[:4], uint32(bodySize))
	frame[4] = byte(msgType)
	copy(frame[5:], data)

	return conn.Write(frame)
}

// readMsg reads the next message from conn.
func readMsg(conn net.Conn) (MessageType, []byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(ReadTimeout)); err != nil {
		return 0, nil, fmt.Errorf("set read deadline: %w", err)
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return 0, nil, fmt.Errorf("read length: %w", err)
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length == 0 || length > MaxMessageSize {
		return 0, nil, fmt.Errorf("invalid message length: %d", length)
	}

	var typeBuf [1]byte
	if _, err := io.ReadFull(conn, typeBuf[:]); err != nil {
		return 0, nil, fmt.Errorf("read message type: %w", err)
	}
	msgType := MessageType(typeBuf[0])
	payloadLength := length - 1
	if payloadLength > maxMessagePayloadBytes(msgType) {
		return 0, nil, fmt.Errorf("message payload too large for type 0x%02x: %d bytes",
			msgType, payloadLength)
	}
	payload := make([]byte, payloadLength)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, fmt.Errorf("read body: %w", err)
	}
	return msgType, payload, nil
}

// unmarshal decodes a JSON payload into v.
func unmarshal(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}

// Unmarshal is an exported alias for unmarshal used in tests.
func Unmarshal(data []byte, v interface{}) error { return unmarshal(data, v) }
