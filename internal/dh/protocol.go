package dh

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// PublicKeyLabel is the message label that carries a party public value.
const PublicKeyLabel = "PUB"

// maxPayloadSize and maxMessageSize bound one message so that a malformed peer
// cannot make the reader allocate an unbounded line.
const (
	maxPayloadSize = 1 << 15
	maxMessageSize = 2*maxPayloadSize + 64
)

// ErrProtocol reports a malformed or unexpected protocol message.
var ErrProtocol = errors.New("dh: protocol error")

// Conn frames a duplex byte stream into newline-terminated text messages of
// the form "<LABEL> <hex payload>". The labels are short uppercase tokens; the
// payload is a lowercase hexadecimal string. The buffered reader is kept
// between calls, so a Conn must be reused for the whole exchange instead of
// creating a new one around the same stream.
type Conn struct {
	reader *bufio.Reader
	writer io.Writer
}

// NewConn wraps a duplex stream. Both arguments must be non-nil; the reader and
// the writer may belong to the same socket, pipe or other connection.
func NewConn(reader io.Reader, writer io.Writer) *Conn {
	return &Conn{reader: bufio.NewReader(reader), writer: writer}
}

// WriteMessage writes one framed message with the given label and payload.
func (c *Conn) WriteMessage(label string, payload []byte) error {
	if c == nil || c.writer == nil {
		return fmt.Errorf("%w: nil writer", ErrProtocol)
	}
	if !validLabel(label) {
		return fmt.Errorf("%w: invalid label %q", ErrProtocol, label)
	}
	if len(payload) > maxPayloadSize {
		return fmt.Errorf("%w: payload of %d bytes is too long", ErrProtocol, len(payload))
	}

	if _, err := fmt.Fprintf(c.writer, "%s %s\n", label, hex.EncodeToString(payload)); err != nil {
		return fmt.Errorf("%w: write %s: %v", ErrProtocol, label, err)
	}
	return nil
}

// ReadMessage reads one framed message and checks its label. A mismatch is a
// protocol error.
func (c *Conn) ReadMessage(label string) ([]byte, error) {
	got, payload, err := c.readMessage()
	if err != nil {
		return nil, err
	}
	if got != label {
		return nil, fmt.Errorf("%w: got message %q, want %q", ErrProtocol, got, label)
	}
	return payload, nil
}

// WritePublic writes the party public value as a PUB message.
func (c *Conn) WritePublic(public *big.Int) error {
	if public == nil || public.Sign() <= 0 {
		return fmt.Errorf("%w: public value must be positive", ErrProtocol)
	}
	return c.WriteMessage(PublicKeyLabel, public.Bytes())
}

// ReadPublic reads a PUB message and returns the encoded public value. The
// cryptographic validation of the value is performed by Party.Agree.
func (c *Conn) ReadPublic() (*big.Int, error) {
	payload, err := c.ReadMessage(PublicKeyLabel)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty %s message", ErrProtocol, PublicKeyLabel)
	}
	return new(big.Int).SetBytes(payload), nil
}

// readMessage reads and decodes one framed message without checking the label.
func (c *Conn) readMessage() (string, []byte, error) {
	if c == nil || c.reader == nil {
		return "", nil, fmt.Errorf("%w: nil reader", ErrProtocol)
	}

	line, err := c.reader.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && line != "" {
			return "", nil, fmt.Errorf("%w: truncated message: %v", ErrProtocol, io.ErrUnexpectedEOF)
		}
		return "", nil, fmt.Errorf("%w: read message: %v", ErrProtocol, err)
	}
	if len(line) > maxMessageSize {
		return "", nil, fmt.Errorf("%w: message of %d bytes is too long", ErrProtocol, len(line))
	}

	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	label, encoded, _ := strings.Cut(line, " ")
	if !validLabel(label) {
		return "", nil, fmt.Errorf("%w: invalid label %q", ErrProtocol, label)
	}

	payload, err := hex.DecodeString(encoded)
	if err != nil {
		return "", nil, fmt.Errorf("%w: malformed payload: %v", ErrProtocol, err)
	}
	return label, payload, nil
}

// validLabel reports whether label is a non-empty uppercase alphanumeric token
// of at most 16 characters.
func validLabel(label string) bool {
	if label == "" || len(label) > 16 {
		return false
	}
	for i := 0; i < len(label); i++ {
		character := label[i]
		upper := character >= 'A' && character <= 'Z'
		digit := character >= '0' && character <= '9'
		if !upper && !digit {
			return false
		}
	}
	return true
}

// Handshake performs the Diffie-Hellman public-value exchange over conn and
// returns the local Party with the shared secret already derived.
//
// The exchange is symmetric: both peers call Handshake and each one writes its
// public value before reading the peer value. The caller must run the two
// sides concurrently. The peer value is validated by Party.Agree, so an
// invalid value (outside (1, p-1) or outside the prime-order subgroup) aborts
// the handshake.
func Handshake(conn *Conn, group *Group) (*Party, error) {
	if conn == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrProtocol)
	}
	party, err := NewParty(group)
	if err != nil {
		return nil, err
	}

	if err := conn.WritePublic(party.PublicKey()); err != nil {
		return nil, err
	}
	peer, err := conn.ReadPublic()
	if err != nil {
		return nil, err
	}
	if _, err := party.Agree(peer); err != nil {
		return nil, err
	}
	return party, nil
}
