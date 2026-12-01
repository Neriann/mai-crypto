package lab4demo

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"crypto/internal/cipherctx"
	"crypto/internal/des"
	"crypto/internal/dh"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"crypto/internal/rijndael"
	"crypto/internal/sha256"
)

// process is the part of *exec.Cmd used by runDiffieHellman.
type process interface {
	Start() error
	Wait() error
}

// runDiffieHellman validates the standardized group and runs the two-process
// demonstration. newCommand must create a process for the given role with the
// given standard streams; the parent connects stdout of one process to stdin of
// the other.
func runDiffieHellman(w io.Writer, newCommand func(role string, stdin io.Reader, stdout, log io.Writer) *exec.Cmd) error {
	group, err := dh.NewFFDHE2048()
	if err != nil {
		return err
	}

	fmt.Fprintln(w, "\n=== Diffie-Hellman key agreement ===")
	fmt.Fprintf(w, "Group: %s of RFC 7919; |p| = %d bits, |q| = %d bits, g = %s\n",
		group.Name(), group.BitLen(), group.Order().BitLen(), group.Generator())
	fmt.Fprintln(w, "Private exponents are chosen from [2, q-1]; peer values are checked for")
	fmt.Fprintln(w, "1 < y < p-1 and y^q = 1 (mod p), the safe-prime subgroup test.")

	start := time.Now()
	if err := group.Validate(); err != nil {
		return err
	}
	fmt.Fprintf(w, "Parameter validation (p prime, q prime, g^q = 1): OK (%v)\n", time.Since(start))

	aliceToBobReader, aliceToBobWriter, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("lab4demo: create pipe: %w", err)
	}
	bobToAliceReader, bobToAliceWriter, err := os.Pipe()
	if err != nil {
		aliceToBobReader.Close()
		aliceToBobWriter.Close()
		return fmt.Errorf("lab4demo: create pipe: %w", err)
	}
	defer func() {
		aliceToBobReader.Close()
		aliceToBobWriter.Close()
		bobToAliceReader.Close()
		bobToAliceWriter.Close()
	}()

	var aliceLog, bobLog bytes.Buffer
	aliceProcess := process(newCommand("alice", bobToAliceReader, aliceToBobWriter, &aliceLog))
	bobProcess := process(newCommand("bob", aliceToBobReader, bobToAliceWriter, &bobLog))

	if err := aliceProcess.Start(); err != nil {
		return fmt.Errorf("lab4demo: start alice: %w", err)
	}
	if err := bobProcess.Start(); err != nil {
		aliceProcess.Wait()
		return fmt.Errorf("lab4demo: start bob: %w", err)
	}
	// The child processes own the descriptors now; the parent closes its copies
	// so that EOF propagates when a child terminates.
	aliceToBobReader.Close()
	aliceToBobWriter.Close()
	bobToAliceReader.Close()
	bobToAliceWriter.Close()

	fmt.Fprintln(w, "Started two OS processes connected by two pipes (stdout of one to stdin of the other).")

	aliceErr := aliceProcess.Wait()
	bobErr := bobProcess.Wait()

	printProcessLog(w, "alice", aliceLog.String())
	printProcessLog(w, "bob", bobLog.String())

	if aliceErr != nil {
		return fmt.Errorf("lab4demo: alice process: %w", aliceErr)
	}
	if bobErr != nil {
		return fmt.Errorf("lab4demo: bob process: %w", bobErr)
	}

	fmt.Fprintln(w, "\nBoth processes derived the same DES and Rijndael keys.")
	fmt.Fprintln(w, "DES/CBC, Rijndael-128/CBC and Rijndael-256/CBC round trips through")
	fmt.Fprintln(w, "the agreed keys succeeded.")
	return nil
}

func printProcessLog(w io.Writer, role, log string) {
	fmt.Fprintf(w, "\n--- process %s ---\n", role)
	if log == "" {
		fmt.Fprintln(w, "(no log output)")
		return
	}
	fmt.Fprint(w, log)
	if !strings.HasSuffix(log, "\n") {
		fmt.Fprintln(w)
	}
}

// RunChild executes one side of the Diffie-Hellman demonstration. The protocol
// messages are written to stdout, while stdout is read from stdin; the human
// readable trace goes to log.
func RunChild(role string, stdin io.Reader, stdout, log io.Writer) error {
	if role != "alice" && role != "bob" {
		return fmt.Errorf("lab4demo: unknown process role %q", role)
	}

	group, err := dh.NewFFDHE2048()
	if err != nil {
		return err
	}
	conn := dh.NewConn(stdin, stdout)

	party, err := dh.Handshake(conn, group)
	if err != nil {
		return err
	}
	shared := party.SharedSecret()
	if shared == nil {
		return fmt.Errorf("lab4demo: %s did not derive a shared secret", role)
	}

	desKey, err := dh.DeriveDESKey(shared)
	if err != nil {
		return err
	}
	rijndael128Key, err := dh.DeriveRijndaelKey(shared, dh.RijndaelKeySize128)
	if err != nil {
		return err
	}
	rijndael256Key, err := dh.DeriveRijndaelKey(shared, dh.RijndaelKeySize256)
	if err != nil {
		return err
	}

	fmt.Fprintf(log, "%s: public key fingerprint (SHA-256) = %x\n", role, sha256.Sum(party.PublicKey().Bytes()))
	fmt.Fprintf(log, "%s: shared secret fingerprint (SHA-256) = %x\n", role, sha256.Sum(shared.Bytes()))
	fmt.Fprintf(log, "%s: DES key = %x\n", role, desKey)
	fmt.Fprintf(log, "%s: Rijndael-128 key = %x\n", role, rijndael128Key)
	fmt.Fprintf(log, "%s: Rijndael-256 key = %x\n", role, rijndael256Key)

	if err := confirmKeys(conn, desKey, rijndael128Key, rijndael256Key); err != nil {
		return fmt.Errorf("lab4demo: %s: %w", role, err)
	}
	fmt.Fprintf(log, "%s: key confirmation from the peer matched\n", role)

	if role == "alice" {
		if err := sendEncryptedMessages(conn, desKey, rijndael128Key, rijndael256Key); err != nil {
			return fmt.Errorf("lab4demo: alice: %w", err)
		}
		fmt.Fprintf(log, "alice: encrypted the open text with DES/CBC and Rijndael/CBC and sent it to bob\n")
		return nil
	}

	if err := receiveEncryptedMessages(conn, desKey, rijndael128Key, rijndael256Key); err != nil {
		return fmt.Errorf("lab4demo: bob: %w", err)
	}
	fmt.Fprintf(log, "bob: decrypted the messages with DES/CBC and Rijndael/CBC\n")
	fmt.Fprintf(log, "bob: recovered open text = %q\n", openPlaintext)
	return nil
}

// confirmKeys exchanges a SHA-256 key confirmation so that both sides check
// that the derived keys are equal before using them.
func confirmKeys(conn *dh.Conn, keys ...[]byte) error {
	hasher := sha256.New()
	for _, key := range keys {
		hasher.Write(key)
	}
	confirmation := hasher.Sum(nil)

	if err := conn.WriteMessage("CONF", confirmation); err != nil {
		return err
	}
	peerConfirmation, err := conn.ReadMessage("CONF")
	if err != nil {
		return err
	}
	if !bytes.Equal(peerConfirmation, confirmation) {
		return fmt.Errorf("key confirmation mismatch")
	}
	return nil
}

// sendEncryptedMessages is the initiator side of the symmetric part of the
// demonstration.
func sendEncryptedMessages(conn *dh.Conn, desKey, rijndael128Key, rijndael256Key []byte) error {
	desPayload, err := encryptCBC(des.New(), desKey, []byte(openPlaintext))
	if err != nil {
		return err
	}
	if err := conn.WriteMessage("DES", desPayload); err != nil {
		return err
	}

	rijndael128, err := cipherForRijndael(dh.RijndaelKeySize128)
	if err != nil {
		return err
	}
	rijndael128Payload, err := encryptCBC(rijndael128, rijndael128Key, []byte(openPlaintext))
	if err != nil {
		return err
	}
	if err := conn.WriteMessage("RIJ128", rijndael128Payload); err != nil {
		return err
	}

	rijndael256, err := cipherForRijndael(dh.RijndaelKeySize256)
	if err != nil {
		return err
	}
	rijndael256Payload, err := encryptCBC(rijndael256, rijndael256Key, []byte(openPlaintext))
	if err != nil {
		return err
	}
	if err := conn.WriteMessage("RIJ256", rijndael256Payload); err != nil {
		return err
	}

	_, err = conn.ReadMessage("OK")
	return err
}

// receiveEncryptedMessages is the responder side of the symmetric part of the
// demonstration.
func receiveEncryptedMessages(conn *dh.Conn, desKey, rijndael128Key, rijndael256Key []byte) error {
	rijndael128, err := cipherForRijndael(dh.RijndaelKeySize128)
	if err != nil {
		return err
	}
	rijndael256, err := cipherForRijndael(dh.RijndaelKeySize256)
	if err != nil {
		return err
	}

	checks := []struct {
		label  string
		cipher blockCipher
		key    []byte
	}{
		{"DES", des.New(), desKey},
		{"RIJ128", rijndael128, rijndael128Key},
		{"RIJ256", rijndael256, rijndael256Key},
	}
	for _, check := range checks {
		payload, err := conn.ReadMessage(check.label)
		if err != nil {
			return err
		}
		plaintext, err := decryptCBC(check.cipher, check.key, payload)
		if err != nil {
			return err
		}
		if string(plaintext) != openPlaintext {
			return fmt.Errorf("%s: recovered %q, want %q", check.label, plaintext, openPlaintext)
		}
	}

	return conn.WriteMessage("OK", nil)
}

// blockCipher is the shared cipher surface of DES and Rijndael used by the
// demonstration. It is compatible with cipher.BlockCipher of lab 1.
type blockCipher interface {
	BlockSize() int
	SetKey([]byte) error
	Encrypt([]byte) ([]byte, error)
	Decrypt([]byte) ([]byte, error)
}

// cipherForRijndael creates an AES-compatible Rijndael cipher: a 128-bit block,
// the requested key size and the standard AES reduction polynomial 0x1B.
func cipherForRijndael(keySize int) (blockCipher, error) {
	return rijndael.New(rijndael.BlockSize128, keySize, 0x1B)
}

// encryptCBC encrypts data with CBC and PKCS#7 under a fresh random IV. The
// returned payload is the IV followed by the ciphertext.
func encryptCBC(c blockCipher, key, data []byte) ([]byte, error) {
	iv := make([]byte, c.BlockSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ctx, err := cipherctx.NewCipherContext(key, c, modes.CBC, padding.PKCS7, iv)
	if err != nil {
		return nil, err
	}
	ciphertext, err := ctx.Encrypt(data)
	if err != nil {
		return nil, err
	}
	return append(iv, ciphertext...), nil
}

// decryptCBC decrypts a payload produced by encryptCBC.
func decryptCBC(c blockCipher, key, payload []byte) ([]byte, error) {
	blockSize := c.BlockSize()
	if len(payload) < 2*blockSize {
		return nil, fmt.Errorf("payload of %d bytes is too short", len(payload))
	}
	iv := payload[:blockSize]
	ctx, err := cipherctx.NewCipherContext(key, c, modes.CBC, padding.PKCS7, iv)
	if err != nil {
		return nil, err
	}
	return ctx.Decrypt(payload[blockSize:])
}
