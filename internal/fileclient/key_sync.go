package fileclient

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"coursework/internal/dh"
	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/keysync"
	"coursework/internal/validation"
)

type localExchange struct {
	mu         sync.Mutex
	ctx        context.Context
	stop       context.CancelFunc
	party      *dh.Party
	sender     bool
	transcript []byte
	peer       []byte
	message    fileapi.KeyMessage
	saved      bool
}

type KeyStatus struct {
	ID, State, Fingerprint string
}

func (c *Client) keyRequest(ctx context.Context, token, method, route string, msg *fileapi.KeyMessage, status int, out any) error {
	var body any
	if msg != nil {
		body = msg
	}
	return c.keyJSONRequest(ctx, token, method, fileapi.KeyExchanges+route, body, status, out)
}

func (c *Client) keyJSONRequest(ctx context.Context, token, method, route string, msg any, status int, out any) error {
	var body []byte
	if msg != nil {
		var err error
		body, err = json.Marshal(msg)
		if err != nil {
			return err
		}
	}
	// The same serialized request is reused after an ambiguous failure.
	run := func() error {
		b, err := c.request(ctx, method, route, token, "application/json", body, status)
		if err != nil || out == nil {
			return err
		}
		return json.Unmarshal(b, out)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if method == http.MethodPost && !strings.HasSuffix(route, "/cancel") {
		return retry(ctx, run)
	}
	return run()
}

func (c *Client) KeyRequests(ctx context.Context, token string) ([]fileapi.KeyExchange, error) {
	var list []fileapi.KeyExchange
	err := c.keyRequest(ctx, token, http.MethodGet, "", nil, http.StatusOK, &list)
	return list, err
}

func newKeyParty() (*dh.Party, error) {
	group, err := dh.NewFFDHE2048()
	if err != nil {
		return nil, err
	}
	return dh.NewParty(group)
}

func (c *Client) rememberExchange(token, id string, party *dh.Party, sender bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[token]
	if s == nil {
		return domain.ErrUnauthorized
	}
	if s.exchanges[id] != nil {
		return domain.ErrConflict
	}
	ctx, stop := context.WithTimeout(context.Background(), fileapi.KeyExchangeTTL*time.Second)
	x := &localExchange{ctx: ctx, stop: stop, party: party, sender: sender}
	s.exchanges[id] = x
	context.AfterFunc(ctx, func() {
		x.mu.Lock()
		x.destroyParty()
		x.message = fileapi.KeyMessage{}
		x.mu.Unlock()
		c.mu.Lock()
		defer c.mu.Unlock()
		if s.exchanges[id] == x {
			delete(s.exchanges, id)
		}
	})
	return nil
}

func (x *localExchange) destroyParty() {
	if x.party != nil {
		x.party.Destroy()
		x.party = nil
	}
}

func (c *Client) exchange(token, id string) *localExchange {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[token]; s != nil {
		return s.exchanges[id]
	}
	return nil
}

func (c *Client) StartKeySync(ctx context.Context, token string) (KeyStatus, error) {
	if err := c.AccountKeyStatus(token); !errors.Is(err, ErrAccountKeyMissing) {
		if err == nil {
			err = errors.New("ключ аккаунта уже существует")
		}
		return KeyStatus{}, err
	}
	party, err := newKeyParty()
	if err != nil {
		return KeyStatus{}, err
	}
	msg := fileapi.KeyMessage{RequestID: newID(), Public: keysync.Public(party)}
	var wire fileapi.KeyExchange
	err = c.keyRequest(ctx, token, http.MethodPost, "", &msg, http.StatusCreated, &wire)
	if err == nil {
		if !validation.ValidID(wire.ID) || wire.Status != fileapi.KeyPending || !bytes.Equal(wire.ReceiverPublic, msg.Public) {
			err = errors.New("invalid key exchange response")
		} else {
			err = c.rememberExchange(token, wire.ID, party, false)
		}
	}
	if err != nil {
		party.Destroy()
		return KeyStatus{}, err
	}
	return KeyStatus{ID: wire.ID, State: wire.Status}, nil
}

func (c *Client) AcceptKeySync(ctx context.Context, token, id string) (KeyStatus, error) {
	if !validation.ValidID(id) {
		return KeyStatus{}, invalidExchangeID()
	}
	if err := c.AccountKeyStatus(token); err != nil {
		return KeyStatus{}, err
	}
	party, err := newKeyParty()
	if err != nil {
		return KeyStatus{}, err
	}
	msg := fileapi.KeyMessage{Public: keysync.Public(party)}
	err = c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/accept", &msg, http.StatusNoContent, nil)
	if err == nil {
		err = c.rememberExchange(token, id, party, true)
	}
	if err != nil {
		party.Destroy()
		return KeyStatus{}, err
	}
	return c.KeySyncStatus(ctx, token, id)
}

func invalidExchangeID() error {
	return errors.New("нужен exchange_id из 32 строчных hex-цифр")
}

func (c *Client) getKeySync(ctx context.Context, token, id string) (fileapi.KeyExchange, error) {
	var wire fileapi.KeyExchange
	err := c.keyRequest(ctx, token, http.MethodGet, "/"+id, nil, http.StatusOK, &wire)
	if err == nil {
		switch wire.Status {
		case fileapi.KeyPending, fileapi.KeyAccepted, fileapi.KeyTransferred, fileapi.KeyCompleted, fileapi.KeyCancelled, fileapi.KeyExpired:
		default:
			return fileapi.KeyExchange{}, errors.New("invalid key exchange state")
		}
		if wire.ID != id {
			return fileapi.KeyExchange{}, errors.New("invalid key exchange response")
		}
	}
	return wire, err
}

func (c *Client) KeySyncStatus(ctx context.Context, token, id string) (KeyStatus, error) {
	if !validation.ValidID(id) {
		return KeyStatus{}, invalidExchangeID()
	}
	x := c.exchange(token, id)
	if x == nil {
		wire, err := c.getKeySync(ctx, token, id)
		return KeyStatus{ID: id, State: wire.Status}, err
	}
	if !x.mu.TryLock() {
		return KeyStatus{}, errors.New("обмен уже обрабатывается в фоне")
	}
	defer x.mu.Unlock()
	ctx, stop := x.operation(ctx)
	defer stop()
	wire, err := c.pollKeySync(ctx, token, id, fileapi.KeyPending)
	result := KeyStatus{ID: id, State: wire.Status}
	if err != nil {
		return result, err
	}
	if terminalExchange(wire.Status) {
		x.stop()
		return result, nil
	}
	if err := c.checkTranscript(token, x, wire); err != nil {
		return result, c.abortKeySync(token, id, x, err)
	}
	result.Fingerprint = keysync.Fingerprint(x.transcript)
	return result, nil
}

func (x *localExchange) operation(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := context.WithCancel(parent)
	unregister := context.AfterFunc(x.ctx, stop)
	if x.ctx.Err() != nil {
		stop()
	}
	return ctx, func() { unregister(); stop() }
}

func terminalExchange(state string) bool {
	return state == fileapi.KeyCancelled || state == fileapi.KeyExpired || state == fileapi.KeyCompleted
}

func (c *Client) pollKeySync(ctx context.Context, token, id string, waiting ...string) (fileapi.KeyExchange, error) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		wire, err := c.getKeySync(ctx, token, id)
		if err != nil {
			return wire, err
		}
		pending := false
		for _, state := range waiting {
			pending = pending || wire.Status == state
		}
		if !pending {
			return wire, nil
		}
		select {
		case <-ctx.Done():
			return wire, ctx.Err()
		case <-tick.C:
		}
	}
}

func (c *Client) checkTranscript(token string, x *localExchange, wire fileapi.KeyExchange) error {
	login, err := c.keyLogin(token)
	if err != nil {
		return err
	}
	data, err := keysync.Transcript(login, wire)
	if err != nil {
		return err
	}
	if x.transcript != nil {
		if !bytes.Equal(x.transcript, data) {
			return errors.New("параметры обмена изменились")
		}
		return nil
	}
	own, peer := wire.ReceiverPublic, wire.SenderPublic
	if x.sender {
		own, peer = peer, own
	}
	if !bytes.Equal(own, keysync.Public(x.party)) {
		return errors.New("подменён собственный открытый ключ")
	}
	if err := x.party.Group().ValidatePublic(new(big.Int).SetBytes(peer)); err != nil {
		return errors.New("недопустимый открытый DH-ключ")
	}
	x.transcript, x.peer = data, peer
	return nil
}

// ConfirmKeySync requires the fingerprint obtained directly from the other client.
func (c *Client) ConfirmKeySync(ctx context.Context, token, id, peerFingerprint string) error {
	if !validation.ValidID(id) {
		return invalidExchangeID()
	}
	x := c.exchange(token, id)
	if x == nil {
		return errors.New("в этом сеансе нет локального обмена")
	}
	if !x.mu.TryLock() {
		return errors.New("обмен уже обрабатывается в фоне")
	}
	defer x.mu.Unlock()
	ctx, stop := x.operation(ctx)
	defer stop()
	if err := ctx.Err(); err != nil {
		return err
	}
	if x.transcript == nil {
		return errors.New("сначала получите отпечаток с помощью key-status")
	}
	if subtle.ConstantTimeCompare([]byte(keysync.Fingerprint(x.transcript)), []byte(strings.ToLower(strings.TrimSpace(peerFingerprint)))) != 1 {
		return c.abortKeySync(token, id, x, errors.New("отпечатки не совпали, обмен прерван"))
	}
	if x.sender {
		if x.message.Payload == nil {
			key, err := c.accountKey(token)
			if err != nil {
				return err
			}
			defer clear(key)
			x.message, err = keysync.Wrap(x.party, x.peer, x.transcript, key)
			x.destroyParty()
			if err != nil {
				return c.abortKeySync(token, id, x, err)
			}
		}
		if err := c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/payload", &x.message, http.StatusNoContent, nil); err != nil {
			return err
		}
	} else if err := c.receiveAccountKey(ctx, token, id, x); err != nil {
		return err
	}
	x.stop()
	return nil
}

func (c *Client) receiveAccountKey(ctx context.Context, token, id string, x *localExchange) error {
	if !x.saved {
		wire, err := c.pollKeySync(ctx, token, id, fileapi.KeyAccepted)
		if err != nil {
			return err
		}
		if wire.Status != fileapi.KeyTransferred {
			x.stop()
			return fmt.Errorf("передача ключа недоступна (%s)", wire.Status)
		}
		if err := c.checkTranscript(token, x, wire); err != nil {
			return c.abortKeySync(token, id, x, err)
		}
		key, err := keysync.Unwrap(x.party, x.peer, x.transcript, wire.Nonce, wire.Payload)
		if err != nil {
			return c.abortKeySync(token, id, x, errors.New("проверка зашифрованного ключа аккаунта не прошла"))
		}
		defer clear(key)
		if err := c.saveAccountKey(ctx, token, key); err != nil {
			return err
		}
		x.saved = true
		x.destroyParty()
	}
	err := c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/complete", nil, http.StatusNoContent, nil)
	if err != nil {
		return fmt.Errorf("ключ сохранён, подтверждение сервера не получено: %w", err)
	}
	return nil
}

func (c *Client) saveAccountKey(ctx context.Context, token string, key []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s := c.sessions[token]
	if s == nil {
		return domain.ErrUnauthorized
	}
	storage := KeyStorage{c.state}
	if err := storage.save(c.base, s.user, key); !errors.Is(err, os.ErrExist) {
		return err
	}
	saved, err := storage.load(c.base, s.user)
	defer clear(saved)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(saved, key) != 1 {
		return errors.New("в хранилище уже записан другой ключ аккаунта")
	}
	return syncDirectory(c.state)
}

func (c *Client) abortKeySync(token, id string, x *localExchange, reason error) error {
	x.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return errors.Join(reason, c.CancelKeySync(ctx, token, id))
}

func (c *Client) CancelKeySync(ctx context.Context, token, id string) error {
	if !validation.ValidID(id) {
		return invalidExchangeID()
	}
	if x := c.exchange(token, id); x != nil {
		x.stop()
	}
	return c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/cancel", nil, http.StatusNoContent, nil)
}
