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

var ErrKeyCompletionUnconfirmed = errors.New("Ключ сохранён локально. Завершение обмена на сервере не подтверждено")

type localExchange struct {
	mu         sync.Mutex
	ctx        context.Context
	stop       context.CancelFunc
	party      *dh.Party
	id         string
	requestID  string
	public     []byte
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

// The empty map key owns the receiver's request before its server ID is known.
func (c *Client) prepareExchange(token, id string, sender bool, expiresAt time.Time) (*localExchange, error) {
	party, err := newKeyParty()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[token]
	if s == nil {
		party.Destroy()
		return nil, domain.ErrUnauthorized
	}
	if x := s.exchanges[id]; x != nil && x.ctx.Err() == nil {
		party.Destroy()
		return x, nil
	}
	deadline := time.Now().Add(fileapi.KeyExchangeTTL * time.Second)
	if !expiresAt.IsZero() && expiresAt.Before(deadline) {
		deadline = expiresAt
	}
	ctx, stop := context.WithDeadline(context.Background(), deadline)
	x := &localExchange{ctx: ctx, stop: stop, party: party, sender: sender,
		id: id, requestID: newID(), public: keysync.Public(party)}
	s.exchanges[id] = x
	context.AfterFunc(ctx, func() {
		x.mu.Lock()
		x.destroyParty()
		x.message = fileapi.KeyMessage{}
		x.mu.Unlock()
		c.mu.Lock()
		defer c.mu.Unlock()
		for key, current := range s.exchanges {
			if current == x {
				delete(s.exchanges, key)
			}
		}
	})
	return x, nil
}

func (c *Client) bindExchange(token, id string, x *localExchange) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[token]
	if s == nil {
		return domain.ErrUnauthorized
	}
	if previous := s.exchanges[id]; previous != nil && previous != x && previous.ctx.Err() == nil {
		return domain.ErrConflict
	}
	s.exchanges[id] = x
	x.id = id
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
		if x := s.exchanges[id]; x != nil && x.ctx.Err() == nil {
			return x
		}
	}
	return nil
}

func (c *Client) StartKeySync(ctx context.Context, token string) (KeyStatus, error) {
	if err := c.AccountKeyStatus(token); !errors.Is(err, ErrAccountKeyMissing) {
		if err == nil {
			err = ErrAccountKeyExists
		}
		return KeyStatus{}, err
	}
	x := c.exchange(token, "")
	if x == nil {
		var err error
		x, err = c.prepareExchange(token, "", false, time.Time{})
		if err != nil {
			return KeyStatus{}, err
		}
	}
	if !x.mu.TryLock() {
		return KeyStatus{}, errors.New("обмен уже обрабатывается в фоне")
	}
	defer x.mu.Unlock()
	ctx, stop := x.operation(ctx)
	defer stop()
	if x.id != "" {
		wire, err := c.getKeySync(ctx, token, x.id)
		if terminalExchange(wire.Status) {
			x.stop()
		}
		return KeyStatus{ID: x.id, State: wire.Status}, err
	}
	msg := fileapi.KeyMessage{RequestID: x.requestID, Public: x.public}
	var wire fileapi.KeyExchange
	err := c.keyRequest(ctx, token, http.MethodPost, "", &msg, http.StatusCreated, &wire)
	if err != nil {
		if keyRequestRejected(err) {
			x.stop()
			return KeyStatus{}, fmt.Errorf("запрос отклонён. Проверьте key-requests: %w", err)
		}
		return KeyStatus{}, fmt.Errorf("создание не подтверждено. Повторите key-sync или проверьте key-requests: %w", err)
	}
	if !validation.ValidID(wire.ID) || !bytes.Equal(wire.ReceiverPublic, x.public) || !validKeyState(wire.Status) {
		return KeyStatus{}, errors.New("ответ о создании обмена недействителен. Повторите key-sync или проверьте key-requests")
	}
	if err := c.bindExchange(token, wire.ID, x); err != nil {
		x.stop()
		return KeyStatus{}, err
	}
	if terminalExchange(wire.Status) {
		x.stop()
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
	x := c.exchange(token, id)
	if x == nil {
		list, err := c.KeyRequests(ctx, token)
		if err != nil {
			return KeyStatus{}, err
		}
		var expiresAt time.Time
		for _, request := range list {
			if request.ID == id && request.Status == fileapi.KeyPending && request.Direction == fileapi.KeyIncoming {
				expiresAt = time.Unix(0, request.ExpiresAt)
				break
			}
		}
		if expiresAt.IsZero() {
			return KeyStatus{}, errors.New("нет ожидающего входящего запроса. Для уже принятого обмена без локальной пары выполните key-cancel")
		}
		x, err = c.prepareExchange(token, id, true, expiresAt)
		if err != nil {
			return KeyStatus{}, err
		}
	}
	if !x.sender {
		return KeyStatus{}, errors.New("нельзя принять собственный запрос синхронизации")
	}
	if !x.mu.TryLock() {
		return KeyStatus{}, errors.New("обмен уже обрабатывается в фоне")
	}
	defer x.mu.Unlock()
	ctx, stop := x.operation(ctx)
	defer stop()
	msg := fileapi.KeyMessage{Public: x.public}
	err := c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/accept", &msg, http.StatusNoContent, nil)
	if err != nil {
		if keyRequestRejected(err) {
			x.stop()
			return KeyStatus{}, fmt.Errorf("принятие отклонено. Проверьте key-requests: %w", err)
		}
		return KeyStatus{}, fmt.Errorf("принятие не подтверждено. Повторите key-accept с тем же ID: %w", err)
	}
	return c.keySyncStatus(ctx, token, id, x, false)
}

func keyRequestRejected(err error) bool {
	var response *ResponseError
	if !errors.As(err, &response) {
		return false
	}
	switch response.Status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict:
		return true
	}
	return false
}

func invalidExchangeID() error {
	return errors.New("нужен exchange_id из 32 строчных hex-цифр")
}

func (c *Client) getKeySync(ctx context.Context, token, id string) (fileapi.KeyExchange, error) {
	var wire fileapi.KeyExchange
	err := c.keyRequest(ctx, token, http.MethodGet, "/"+id, nil, http.StatusOK, &wire)
	if err == nil {
		if !validKeyState(wire.Status) {
			return fileapi.KeyExchange{}, errors.New("invalid key exchange state")
		}
		if wire.ID != id {
			return fileapi.KeyExchange{}, errors.New("invalid key exchange response")
		}
	}
	return wire, err
}

func validKeyState(state string) bool {
	switch state {
	case fileapi.KeyPending, fileapi.KeyAccepted, fileapi.KeyTransferred, fileapi.KeyCompleted, fileapi.KeyCancelled, fileapi.KeyExpired:
		return true
	}
	return false
}

func (c *Client) KeySyncStatus(ctx context.Context, token, id string) (KeyStatus, error) {
	return c.exchangeStatus(ctx, token, id, false)
}

func (c *Client) WaitKeyFingerprint(ctx context.Context, token, id string) (KeyStatus, error) {
	return c.exchangeStatus(ctx, token, id, true)
}

func (c *Client) exchangeStatus(ctx context.Context, token, id string, wait bool) (KeyStatus, error) {
	if !validation.ValidID(id) {
		return KeyStatus{}, invalidExchangeID()
	}
	x := c.exchange(token, id)
	if x != nil && x.mu.TryLock() {
		defer x.mu.Unlock()
		ctx, stop := x.operation(ctx)
		defer stop()
		return c.keySyncStatus(ctx, token, id, x, wait)
	}
	if wait && x != nil {
		return KeyStatus{}, errors.New("обмен уже обрабатывается в фоне")
	}
	wire, err := c.getKeySync(ctx, token, id)
	return KeyStatus{ID: id, State: wire.Status}, err
}

func (c *Client) keySyncStatus(ctx context.Context, token, id string, x *localExchange, wait bool) (KeyStatus, error) {
	var wire fileapi.KeyExchange
	var err error
	if wait {
		wire, err = c.pollKeySync(ctx, token, id, fileapi.KeyPending)
	} else {
		wire, err = c.getKeySync(ctx, token, id)
	}
	result := KeyStatus{ID: id, State: wire.Status}
	if err != nil {
		return result, err
	}
	if terminalExchange(wire.Status) {
		x.stop()
		return result, nil
	}
	if wire.Status == fileapi.KeyPending {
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
	if !bytes.Equal(own, x.public) {
		return errors.New("подменён собственный открытый ключ")
	}
	if err := x.party.Group().ValidatePublic(new(big.Int).SetBytes(peer)); err != nil {
		return errors.New("недопустимый открытый DH-ключ")
	}
	x.transcript, x.peer = data, peer
	return nil
}

// ConfirmKeySync checks the peer fingerprint when a caller supplies it directly.
func (c *Client) ConfirmKeySync(ctx context.Context, token, id, peerFingerprint string) error {
	_, err := c.confirmKeySync(ctx, token, id, func(fingerprint string) bool {
		return subtle.ConstantTimeCompare([]byte(fingerprint), []byte(strings.ToLower(strings.TrimSpace(peerFingerprint)))) == 1
	})
	return err
}

// ConfirmKeyMatch records the user's comparison of both locally displayed fingerprints.
func (c *Client) ConfirmKeyMatch(ctx context.Context, token, id string, matches bool) (KeyStatus, error) {
	return c.confirmKeySync(ctx, token, id, func(string) bool { return matches })
}

func (c *Client) confirmKeySync(ctx context.Context, token, id string, matches func(string) bool) (KeyStatus, error) {
	if !validation.ValidID(id) {
		return KeyStatus{}, invalidExchangeID()
	}
	x := c.exchange(token, id)
	if x == nil {
		return KeyStatus{}, errors.New("в этом сеансе нет локального обмена")
	}
	if !x.mu.TryLock() {
		return KeyStatus{}, errors.New("обмен уже обрабатывается в фоне")
	}
	defer x.mu.Unlock()
	ctx, stop := x.operation(ctx)
	defer stop()
	if err := ctx.Err(); err != nil {
		return KeyStatus{}, err
	}
	if x.transcript == nil {
		return KeyStatus{}, errors.New("сначала дождитесь локального отпечатка или выполните key-status")
	}
	if !matches(keysync.Fingerprint(x.transcript)) {
		return KeyStatus{}, c.abortKeySync(token, id, x, errors.New("отпечатки не совпали, обмен прерван"))
	}
	if x.sender {
		if x.message.Payload == nil {
			key, err := c.accountKey(token)
			if err != nil {
				return KeyStatus{}, err
			}
			defer clear(key)
			x.message, err = keysync.Wrap(x.party, x.peer, x.transcript, key)
			x.destroyParty()
			if err != nil {
				return KeyStatus{}, c.abortKeySync(token, id, x, err)
			}
		}
		if err := c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/payload", &x.message, http.StatusNoContent, nil); err != nil {
			return KeyStatus{}, err
		}
	} else if err := c.receiveAccountKey(ctx, token, id, x); err != nil {
		return KeyStatus{}, err
	}
	x.stop()
	state := fileapi.KeyCompleted
	if x.sender {
		state = fileapi.KeyTransferred
	}
	return KeyStatus{ID: id, State: state}, nil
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
		return fmt.Errorf("%w. Повторите key-confirm с тем же ID: %w", ErrKeyCompletionUnconfirmed, err)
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
		return c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/cancel", nil, http.StatusNoContent, nil)
	}
	// A lost create response may leave this ID known only from key-requests.
	outgoing := c.exchange(token, "")
	if err := c.keyRequest(ctx, token, http.MethodPost, "/"+id+"/cancel", nil, http.StatusNoContent, nil); err != nil {
		return err
	}
	if outgoing != nil {
		if wire, err := c.getKeySync(ctx, token, id); err == nil && bytes.Equal(wire.ReceiverPublic, outgoing.public) {
			outgoing.stop()
		}
	}
	return nil
}
