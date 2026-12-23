package fileapi

const (
	AccountKeyInit       = "/v1/account-key/init"
	AccountKeyInitIDSize = 16
	KeyExchanges         = "/v1/key-exchanges"
	DHPublicSize         = 256
	AccountKeySize       = 32
	KeyNonceSize         = 12
	KeyPayloadSize       = AccountKeySize + 16
	KeyExchangeTTL       = 5 * 60 // seconds
	KeyPending           = "pending"
	KeyAccepted          = "accepted"
	KeyTransferred       = "transferred"
	KeyCompleted         = "completed"
	KeyCancelled         = "cancelled"
	KeyExpired           = "expired"
	KeyOutgoing          = "outgoing"
	KeyIncoming          = "incoming"
	KeyOtherSession      = "other_session"
)

type KeyExchange struct {
	Direction      string `json:"direction,omitempty"`
	ID             string `json:"id"`
	Status         string `json:"status"`
	ExpiresAt      int64  `json:"expires_at_ns"`
	ReceiverPublic []byte `json:"receiver_public,omitempty"`
	SenderPublic   []byte `json:"sender_public,omitempty"`
	Nonce          []byte `json:"nonce,omitempty"`
	Payload        []byte `json:"payload,omitempty"`
}

type KeyMessage struct {
	RequestID string `json:"request_id,omitempty"`
	Public    []byte `json:"public,omitempty"`
	Nonce     []byte `json:"nonce,omitempty"`
	Payload   []byte `json:"payload,omitempty"`
}

type AccountKeyInitialization struct {
	ID string `json:"id"`
}
