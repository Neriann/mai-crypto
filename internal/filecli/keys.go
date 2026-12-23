package filecli

import (
	"context"
	"fmt"
	"strings"

	"coursework/internal/fileclient"
)

const keyStartHelp = `КЛЮЧ АККАУНТА
  key-init         Создать ключ только на первом клиенте
  key-sync         Запросить ключ на новом клиенте`

const keyExchangeHelp = `  key-requests     Показать запросы на синхронизацию
  key-accept       Принять запрос по exchange_id
  key-status       Дождаться отпечатка или показать состояние по exchange_id
  key-confirm      Сверить и ввести отпечаток с другого клиента
  key-cancel       Отменить обмен по exchange_id`

const (
	exchangeLabel    = "exchange_id"
	fingerprintLabel = "Отпечаток с другого клиента"
)

var keyFields = map[string][]string{
	"key-init": nil, "key-sync": nil, "key-requests": nil,
	"key-accept": {exchangeLabel}, "key-status": {exchangeLabel},
	"key-confirm": {exchangeLabel, fingerprintLabel}, "key-cancel": {exchangeLabel},
}

func executeKey(ctx context.Context, c *fileclient.Client, token, command string, args []string) (string, error) {
	var status fileclient.KeyStatus
	var err error
	switch command {
	case "key-init":
		return "", c.InitAccountKey(ctx, token)
	case "key-sync":
		status, err = c.StartKeySync(ctx, token)
	case "key-requests":
		list, err := c.KeyRequests(ctx, token)
		if err != nil {
			return "", err
		}
		if len(list) == 0 {
			return "Нет запросов синхронизации", nil
		}
		var result strings.Builder
		for _, x := range list {
			fmt.Fprintf(&result, "\n%s  %s", x.ID, x.Status)
		}
		return result.String(), nil
	case "key-accept":
		status, err = c.AcceptKeySync(ctx, token, args[0])
	case "key-status":
		status, err = c.KeySyncStatus(ctx, token, args[0])
	case "key-confirm":
		return "", c.ConfirmKeySync(ctx, token, args[0], args[1])
	case "key-cancel":
		return "", c.CancelKeySync(ctx, token, args[0])
	}
	if status.ID == "" {
		return "", err
	}
	text := fmt.Sprintf("%s  %s", status.ID, status.State)
	if status.Fingerprint != "" {
		text += "\n" + status.Fingerprint +
			"\nСравните весь отпечаток на двух клиентах. При совпадении выполните key-confirm, иначе key-cancel."
	}
	return text, err
}
