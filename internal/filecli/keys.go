package filecli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"coursework/internal/fileapi"
	"coursework/internal/fileclient"
)

const keyStartHelp = `КЛЮЧ АККАУНТА
  key-init         Создать ключ только на первом клиенте
  key-sync         Запросить ключ и дождаться отпечатка в фоне`

const keyExchangeHelp = `  key-requests     Показать входящие и исходящие запросы
  key-accept       Принять запрос по exchange_id и показать отпечаток
  key-confirm      Подтвердить совпадение отпечатков через yes/no
  key-status       Проверить состояние обмена по exchange_id
  key-cancel       Отменить обмен по exchange_id`

const (
	exchangeLabel     = "exchange_id"
	confirmationLabel = "Отпечатки совпадают? yes/no"
)

var keyFields = map[string][]string{
	"key-init": nil, "key-sync": nil, "key-requests": nil,
	"key-accept": {exchangeLabel}, "key-status": {exchangeLabel},
	"key-confirm": {exchangeLabel, confirmationLabel}, "key-cancel": {exchangeLabel},
}

func executeKey(ctx context.Context, c *fileclient.Client, token, command string, args []string, notify func(string)) (string, error) {
	var status fileclient.KeyStatus
	var err error
	switch command {
	case "key-init":
		return "", c.InitAccountKey(ctx, token)
	case "key-sync":
		status, err = c.StartKeySync(ctx, token)
		if err == nil && (status.State == fileapi.KeyPending || status.State == fileapi.KeyAccepted || status.State == fileapi.KeyTransferred) {
			notify(fmt.Sprintf("%s  %s\nОжидание отпечатка. Для отмены используйте key-cancel с этим ID.", status.ID, status.State))
			status, err = c.WaitKeyFingerprint(ctx, token, status.ID)
		}
	case "key-requests":
		list, err := c.KeyRequests(ctx, token)
		if err != nil {
			return "", err
		}
		if len(list) == 0 {
			return "Нет активных запросов синхронизации", nil
		}
		var result strings.Builder
		for _, x := range list {
			direction := "другая сессия"
			switch x.Direction {
			case fileapi.KeyOutgoing:
				direction = "исходящий"
			case fileapi.KeyIncoming:
				direction = "входящий"
			}
			fmt.Fprintf(&result, "\n%s  %s · %s", x.ID, x.Status, direction)
		}
		return result.String(), nil
	case "key-accept":
		status, err = c.AcceptKeySync(ctx, token, args[0])
	case "key-status":
		status, err = c.KeySyncStatus(ctx, token, args[0])
	case "key-confirm":
		answer := strings.ToLower(args[1])
		if answer != "yes" && answer != "no" {
			return "", errors.New("введите yes или no после сравнения отпечатков")
		}
		status, err = c.ConfirmKeyMatch(ctx, token, args[0], answer == "yes")
		if err == nil {
			if status.State == fileapi.KeyTransferred {
				return "Ключ отправлен. Ожидание подтверждения получателя", nil
			}
			return "Ключ сохранён локально. Сервер подтвердил завершение обмена", nil
		}
	case "key-cancel":
		return "", c.CancelKeySync(ctx, token, args[0])
	}
	if status.ID == "" {
		return "", err
	}
	text := fmt.Sprintf("%s  %s", status.ID, status.State)
	if status.Fingerprint != "" {
		text += "\n" + status.Fingerprint +
			"\nСравните весь отпечаток на двух клиентах. В key-confirm введите yes при совпадении или no при различии."
	}
	if status.State == fileapi.KeyCompleted {
		text += "\nСервер зарегистрировал подтверждение получателя."
	}
	return text, err
}
