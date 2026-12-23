# Архитектура Secure File Storage

Клиент выполняет файловое шифрование, хранит квитанции восстановления и предоставляет TUI и построчный CLI. Сервер работает одним процессом с SQLite и локальной файловой системой.

| Слой | Пакеты и ответственность |
| --- | --- |
| Transport | `fileserver` маршрутизирует HTTP, разбирает DTO, сопоставляет ошибки со статусами и пишет логи запросов. |
| Service | `server/service` проверяет учётные данные, управляет сессиями и определяет границы транзакций ротации. `filestore` координирует файловые сценарии, блокировки и восстановление. |
| Data Access | `server/repository/sqlite` выполняет запросы к учётным записям, сессиям и журналу. `server/storage` синхронизирует каталоги и сохраняет свидетельство публикации. Часть файловых вызовов через `os.Root` остаётся в координаторе, рядом с протоколом публикации. |
| Общие пакеты | `fileapi` хранит сетевой контракт, `domain` — общие ошибки, `validation` — правила проверки логина, имени и ID. |
| Клиент | `filecli` использует `fileclient`. `filecrypt`, `cipher`, `macguffin` и `magenta` обеспечивают обработку файлов. |

```mermaid
flowchart LR
    Client["cmd/client · filecli · fileclient"] --> Shared["fileapi · domain · validation"]
    Client -->|HTTP| Transport["cmd/server · fileserver"]
    Transport --> Shared
    Transport --> Auth["server/service"]
    Transport --> Transfers["filestore"]
    Transfers --> Auth
    Auth --> SQLite["server/repository/sqlite"]
    Transfers --> SQLite
    Transfers --> Storage["server/storage · os.Root"]
    SQLite --> DB[("SQLite")]
    Storage --> Files[("Файлы")]
```

SQLite по-прежнему использует одно подключение. Транзакция ротации сохраняет окно повтора и атомарно обновляет пару токенов. Глобальная блокировка координатора защищает активные передачи и сериализует изменения журнала и публикацию. Потоковое чтение и запись тела идут вне блокировки и вне транзакции. При восстановлении SQLite и файловые свидетельства сверяются по прежнему протоколу.

## Публикация скачивания

```mermaid
stateDiagram-v2
    state "pending + claim" as Claimed
    pending --> Claimed: prepare
    Claimed --> completed: complete с исходным билетом
    Claimed --> pending: release с исходным билетом
    Claimed --> publication_unknown: истёк publication-timeout
    publication_unknown --> completed: поздний complete
    publication_unknown --> pending: поздний release
```

Сервер сохраняет claim и контрольную сумму при истечении таймаута. Автоматический переход не отзывает разрешение. Клиент сверяет локальную квитанцию и, при необходимости, inode и контрольную сумму. Освобождение разрешения записывается клиентом под блокировкой плана, когда он установил отсутствие публикации и прекратил попытку. При утрате квитанции результат остаётся неизвестным. Подробнее в [описании операций](operation-decisions.md).

## Пример логов

```json
{"time":"2026-12-23T12:00:00Z","level":"INFO","msg":"transfer started","request_id":"0123456789abcdef0123456789abcdef","method":"PUT","route":"PUT /v1/files/{name}","operation_id":"abcdef0123456789abcdef0123456789"}
{"time":"2026-12-23T12:00:00Z","level":"INFO","msg":"operation state changed","operation_id":"abcdef0123456789abcdef0123456789","status":"completed"}
```

Запросы связаны по `request_id`, а фоновые переходы журнала — по `operation_id`. Для неожиданных ошибок хранилища журнал сообщает тип ошибки. Текст драйвера или файлового исключения может содержать пути, поэтому он не попадает в лог запроса.
