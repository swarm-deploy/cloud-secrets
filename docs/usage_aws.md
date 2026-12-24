# AWS Secrets Manager

cloud-secrets читает секреты из одного региона AWS и создаёт Docker Secrets в Swarm.
Для одного набора имён используйте один экземпляр синхронизатора на manager-узле.

## Развёртывание

Укажите `AWS_REGION` и проверьте доступность Secrets Manager в этом регионе.
AWS SDK for Go v2 использует стандартную цепочку учётных данных. При использовании
IAM Role на EC2 обеспечьте доступ контейнера к IMDS и уберите из примера переменную
`AWS_SHARED_CREDENTIALS_FILE` и обе секции `secrets`.

Для статических ключей создайте Docker Secret из файла общего формата AWS credentials
с профилем `default`. Для другого профиля задайте также `AWS_PROFILE`.

```sh
docker secret create aws-credentials /path/to/credentials
```

Сохраните конфигурацию в `docker-compose.yaml` и подставьте версию образа.

```yaml
version: '3.8'
services:
  cloud-secrets:
    image: swarmdeployorg/cloud-secrets:<version>
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      CS_PROVIDER: aws
      AWS_REGION: eu-central-1
      AWS_SECRET_PREFIX: production/
      AWS_SECRET_OMIT_PREFIX: "true"
      AWS_SHARED_CREDENTIALS_FILE: /run/secrets/aws-credentials
      CS_SECRET_NAME_FOLDER_DELIMITER: "-"
      CS_REFRESH_INTERVAL: 5m
      CS_CLEANUP_ORPHANED: "false"
    secrets:
      - aws-credentials
    deploy:
      replicas: 1
      placement:
        constraints:
          - node.role == manager
secrets:
  aws-credentials:
    external: true
```

```sh
docker stack deploy -c docker-compose.yaml cloud-secrets --detach=false
```

## Имена и область

`AWS_SECRET_PREFIX` ограничивает чтение и создание одной папкой. Значения
`production` и `production/` выбирают `production/postgres` и исключают
`production-other/postgres`. Начальный `/` значим для AWS. Пустой префикс
выбирает все секреты региона и требует `AWS_SECRET_OMIT_PREFIX=false`.

При `AWS_SECRET_OMIT_PREFIX=true` передайте в [Secrets.Create](./integrations.md)
относительный путь `db/password`. В AWS появится `production/db/password`, а в
Swarm — `db-password`. При `false` передайте полный путь `production/db/password`,
который станет `production-db-password`. Для префикса `/production/` полный путь
начинается с `/`. При формировании Docker-имени cloud-secrets пропускает этот первый
слеш и заменяет остальные на `CS_SECRET_NAME_FOLDER_DELIMITER` (`-` или `_`).

Путь должен состоять из непустых сегментов без `.` и `..`. При удалении префикса
повторное указание папки в относительном пути отклоняется. Docker-имя содержит от 1
до 64 латинских букв, цифр или символов `.`, `_`, `-`. Первый и последний символ
должны быть буквой или цифрой. Имена сравниваются без учёта регистра. При коллизии
после замены разделителей или извлечения полей синхронизация останавливается
до записи в Swarm.

## Извлечение JSON

Добавьте в AWS тег `cloud-secrets.extract`. Для `production/postgres` с удалением
префикса результат зависит от значения тега.

| Значение | Docker Secrets |
| --- | --- |
| Тег отсутствует | `postgres` с исходными байтами, в том числе для JSON |
| `password` | `postgres-password` |
| `username password` | `postgres-username`, `postgres-password` |
| `@all` | Отдельный секрет для каждого поля верхнего уровня |

При наличии тега значение должно быть JSON-объектом. Перечисляйте имена через пробел
или используйте только `@all`. Имя поля начинается и заканчивается латинской буквой
или цифрой. Внутри допустимы также `.`, `_`, `-`. Строки извлекаются без кавычек,
числа и логические значения сохраняют JSON-представление. Вложенные объекты и массивы
остаются единым значением. Пустой тег, повтор имени, отсутствующее выбранное поле,
`null`, пустая строка и невалидный JSON прерывают синхронизацию до записи и очистки.

При первом чтении нескольких полей cloud-secrets получает документ один раз.
Для `@all` первое чтение также определяет имена. Между циклами сохраняются только
имена полей и идентификаторы источника и версии. При очередном Sync без изменений
запросов `GetSecretValue` нет. Метрика `get_secret_payload` считает вызовы загрузчиков
отдельных секретов.

## Ротация и видимость

Синхронизируется версия с меткой `AWSCURRENT`. Появление `AWSPENDING` само по себе
не меняет Swarm. При переносе `AWSCURRENT` или откате cloud-secrets обновляет все
выбранные поля и сервисы, которые их используют. На следующем Sync сервисы
возвращаются к стабильным именам. При изменении только тега создаются новые поля,
а уже выбранные сохраняют Docker ID. Исключённое поле остаётся в Swarm, пока
его использует хотя бы один сервис.

AWS может задержать изменения в `ListSecrets` на пять минут. После успешного
`Secrets.Create` вызовите `Controller.Sync`. Если AWS ещё не показывает объект,
повторите только Sync. При несовпадении версии между списком и чтением Sync
завершается ошибкой до записи. Следующий цикл заново проверяет текущую версию.

## Очистка

По умолчанию `CS_CLEANUP_ORPHANED=false`. При включении cloud-secrets проверяет
владельца каждой физической версии, включая временные, и ссылки сервисов.
Для удаления нужны два полных цикла с подтверждением отсутствия источника
или исключения поля, разделённые минимум пятью минутами. При перезапуске
подтверждения собираются заново. При плановом удалении AWS, восстановлении,
смене ARN, противоречивых данных или ошибке API синхронизатор сохраняет секрет.

## IAM

Фильтр имени ограничивает выборку приложения. Для ограничения доступа настройте
IAM отдельно. Используйте ARN ресурсов нужной папки для действий над отдельными
секретами. Доступ `secretsmanager:ListSecrets` требует ресурса `*`.

| Назначение | Действия |
| --- | --- |
| Синхронизация | `secretsmanager:ListSecrets`, `secretsmanager:GetSecretValue` |
| Проверка кандидатов на очистку | `secretsmanager:DescribeSecret` и доступ к STS для `GetCallerIdentity`. Последний вызов не требует разрешения IAM |
| Создание через gRPC | `secretsmanager:CreateSecret`, `secretsmanager:DescribeSecret` для проверки видимости |
| Пользовательский ключ KMS | `kms:Decrypt` для чтения. При создании с таким ключом также нужен `kms:GenerateDataKey` |
| Только тестовый аккаунт | Дополнительно `secretsmanager:TagResource`, `secretsmanager:PutSecretValue`, `secretsmanager:UpdateSecretVersionStage`, `secretsmanager:DeleteSecret`, `secretsmanager:RestoreSecret` |

Штатному провайдеру достаточно прав чтения и выбранных дополнительных операций.
Он не изменяет версии AWS и не удаляет объекты из AWS.

## Проверка

`make test` и `make e2e` запускаются без доступа к AWS. Для явного AWS-прогона
используйте отдельный тестовый аккаунт и одноузловой Swarm. Настройте
`AWS_SHARED_CREDENTIALS_FILE` с профилем `cloud-secrets-e2e` и одноимённым тестовым
принципалом. Укажите файл с ожидаемым ID аккаунта в `CS_AWS_E2E_ACCOUNT_FILE`,
сокет тестового Docker в `DOCKER_HOST` и ID manager-узла в `CS_AWS_E2E_SWARM_NODE`.
В `CS_AWS_E2E_ARN_LEDGER` передайте путь к новому приватному файлу вне репозитория
для независимой проверки удаления по исходным ARN. Рядом тест создаст файл с суффиксом
`.names` для учёта имён при прерванном Create. Тест использует регион `eu-north-1` и уникальный префикс `cloud-secrets-e2e/<run-id>/`.

```sh
AWS_PROFILE=cloud-secrets-e2e CS_AWS_E2E=1 CS_AWS_E2E_ARN_LEDGER=/private/path/new-ledger go test -timeout=40m -count=1 -v -run '^TestAWSLive$' ./e2e
```

Тест создаёт только синтетические данные. По завершении каждого сценария он
безвозвратно удаляет созданные объекты по исходному ARN, проверяет их отсутствие
и удаляет тестовые ресурсы Swarm.

[Настройка SDK](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html) ·
[ListSecrets](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html) ·
[GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) ·
[DescribeSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DescribeSecret.html) ·
[CreateSecret](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html) ·
[GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
