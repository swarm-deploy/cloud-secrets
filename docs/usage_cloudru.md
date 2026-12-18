# Использование с Cloud.ru

[Документация по сервису Cloud.ru Secret Manager](https://cloud.ru/docs/scsm/ug/index)

<details>
  <summary>docker-compose.yaml</summary>

```yaml
version: '3.8'

services:
  cloud-secrets:
    image: swarmdeployorg/cloud-secrets:v0.4.0
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
    environment:
      - CS_REFRESH_INTERVAL=10s
      - CS_SECRET_NAME_FOLDER_DELIMITER=-
      - CLOUDRU_PROJECT_ID=<uuid>
      - CLOUDRU_IAM_CLIENT_ID=/var/run/secrets/iam_id
      - CLOUDRU_IAM_CLIENT_SECRET=/var/run/secrets/iam_secret
      - CLOUDRU_ROOT_FOLDER=""
      - CLOUDRU_ROOT_FOLDER_OMIT_PREFIX=false
      # Дополнительно синхронизировать сертификаты проекта (по умолчанию false).
      - CLOUDRU_CERTIFICATE_MANAGER_ENABLED=false
      # Удаляет только managed secrets, которых больше нет в Cloud.ru
      # и которые не используются ни одним сервисом.
      - CS_CLEANUP_ORPHANED=true
    secrets:
      - iam_id
      - iam_secret
    deploy:
      labels:
        - prometheus.port=8000
      placement:
        constraints:
          - node.role == manager

secrets:
  iam_id:
    external: true
  iam_secret:
    external: true
```
</details>

&raquo; &nbsp;1. Скопировать файл `docker-compose.yaml`

&raquo; &nbsp;2. Заполнить ID проекта в переменной `CLOUDRU_PROJECT_ID`.

Опционально можно ограничить синхронизацию одной папкой и ее дочерними папками:

- `CLOUDRU_ROOT_FOLDER=prod/apps` ограничивает поиск секретов указанной папкой.
- `CLOUDRU_ROOT_FOLDER_OMIT_PREFIX=true` убирает префикс `prod/apps/` из имен секретов в Docker Swarm.

<details>
  <summary>3. Создать сервисный аккаунт с доступом к сервису Secret Manager и ролью scsm.user</summary>
&nbsp;

[📚 Документация по созданию сервисного аккаунта](https://cloud.ru/docs/console_api/ug/topics/guides__service_accounts_create)

![](./screenshots/cloudru_role.png)
</details>

&raquo; &nbsp;4. Создать ключ доступа для сервисного аккаунта


<details>
  <summary>5. Полученные Key ID и Key Secret установить как секреты в кластере</summary>

```sh
echo "<client-id>" > iam_id
echo "<client-secret>" > iam_secret

docker secret create iam_id ./iam_id
docker secret create iam_secret ./iam_secret
```
</details>

<details>
  <summary>6. Задеплоить стек</summary>

```sh
docker stack deploy -c docker-compose.yaml cloud-secrets --detach=false
```
</details>


## Certificate Manager

Установите `CLOUDRU_CERTIFICATE_MANAGER_ENABLED=true`, чтобы дополнительно синхронизировать
все пригодные к использованию сертификаты из проекта `CLOUDRU_PROJECT_ID`.
По умолчанию источник отключён и запросы в Certificate Manager не выполняются.
Используются тот же сервисный аккаунт, ключи IAM из смонтированных файлов и общий кеш токена.
Для чтения списка сертификатов, версий и приватного ключа помимо `scsm.user`
нужна [роль `ccm.user` или `ccm.admin`](https://cloud.ru/docs/certificate-manager/ug/topics/access).

HTTP endpoint берется из общего discovery, когда там есть `certificate-manager`.
Если его нет, используется официальный `https://certificatemanager.api.cloud.ru`.
Опциональная переменная `CLOUDRU_CERTIFICATE_MANAGER_ADDRESS` задает HTTP endpoint явно.
`CLOUDRU_ROOT_FOLDER` и `CLOUDRU_ROOT_FOLDER_OMIT_PREFIX` применяются только к Secret Manager.

### Имя и содержимое секрета

Для каждого сертификата создаётся один Docker Secret `certs-<certificate.name>`.
Название приводится к нижнему регистру. Например, `Production-Web` даёт `certs-production-web`.
Изменения регистра, SAN или CN не меняют имя секрета.

Один PEM-файл содержит сертификат сервера, промежуточную цепочку (если есть)
и приватный ключ в этом порядке. Весь файл нужно защищать как приватный ключ.
В Nginx можно указать один путь в обеих директивах.

```nginx
ssl_certificate     /run/secrets/certs-production-web;
ssl_certificate_key /run/secrets/certs-production-web;
```

Название сертификата должно содержать от 1 до 58 символов, чтобы вместе с `certs-`
уложиться в лимит Docker в 64 символа. Допустимы латинские буквы, цифры, дефис,
точка и подчёркивание. Последний символ должен быть буквой или цифрой.
Если имя не подходит, cloud-secrets записывает в лог ошибку с ID, названием
и причиной, пропускает этот сертификат и продолжает синхронизацию остальных.
Cloud-secrets сравнивает итоговые имена без учёта регистра после замены разделителей
папок. Если имена совпадают, синхронизация останавливается до записи в Docker.

Если после переименования изменилось имя секрета, обновите ссылку в манифесте сервиса.
Старая ссылка продолжит указывать на прежний секрет, который больше не обновляется.
При `CS_CLEANUP_ORPHANED=true` старый секрет может быть удалён, если его не использует
ни один сервис. Это правило действует и при пропуске сертификата из-за невалидного имени.

### Выбор версии и ротация

Cloud-secrets читает все страницы версий и проверяет включённые версии со статусом
`VERSION_STATUS_READY` или `VERSION_STATUS_WARNING` по убыванию номера. Если срок
действия ещё не начался или уже истёк, проверяется следующая версия. При отсутствии
подходящих версий сертификат пропускается.

Для проверки срока действия и формирования меток используется публичный сертификат из
списка версий. Если в списке нет PEM, cloud-secrets отдельно читает публичную часть версии.
Приватный ключ запрашивается только для создания или ротации секрета, включая продолжение
прерванной ротации. Запрос привязан к выбранной версии. Между циклами PEM не кешируется.
Ошибка получения данных, повреждённый PEM или несовпадение ключа и сертификата
прерывают синхронизацию до обновления сервисов.

Внешняя версия имеет вид `<certificateID>-<versionNumber>`. При ротации сервис
сначала переключается на временный секрет. Если обновление прервалось после создания
этого секрета, при повторной синхронизации та же версия используется повторно.
После восстановления секрета с исходным именем следующий цикл переключает сервис
обратно. Поэтому одна ротация может вызвать два обновления сервиса.

### Метаданные

| Label | Значение |
| --- | --- |
| `type` | `secret` для обычных секретов Cloud.ru, `certificate` для сертификатов |
| `certificate.domains` | Уникальные DNS SAN (при их отсутствии CN) в нижнем регистре через запятую, с сохранением wildcard. Без DNS SAN и CN метка отсутствует |
| `certificate.expires_at` | `NotAfter` сертификата сервера в RFC3339 UTC |

Метки сохраняются на временной версии и на восстановленном секрете.
Метаданные провайдера не могут заменить `logical_path`, `external_path`,
`external_version_id`, `description` и метки из пространства `cloud-secrets.*`.

[Справочник API Certificate Manager](https://cloud.ru/docs/certificate-manager/ug/topics/api-ref__certificate-manager)

## E2E-проверки Cloud.ru

Тесты работают с реальным проектом. Укажите `CLOUDRU_PROJECT_ID` и пути к файлам
`CLOUDRU_IAM_CLIENT_ID` и `CLOUDRU_IAM_CLIENT_SECRET`. Если одной из трёх переменных
нет, Go пропускает оба теста.

- `TestCloudRUSecretManager` создаёт секрет со случайным значением, проверяет
  описание и содержимое, добавляет новую версию и проверяет новое значение.
  Для создания, ротации и удаления нужна [роль `scsm.admin`](https://cloud.ru/docs/scsm/ug/topics/access).
- `TestCloudRUCertificates` импортирует сгенерированный сертификат, проверяет PEM
  и создаёт вторую версию с новым ключом. Нужны `ccm.admin` и доступ к списку
  секретов (`scsm.user` или `scsm.admin`).

```sh
go test -count=1 -v -run '^TestCloudRU' ./e2e
```

Для дополнительной проверки на менеджере Docker Swarm задайте `CS_E2E=1`.
Каждый тест синхронизирует только созданный им объект, проверяет создание,
повторный цикл без чтения содержимого и ротацию. При завершении, в том числе
после ошибки проверки, тесты удаляют свои Docker Secrets, тестовый секрет
с его версиями по уникальному пути и сертификат по ID.
