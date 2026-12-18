# Использование с Cloud.ru

По умолчанию cloud-secrets синхронизирует секреты из [Secret Manager](https://cloud.ru/docs/scsm/ug/index)
с Docker Swarm. Дополнительно можно [подключить сертификаты](#certificate-manager) из того же проекта.

<details>
  <summary>docker-compose.yaml</summary>

```yaml
version: '3.8'

services:
  cloud-secrets:
    image: swarmdeployorg/cloud-secrets:<version>
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
    environment:
      - CS_REFRESH_INTERVAL=10s
      - CS_SECRET_NAME_FOLDER_DELIMITER=-
      - CLOUDRU_PROJECT_ID=<uuid>
      - CLOUDRU_IAM_CLIENT_ID=/var/run/secrets/iam_id
      - CLOUDRU_IAM_CLIENT_SECRET=/var/run/secrets/iam_secret
      - CLOUDRU_ROOT_FOLDER=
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

&raquo; &nbsp;1. Скопировать файл `docker-compose.yaml` и заменить `<version>` на [версию cloud-secrets](https://github.com/swarm-deploy/cloud-secrets/releases).

&raquo; &nbsp;2. Заполнить ID проекта в переменной `CLOUDRU_PROJECT_ID`.

В Secret Manager можно ограничить синхронизацию одной папкой и её подпапками.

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

Назначьте тому же сервисному аккаунту [роль `ccm.user`](https://cloud.ru/docs/certificate-manager/ug/topics/access)
и установите `CLOUDRU_CERTIFICATE_MANAGER_ENABLED=true`. Синхронизация охватывает
все активные сертификаты проекта независимо от `CLOUDRU_ROOT_FOLDER`.

Для каждого сертификата cloud-secrets создаёт один Docker Secret с префиксом
`certs-` и именем сертификата в нижнем регистре. Например, `Production-Web`
станет `certs-production-web`.

В имени сертификата допустимы латинские буквы, цифры и символы `.`, `_`, `-`.
Длина имени — от 1 до 58 символов. Последним символом должна быть буква или цифра.
Если имя не подходит, cloud-secrets пропускает только этот сертификат и пишет причину
в лог. Синхронизация останавливается, если имена двух секретов совпадают без учёта
регистра. Это правило также защищает существующий секрет в Swarm от замены
сертификатом с тем же именем и наоборот.

### Подключение к Nginx

Сертификат сервера, промежуточные сертификаты (если есть) и приватный ключ
хранятся в одном PEM-файле. Подключите секрет к сервису Nginx и укажите один путь
для обеих директив.

```nginx
ssl_certificate     /run/secrets/certs-production-web;
ssl_certificate_key /run/secrets/certs-production-web;
```

### Экспорт в nginx-proxy

[Swarm job](../examples/nginx-proxy/docker-compose.yaml) из образа cloud-secrets
экспортирует сертификаты в общий volume. Docker socket и доступ к Cloud.ru ей
не нужны. Подключайте к job только PEM-секреты с сертификатами.

```yaml
command: ["export-nginx-proxy"]
secrets:
  - certs-site
```

Для файлов `/run/secrets/certs-*` команда берёт DNS-имена из SAN серверного
сертификата. Например, один секрет с именами `example.org`, `*.example.org`
и `shop.example.net` даст две пары файлов.

- `example.org.crt` и `example.org.key` для домена и его поддоменов первого уровня.
- `shop.example.net.crt` и `shop.example.net.key` для магазина.

Для wildcard nginx-proxy ищет файлы по имени родительского домена.
Сам по себе `*.example.org` не покрывает `example.org`.

**Если для основного домена и wildcard выпущены разные сертификаты**, оба
претендуют на имя `example.org`. Job сообщит о конфликте до замены файлов.
Задайте основному сертификату отдельное имя и укажите `CERT_NAME=apex`
у приложения, которое обслуживает `example.org`.

```yaml
secrets:
  - source: certs-main
    target: apex
  - certs-wildcard
```

Любой `target` без префикса `certs-` задаёт имя пары напрямую. Это также
подходит для сертификатов без DNS SAN.

1. В примере замените `certs-site` именем вашего секрета. Задайте `CS_VERSION` и `PROXY_NODE`
   (имя ноды с nginx-proxy). Локальный volume доступен только на этой ноде.
2. Запустите стек с job и дождитесь её успешного завершения.
3. Подключите volume к nginx-proxy только для чтения. Для отдельного стека
   используйте следующий фрагмент.

```yaml
services:
  nginx-proxy:
    volumes:
      - certs:/etc/nginx/certs:ro

volumes:
  certs:
    external: true
    name: nginx-proxy-certs
```

При ротации cloud-secrets обновляет ссылки на секреты в job, и Swarm запускает
её снова. До замены файлов job проверяет все пары. Каждый файл заменяется
отдельно. Перезагрузите nginx после успешного завершения job.

Файлы с правами `0600` остаются в volume после завершения job. Если изменились
имена или список секретов, удалите устаревшие файлы вручную. Точное имя
хоста имеет приоритет перед wildcard.

### Ротация и переименование

Cloud-secrets выбирает последнюю включённую версию с действующим
сертификатом. При смене версии имя секрета сохраняется. Ротация может вызвать
два обновления сервиса.

Если после переименования изменилось имя секрета, обновите ссылку в манифесте
сервиса. Старый секрет больше не обновляется. При `CS_CLEANUP_ORPHANED=true`
cloud-secrets может удалить его, если он больше не используется.
