# Using cloud-secrets with AWS Secrets Manager

By default, cloud-secrets copies each text or binary secret to Docker Swarm as a single secret.
For JSON secrets, use the `cloud-secrets.extract` tag to create a separate Docker Swarm secret for each selected key.

> [!TIP]
> Suppose the AWS secret `prod/orders` contains the keys `db-user` and `db-password`.
> With the prefix `prod/` omitted and the tag `cloud-secrets.extract` set to `@all`,
> cloud-secrets creates two secrets in Docker Swarm.
>
> * `orders-db-user`
> * `orders-db-password`

## Using cloud-secrets with an AWS credentials file

**Prerequisites**

* A Docker Swarm manager with access to AWS Secrets Manager.
* An AWS account where you can create a secret and manage IAM policies.
* An [AWS credentials file](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html) with a dedicated `[default]` profile for cloud-secrets.

This example synchronizes secrets under `prod/` in `eu-central-1`.

### Steps

<details>
  <summary>1. Create a secret in AWS Secrets Manager</summary>

1. In the AWS console, select the `eu-central-1` region and open Secrets Manager.
2. Choose **Store a new secret** and select **Other type of secret**.
3. Add two key/value pairs named `db-user` and `db-password`. Use test values.
4. Name the secret `prod/orders`.
5. Add a tag with the key `cloud-secrets.extract` and the value `@all`.
6. Leave automatic rotation disabled and store the secret.

</details>

<details>
  <summary>2. Create an IAM policy for cloud-secrets</summary>

In IAM, create a policy named `cloud-secrets`. Select the JSON editor and replace
`123456789012` with your AWS account ID.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "secretsmanager:ListSecrets",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": "arn:aws:secretsmanager:eu-central-1:123456789012:secret:prod/*"
    }
  ]
}
```

Attach the policy to the IAM user or role that cloud-secrets uses.

If you encrypt secrets with a customer-managed KMS key, grant `kms:Decrypt` on that key.
To [create secrets over gRPC](./integrations.md), also grant `secretsmanager:CreateSecret`
on the same secret ARNs.

</details>

<details>
  <summary>3. Create a Docker Swarm secret for the AWS credentials file</summary>

On a Swarm manager, run the following command from the directory containing the credentials file.

```sh
docker secret create cloud-secrets-aws-credentials ./credentials
```

</details>

<details>
  <summary>4. Copy docker-compose.yaml for the cloud-secrets stack</summary>

Replace `<version>` with a [cloud-secrets release](https://github.com/swarm-deploy/cloud-secrets/releases) that supports AWS Secrets Manager.

```yaml
version: '3.8'

services:
  cloud-secrets:
    image: swarmdeployorg/cloud-secrets:<version>
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
    environment:
      - CS_PROVIDER=aws
      - CS_REFRESH_INTERVAL=1m
      - CS_LOG_LEVEL=info
      - AWS_REGION=eu-central-1
      - AWS_SECRET_PREFIX=prod/
      - AWS_SECRET_OMIT_PREFIX=true
      - AWS_SHARED_CREDENTIALS_FILE=/run/secrets/cloud-secrets-aws-credentials
    secrets:
      - cloud-secrets-aws-credentials
    deploy:
      labels:
        - prometheus.port=8000
      placement:
        constraints:
          - node.role == manager

secrets:
  cloud-secrets-aws-credentials:
    external: true
```

</details>

<details>
  <summary>5. Deploy the stack</summary>

```sh
docker stack deploy -c docker-compose.yaml cloud-secrets --detach=false
```

</details>

<details>
  <summary>6. Check the secrets in Docker Swarm</summary>

The stack checks AWS once a minute. After the first sync, run the following command.

```sh
docker secret ls --format '{{.Name}}' --filter name=orders-
```

You should see both secrets.

```text
orders-db-user
orders-db-password
```

[AWS can take up to five minutes to list recent changes](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html).
If the secrets are missing, wait for the next sync.

</details>

## Using cloud-secrets with an EC2 instance role

Attach the policy from step 2 to the instance role of each eligible Swarm manager.
Make sure the container can reach the EC2 instance metadata service.

Skip step 3. In step 4, remove `AWS_SHARED_CREDENTIALS_FILE` and both `secrets` sections.
Deploy and check the stack as described above.

## Selecting JSON keys

Set the `cloud-secrets.extract` tag on `prod/orders` to choose which top-level keys to synchronize.

| Tag value | Docker Swarm secrets |
| --- | --- |
| No tag | `orders` containing the entire JSON document |
| `db-password` | `orders-db-password` |
| `db-user db-password` | `orders-db-user`, `orders-db-password` |
| `@all` | One secret per top-level key |

Cloud-secrets checks the complete Docker name. For example, the key `_token` in
`prod/orders` becomes `orders-_token`. Selected keys cannot be empty or contain `/`.

## Secret names and rotation

`AWS_SECRET_PREFIX=prod/` includes subfolders. With `AWS_SECRET_OMIT_PREFIX=true`,
`prod/orders/db` becomes `orders-db`. Set it to `false` to keep the prefix as `prod-orders-db`.
To synchronize the entire region, omit both variables.

A leading slash matters in AWS. Cloud-secrets drops it from Docker names and replaces
folder separators with `-`. Set `CS_SECRET_NAME_FOLDER_DELIMITER=_` to use underscores.

If an AWS name cannot be used in Swarm, cloud-secrets logs a warning and skips that
secret. For example, a secret named `rds!db-1234` will not block other secrets in the
region. If two secrets map to the same Docker name, sync stops and reports both sources.

Cloud-secrets tracks the version labeled `AWSCURRENT` and updates services that use a
rotated secret. If you supply a `ClientRequestToken` when recreating a secret under
the same name, use a new token.

> [!IMPORTANT]
> Cleanup is disabled by default. With `CS_CLEANUP_ORPHANED=true`, cloud-secrets removes
> unused managed secrets missing from the current sync. This includes skipped secrets,
> secrets without `AWSCURRENT`, secrets scheduled for deletion, and keys removed from the extraction tag.
> Changing the AWS account, region or prefix can also put secrets outside the sync scope.
