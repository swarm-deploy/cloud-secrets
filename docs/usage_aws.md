# AWS Secrets Manager

This example syncs secrets under `production/` in `eu-central-1`. If you already
have a secret named `production/postgres`, it will appear in Swarm as `postgres`.

## IAM permissions

Replace the account ID and region in this policy. Attach it to the IAM role or user
that cloud-secrets runs as.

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
      "Resource": "arn:aws:secretsmanager:eu-central-1:123456789012:secret:production/*"
    }
  ]
}
```

For a customer-managed KMS key, grant `kms:Decrypt` on that key.
To [create secrets over gRPC](./integrations.md), also grant
`secretsmanager:CreateSecret` and `secretsmanager:DescribeSecret` on the same secret ARNs.

## Deployment

On a Swarm manager, store a dedicated [AWS credentials file](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html)
with a `[default]` profile as a Docker secret.

```sh
docker secret create aws-credentials ./credentials
```

Save this as `docker-compose.yaml` and replace `<version>` with a
[cloud-secrets release](https://github.com/swarm-deploy/cloud-secrets/releases).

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
    secrets:
      - aws-credentials
    deploy:
      placement:
        constraints:
          - node.role == manager

secrets:
  aws-credentials:
    external: true
```

On EC2, you can use the instance role if the container can reach the instance
metadata service. Skip the credentials file and remove `AWS_SHARED_CREDENTIALS_FILE`
and both `secrets` sections.

```sh
docker stack deploy -c docker-compose.yaml cloud-secrets --detach=false
docker secret ls
```

## Secret names

`AWS_SECRET_PREFIX=production/` includes subfolders and excludes names such as
`production-old/postgres`. With no prefix, cloud-secrets lists the whole region.
Leave `AWS_SECRET_OMIT_PREFIX` unset in that case.

| AWS name | Prefix | Omit prefix | Swarm name |
| --- | --- | --- | --- |
| `production/db/password` | `production/` | `true` | `db-password` |
| `production/db/password` | `production/` | `false` | `production-db-password` |
| `/production/db/password` | `/production/` | `false` | `production-db-password` |

A leading slash matters in AWS. Swarm names drop it and use `-` between folders.
Set `CS_SECRET_NAME_FOLDER_DELIMITER=_` to use underscores. If two names collide,
sync stops before writing to Swarm.

## Extracting JSON fields

Suppose `production/postgres` contains `{"username":"app","password":"example","port":5432}`.
Set the `cloud-secrets.extract` tag on the AWS secret to choose which fields to mount.

| Tag value | Swarm secrets with the example configuration |
| --- | --- |
| No tag | `postgres` containing the entire JSON document |
| `password` | `postgres-password` |
| `username password` | `postgres-username`, `postgres-password` |
| `@all` | `postgres-username`, `postgres-password`, `postgres-port` |

Only top-level fields are extracted. Strings lose their JSON quotes.
Without the tag, cloud-secrets copies the original text or binary value.

## Rotation and cleanup

By default, cloud-secrets checks `AWSCURRENT` every five minutes and updates services
that use a rotated secret. If you supply your own `ClientRequestToken`, use a fresh
token when recreating a secret under the same name.

Cleanup is off by default. With `CS_CLEANUP_ORPHANED=true`, a sync removes unused
managed secrets missing from the current listing. This includes fields removed from
the tag and secrets scheduled for deletion in AWS. Restoring a secret in AWS lets
the next sync recreate it once it is visible.

[Amazon may take up to five minutes to list recent changes](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html).
Disable cleanup before changing the account, region or prefix if you want to keep
unused secrets from the previous configuration.
