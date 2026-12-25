# Contributing

Thank you for your interest in contributing to **cloud-secrets**.

Contributions are welcome, including bug fixes, new secret providers, tests, documentation, and other improvements.

For significant architectural changes or changes to the provider contract or synchronization model, please open an issue before starting implementation.

## Development

### Requirements

- Go version specified in `go.mod`
- Docker and Swarm mode
- `golangci-lint` for linting

Clone the repository:

```bash
git clone https://github.com/swarm-deploy/cloud-secrets.git
cd cloud-secrets
```

Run the tests:

```bash
make test
```

Run the linter:

```bash
make lint
```

Build the Docker image:

```bash
make build
```

Run end-to-end tests:

```bash
make e2e
```

### Cloud.ru end-to-end tests

Use a test project with `scsm.admin` for Secret Manager and `ccm.admin` for Certificate Manager.
Set `CLOUDRU_PROJECT_ID` and point `CLOUDRU_IAM_CLIENT_ID` and `CLOUDRU_IAM_CLIENT_SECRET`
to credential files. The tests skip if any of these variables are missing.

```bash
go test -count=1 -v -run '^TestCloudRU' ./e2e
```

The tests create, rotate and delete a secret and a certificate in Cloud.ru.
Set `CS_E2E=1` on a Swarm manager to also check creation, unchanged sync and rotation in Docker.

### AWS end-to-end tests

Use a disposable single-node Swarm and a dedicated AWS test account in `eu-north-1`.
Configure the `cloud-secrets-e2e` shared profile with a test principal of the same name.
Set `AWS_SHARED_CREDENTIALS_FILE` to the credentials file and `CS_AWS_E2E_ACCOUNT_FILE`
to a file containing the expected account ID. Set `DOCKER_HOST` to the isolated manager
and `CS_AWS_E2E_SWARM_NODE` to its node ID. The test checks the account and Swarm identity
before writing. Set `CS_AWS_E2E_ARN_LEDGER` to a new private file outside the repository
for independent cleanup verification. The test also creates a private companion file
with the suffix `.names` for interrupted creates. In addition to the [sync and gRPC permissions](./docs/usage_aws.md#steps),
the test needs `secretsmanager:DescribeSecret`, `secretsmanager:TagResource`, `secretsmanager:PutSecretValue`,
`secretsmanager:UpdateSecretVersionStage`, `secretsmanager:DeleteSecret` and
`secretsmanager:RestoreSecret` under `cloud-secrets-e2e/*`. The test uses STS to
verify the account. Start with no managed secrets in Swarm because cleanup applies
to the entire cluster.

```bash
AWS_PROFILE=cloud-secrets-e2e CS_AWS_E2E=1 CS_AWS_E2E_ARN_LEDGER=/private/path/new-ledger go test -timeout=40m -count=1 -v -run '^TestAWSLive$' ./e2e
```

The test creates synthetic resources under a unique `cloud-secrets-e2e/<run-id>/` prefix
and irreversibly deletes them by their original ARNs. The normal CI run skips this test.

## Pull Requests

Please keep pull requests focused on a single logical change.

Before submitting a pull request:

- add tests for new behavior when applicable;
- add a regression test for bug fixes when practical;
- update documentation for user-facing changes;
- run `make test` and `make lint`;
- avoid unrelated refactoring.

The pull request description should explain what changed and why.

## Adding a Provider

Providers implement the contract defined in `internal/providers/contracts/provider.go`:

```go
type Provider interface {
	// Definition returns human-readable provider definition.
	Definition() ProviderDefinition
	// CreateSecret creates a new secret in the configured synchronization scope.
	CreateSecret(ctx context.Context, req CreateSecretRequest) (Secret, error)
	// ListSecrets returns metadata and per-secret loaders.
	ListSecrets(ctx context.Context) (map[string]Secret, error)
}

type Secret struct {
	// GetPayload loads this secret's value for the current synchronization.
	GetPayload func(ctx context.Context) ([]byte, error) `json:"-"`
	// VersionID is the latest external version identifier.
	VersionID string
	// Path is the provider path within the synchronization scope.
	Path string
	// FullPath is the full secret path in external storage.
	FullPath string
	// Description is the external description.
	Description string
	// Labels contains provider metadata for Docker.
	Labels map[string]string
	// WebURL points to the secret in the provider management UI and is populated only on creation.
	WebURL string
}

type ProviderDefinition struct {
	// Name identifies the provider.
	Name string
	// Links provides documentation and management links.
	Links Links
}
```

When adding a provider:

- add the implementation under `internal/providers/<provider>`;
- add and validate provider-specific configuration;
- register the provider in `internal/config/provider.go`;
- wire provider creation in `internal/providers/factory.go`;
- attach a loader to every listed secret and use the context passed to the loader;
- leave the loader nil on creation and defer value reads unless field discovery requires them;
- keep payloads within one listing and exclude them from logs and labels;
- provide a stable `VersionID` that changes when the external secret changes;
- never log secret payloads or credentials;
- add unit tests;
- add end-to-end tests when practical;
- document configuration and usage under `docs/`;
- add the provider to the supported providers list in `README.md`.

Provider-specific behavior should remain inside the provider implementation. The synchronizer should not need to understand provider-specific APIs or data models.

## Issues

When reporting a bug, please include enough information to reproduce the problem:

- cloud-secrets version
- provider
- configuration, environment variables
- expected behavior
- actual behavior
- relevant logs
- reproduction steps

Never include real tokens, passwords, secret payloads, SecretIDs, or other credentials in issues, pull requests, tests, or logs.

## Documentation

Documentation changes are welcome.

When introducing or changing user-facing configuration or behavior, update the corresponding documentation as part of the same pull request.

## License

By contributing to this project, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
