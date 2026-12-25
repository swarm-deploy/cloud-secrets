package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	"go.uber.org/mock/gomock"
)

const (
	testVersion = "01234567890123456789012345678901"
	testName    = "production/postgres"
	testAccount = "123456789012"
	testRegion  = "eu-central-1"
)

func testEntry(name, tag string) types.SecretListEntry {
	entry := types.SecretListEntry{
		ARN:  sdk.String("arn:aws:secretsmanager:" + testRegion + ":" + testAccount + ":secret:" + name + "-abcdef"),
		Name: sdk.String(name), Description: sdk.String("description"),
		SecretVersionsToStages: map[string][]string{testVersion: {current}},
	}
	if tag != "" {
		entry.Tags = []types.Tag{{Key: sdk.String(extractTag), Value: sdk.String(tag)}}
	}
	return entry
}

func testGet(value string) *secretsmanager.GetSecretValueOutput {
	return &secretsmanager.GetSecretValueOutput{SecretString: sdk.String(value)}
}

func testProvider(t *testing.T) (*Provider, *MockClient) {
	t.Helper()
	ctrl := gomock.NewController(t)
	client := NewMockClient(ctrl)

	cfg := Config{Region: testRegion, SecretPrefix: "production/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}
	return newProviderWithClient(cfg, client), client
}

func TestCreateAndListPaths(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, prefix, path, full, docker string
		omit                             bool
		value                            []byte
	}{
		{"repeated prefix", "production/", "production/db", "production/production/db", "production_db", true, []byte("hello")},
		{"relative", "production/", "db/password", "production/db/password", "db_password", true, []byte("hello\n")},
		{"full", "production", "production/db", "production/db", "production_db", false, []byte{0xff, 0}},
		{"leading slash", "/production/", "/production/db", "/production/db", "production_db", false, []byte("hello")},
		{"omit root slash", "/", "db", "/db", "db", true, []byte("hello")},
		{"omit leading slash", "/production/", "db", "/production/db", "db", true, []byte("hello")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, client := testProvider(t)
			provider.cfg.SecretPrefix, provider.cfg.SecretOmitPrefix = tt.prefix, tt.omit
			provider.cfg.FolderDelimiter = secretname.FolderDelimiterUnderscore
			entry := testEntry(tt.full, "")
			input := &secretsmanager.CreateSecretInput{Name: entry.Name, Description: entry.Description}
			if tt.name == "full" {
				input.SecretBinary = tt.value
			} else {
				input.SecretString = sdk.String(string(tt.value))
			}
			client.EXPECT().CreateSecret(gomock.Any(), input).Return(&secretsmanager.CreateSecretOutput{}, nil)
			created, err := provider.CreateSecret(t.Context(), contracts.CreateSecretRequest{
				Path: tt.path, Description: *entry.Description, Value: tt.value,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.path, created.Path)
			assert.Nil(t, created.GetPayload)
			inputList := &secretsmanager.ListSecretsInput{Filters: []types.Filter{{
				Key: types.FilterNameStringTypeName, Values: []string{provider.cfg.prefix()},
			}}}
			// A successful Create can precede visibility in ListSecrets.
			client.EXPECT().ListSecrets(gomock.Any(), inputList, gomock.Any()).Return(&secretsmanager.ListSecretsOutput{}, nil)
			before, err := provider.ListSecrets(t.Context())
			require.NoError(t, err)
			require.Empty(t, before)

			client.EXPECT().ListSecrets(gomock.Any(), inputList, gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
				SecretList: []types.SecretListEntry{testEntry("production-other/db", ""), entry},
			}, nil)
			listCtx, cancel := context.WithCancel(t.Context())
			list, err := provider.ListSecrets(listCtx)
			cancel()
			require.NoError(t, err)
			require.Len(t, list, 1)
			secret := list[strings.TrimPrefix(tt.path, "/")]
			assert.Equal(t, strings.TrimPrefix(tt.path, "/"), secret.Path)
			assert.Equal(t, tt.full, secret.FullPath)
			assert.Equal(t, *entry.Description, secret.Description)
			assert.Equal(t, tt.docker, provider.cfg.dockerName(secret.Path))
			out := testGet(string(tt.value))
			if input.SecretBinary != nil {
				out.SecretString, out.SecretBinary = nil, tt.value
			}
			client.EXPECT().GetSecretValue(t.Context(), gomock.Any()).Return(out, nil)
			value, err := secret.GetPayload(t.Context())
			require.NoError(t, err)
			require.True(t, bytes.Equal(tt.value, value))
			assert.Equal(t, testVersion, secret.VersionID)
		})
	}
}

func TestInvalidCreate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		req  contracts.CreateSecretRequest
	}{
		{"key", contracts.CreateSecretRequest{Path: "db", Key: "key", Value: []byte("x")}},
		{"empty payload", contracts.CreateSecretRequest{Path: "db"}},
		{"payload too large", contracts.CreateSecretRequest{Path: "db", Value: make([]byte, maxValueLength+1)}},
		{"description", contracts.CreateSecretRequest{Path: "db", Description: strings.Repeat("x", maxDescriptionLength+1), Value: []byte("x")}},
		{"leading slash", contracts.CreateSecretRequest{Path: "/db", Value: []byte("x")}},
		{"traversal", contracts.CreateSecretRequest{Path: "../db", Value: []byte("x")}},
		{"invalid docker name", contracts.CreateSecretRequest{Path: "db@2", Value: []byte("x")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, _ := testProvider(t)
			_, err := p.CreateSecret(t.Context(), tt.req)
			require.ErrorIs(t, err, contracts.ErrInvalidCreateRequest)
		})
	}
}

func TestAWSCreateError(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ err, want error }{
		{&types.ResourceExistsException{}, contracts.ErrSecretAlreadyExists},
		{&types.InvalidRequestException{}, contracts.ErrCreateConflict},
		{&types.InvalidParameterException{}, contracts.ErrInvalidCreateRequest},
		{context.DeadlineExceeded, context.DeadlineExceeded},
	} {
		require.ErrorIs(t, createError(tt.err), tt.want)
	}
	cause := errors.New("request failed")
	require.ErrorIs(t, createError(cause), cause)
}

func TestInvalidAWSListing(t *testing.T) {
	t.Parallel()
	missingARN := testEntry(testName, "")
	missingARN.ARN = nil
	for _, tt := range []struct {
		name    string
		entries []types.SecretListEntry
		detail  string
	}{
		{"missing ARN", []types.SecretListEntry{missingARN}, "ARN"},
		{"duplicate", []types.SecretListEntry{testEntry(testName, ""), testEntry(testName, "")}, "duplicate"},
		{"field collides with ordinary", []types.SecretListEntry{testEntry(testName, "password"), testEntry(testName+"-password", "")}, `Docker secret "postgres-password"`},
		{"delimiter collision", []types.SecretListEntry{testEntry(testName+"/db", ""), testEntry(testName+"-db", "")}, `Docker secret "postgres-db"`},
		{"case collision", []types.SecretListEntry{testEntry(testName, ""), testEntry("production/Postgres", "")}, "Docker secret"},
		{"empty tag", []types.SecretListEntry{testEntry(testName, " ")}, "empty cloud-secrets.extract"},
		{"slash in field", []types.SecretListEntry{testEntry(testName, "a/b")}, "invalid or duplicate"},
		{"duplicate field", []types.SecretListEntry{testEntry(testName, "a a")}, "duplicate"},
		{"unsupported field", []types.SecretListEntry{testEntry(testName, "a@b")}, `Docker secret "postgres-a@b"`},
		{"trailing dash", []types.SecretListEntry{testEntry(testName, "a-")}, `Docker secret "postgres-a-"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, client := testProvider(t)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{SecretList: tt.entries}, nil)
			result, err := p.ListSecrets(t.Context())
			require.ErrorContains(t, err, tt.detail)
			assert.Nil(t, result)
			for _, entry := range tt.entries {
				assert.ErrorContains(t, err, sdk.ToString(entry.Name))
			}
		})
	}
}

func TestListSkipsUnsupportedNames(t *testing.T) {
	t.Parallel()
	p, client := testProvider(t)
	p.cfg.SecretPrefix, p.cfg.SecretOmitPrefix = "", false
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{
			testEntry("db", ""),
			testEntry("rds!db-1234", ""),
			testEntry("app@tenant", "@all"),
			testEntry("app@empty", " "),
			testEntry("app@invalid", "a/b"),
			testEntry("invalid//path", ""),
			testEntry("invalid-", ""),
			testEntry(strings.Repeat("x", secretname.MaxLength-1), "@all"),
			testEntry(strings.Repeat("x", secretname.MaxLength+1), ""),
			testEntry("redis", ""),
		},
	}, nil)
	secrets, err := p.ListSecrets(t.Context())
	require.NoError(t, err)
	require.Len(t, secrets, 2)
	assert.Contains(t, secrets, "db")
	assert.Contains(t, secrets, "redis")
}

func TestExtractedDockerNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ tag, name, prefix string }{
		{"_token .dockerconfigjson", testName, "postgres-"},
		{"@all", testName, "postgres-"},
		{"@all", testName + "-", "postgres--"},
	} {
		t.Run(tc.name+"/"+tc.tag, func(t *testing.T) {
			t.Parallel()
			p, client := testProvider(t)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
				SecretList: []types.SecretListEntry{testEntry(tc.name, tc.tag)},
			}, nil)
			client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(`{"_token":"first",".dockerconfigjson":"second"}`), nil)
			secrets, err := p.ListSecrets(t.Context())
			require.NoError(t, err)
			for key, want := range map[string]string{"_token": "first", ".dockerconfigjson": "second"} {
				name := tc.prefix + key
				require.Contains(t, secrets, name)
				got, err := secrets[name].GetPayload(t.Context())
				require.NoError(t, err)
				assert.Equal(t, want, string(got))
			}
		})
	}
}

func TestAllRejectsInvalidFields(t *testing.T) {
	t.Parallel()
	for _, value := range []string{`{"a/b":"synthetic"}`, `{"":"synthetic"}`, `{"a-":"synthetic"}`} {
		p, client := testProvider(t)
		client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
			SecretList: []types.SecretListEntry{testEntry(testName, "@all")},
		}, nil)
		client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(value), nil)
		list, err := p.ListSecrets(t.Context())
		require.ErrorContains(t, err, testName)
		assert.NotContains(t, err.Error(), "synthetic")
		assert.Nil(t, list)
	}
}

func TestAllReportsConflictingFields(t *testing.T) {
	t.Parallel()
	p, client := testProvider(t)
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{testEntry(testName, "@all")},
	}, nil)
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(`{"password":"first","Password":"second"}`), nil)
	list, err := p.ListSecrets(t.Context())
	require.ErrorContains(t, err, testName)
	assert.ErrorContains(t, err, `"password"`)
	assert.ErrorContains(t, err, `"Password"`)
	assert.ErrorContains(t, err, `Docker secret "postgres-password"`)
	assert.Nil(t, list)
}

func TestListSkipsSecretsWithoutCurrentVersion(t *testing.T) {
	t.Parallel()
	p, client := testProvider(t)
	empty := testEntry("production/empty", "")
	empty.SecretVersionsToStages = nil
	pending := testEntry("production/pending", "@all")
	pending.SecretVersionsToStages[testVersion] = []string{"AWSPENDING"}
	nested := testEntry("production/production/db", "")
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{empty, pending, nested},
	}, nil)
	list, err := p.ListSecrets(t.Context())
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, testVersion, list["production/db"].VersionID)
}

func TestGetRequiresPayload(t *testing.T) {
	t.Parallel()
	p, client := testProvider(t)
	entry := testEntry(testName, "")
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{entry},
	}, nil)
	client.EXPECT().GetSecretValue(gomock.Any(), &secretsmanager.GetSecretValueInput{
		SecretId: entry.ARN, VersionId: sdk.String(testVersion), VersionStage: sdk.String(current),
	}).Return(&secretsmanager.GetSecretValueOutput{}, nil)
	list, err := p.ListSecrets(t.Context())
	require.NoError(t, err)
	value, err := list["postgres"].GetPayload(t.Context())
	require.Error(t, err)
	assert.Nil(t, value)
	raw, err := json.Marshal(list)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "GetPayload")
	assert.NotContains(t, string(raw), *entry.ARN)
}
