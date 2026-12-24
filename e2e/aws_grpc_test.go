package e2e

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/google/uuid"
	dock "github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/api"
	"github.com/swarm-deploy/cloud-secrets/internal/application/cs"
	projectconfig "github.com/swarm-deploy/cloud-secrets/internal/config"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	provideraws "github.com/swarm-deploy/cloud-secrets/internal/providers/aws"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	grpcapi "github.com/swarm-deploy/cloud-secrets/pkg/grpc-api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func awsGRPCCreate(t *testing.T, ctx context.Context, client *secretsmanager.Client, docker *dock.Client, account, region, scope string) {
	t.Helper()
	logical := "aws-e2e-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	name := scope + logical
	cfg := projectconfig.Config{AWS: &provideraws.Config{Region: region, SecretPrefix: scope, SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}}
	cfg.CloudSecrets.Provider = projectconfig.ProviderNameAWS
	cfg.CloudSecrets.SecretNameFolderDelimiter = secretname.FolderDelimiterDash
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_grpc_e2e"})
	app, err := cs.NewApplication(ctx, cfg, group)
	require.NoError(t, err)
	server := grpc.NewServer()
	svc := api.NewService("e2e", app.Provider(), app)
	grpcapi.RegisterSecretsServer(server, svc)
	grpcapi.RegisterControllerServer(server, svc)
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	conn, err := grpc.NewClient("passthrough:///aws-e2e", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	secrets := grpcapi.NewSecretsClient(conn)
	controller := grpcapi.NewControllerClient(conn)
	value := []byte("synthetic-grpc-value")
	response, err := secrets.Create(ctx, &grpcapi.CreateSecretRequest{Path: logical, Value: value, Description: "e2e"})
	if err != nil {
		t.Fatal("gRPC Create failed")
	}
	// Resolve only the unique name created above; cleanup is registered immediately.
	var arn string
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		described, describeErr := client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(name)})
		if describeErr == nil {
			arn = sdkaws.ToString(described.ARN)
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("created resource ARN could not be resolved")
		case <-time.After(time.Second):
		}
	}
	if arn == "" {
		t.Fatalf("created test resource %s ARN could not be resolved", name)
	}
	t.Cleanup(func() { cleanupAWSSecret(t, client, arn, account, region, name) })
	recordAWSARN(t, arn)
	require.True(t, awsOwnedARN(arn, account, region, name), "created resource identity mismatch")
	require.Equal(t, logical, response.GetPath())
	var ids []string
	t.Cleanup(func() { cleanupAWSScope(t, docker, name, logical, ids) })
	_, firstErr := controller.Sync(ctx, &grpcapi.SyncRequest{})
	t.Logf("first gRPC Sync status: %s", status.Code(firstErr))
	deadline = time.Now().Add(6 * time.Minute)
	for {
		listed, listErr := docker.SecretList(ctx, dock.SecretListOptions{})
		if listErr == nil {
			for _, item := range listed.Items {
				if item.Spec.Name == logical && item.Spec.Labels["external_path"] == name {
					ids = []string{item.ID}
				}
			}
		}
		require.NoError(t, listErr)
		if len(ids) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gRPC Sync did not converge")
		}
		select {
		case <-ctx.Done():
			t.Fatal("gRPC Sync timed out")
		case <-time.After(2 * time.Second):
		}
		_, _ = controller.Sync(ctx, &grpcapi.SyncRequest{})
	}
	_, _ = awsCheckService(t, ctx, docker, logical, ids[0], value)
	_, err = secrets.Create(ctx, &grpcapi.CreateSecretRequest{Path: logical, Value: []byte("synthetic-overwrite")})
	require.Equal(t, codes.AlreadyExists, status.Code(err), "duplicate Create must not overwrite")
	current, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: sdkaws.String(arn), VersionStage: sdkaws.String("AWSCURRENT")})
	if err != nil {
		t.Fatal("could not verify duplicate Create")
	}
	if sdkaws.ToString(current.SecretString) != string(value) {
		t.Fatal("duplicate Create changed value")
	}
}
