package e2e

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/swarm"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/dockertester"
)

func TestExportNginxProxy(t *testing.T) {
	if os.Getenv("CS_E2E") != "1" {
		t.Skip("set CS_E2E=1 to run Docker Swarm e2e tests")
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	docker := dockertester.MustNewTester(t)
	t.Cleanup(func() { require.NoError(t, docker.Close()) })
	name := "cs-nginx-" + uuid.NewString()[:12]
	data, _ := newCertificate(t, "*.example.org")
	id := createDockerSecret(t, ctx, docker, name, string(data.ServerCertificate)+string(data.PrivateKey))
	require.NoError(t, docker.Volume().CreateLocal(ctx, name))
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		require.NoError(t, docker.Volume().Delete(cleanup, name))
	})

	run := func(suffix string, container *swarm.ContainerSpec) {
		t.Helper()
		serviceID, err := docker.Service().Deploy(ctx, swarm.ServiceSpec{
			Annotations: swarm.Annotations{Name: name + suffix},
			Mode:        swarm.ServiceMode{ReplicatedJob: &swarm.ReplicatedJob{}},
			TaskTemplate: swarm.TaskSpec{
				ContainerSpec: container,
				Placement:     managerPlacement(),
				RestartPolicy: &swarm.RestartPolicy{Condition: swarm.RestartPolicyConditionNone},
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			require.NoError(t, docker.Service().DeleteAndWait(cleanup, serviceID))
		})
		require.NoError(t, docker.Service().WaitHealthy(ctx, serviceID))
	}

	volume := mount.Mount{Type: mount.TypeVolume, Source: name, Target: "/etc/nginx/certs"}
	run("-export", &swarm.ContainerSpec{
		Image: cloudSecretsImage, Args: []string{"export-nginx-proxy"},
		Mounts: []mount.Mount{volume},
		Secrets: []*swarm.SecretReference{
			dockertester.SecretRef("api.example.org", name, id),
			dockertester.SecretRef("www.example.org", name, id),
		},
	})

	volume.ReadOnly = true
	run("-verify", &swarm.ContainerSpec{
		Image: "alpine:3.20", Mounts: []mount.Mount{volume},
		Command: []string{"sh", "-ec", fmt.Sprintf(`cd /etc/nginx/certs
for host in api.example.org www.example.org; do
  echo "%x  $host.crt" | sha256sum -c -
  echo "%x  $host.key" | sha256sum -c -
done`, sha256.Sum256(data.ServerCertificate), sha256.Sum256(data.PrivateKey))},
	})
}
