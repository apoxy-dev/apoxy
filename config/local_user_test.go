package config_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	k8srest "k8s.io/client-go/rest"

	"github.com/apoxy-dev/apoxy/config"
)

// TestDefaultAPIClientRemoteUser checks that only the direct local path sends
// X-Remote-User (local:<OS user>), and that no path sends X-Remote-Group.
func TestDefaultAPIClientRemoteUser(t *testing.T) {
	got := make(chan []string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g := r.Header.Values("X-Remote-Group"); len(g) > 0 {
			t.Errorf("X-Remote-Group %q, want none", g)
		}
		got <- r.Header.Values("X-Remote-User")
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	t.Setenv("APOXY_API_SERVER_HOST", u.Hostname())
	t.Setenv("APOXY_API_SERVER_PORT", u.Port())

	// The project of this config is on the same loopback server, so a
	// missing header comes from the path and not from the host.
	dir := t.TempDir()
	projectConfig := filepath.Join(dir, "project.yaml")
	id := uuid.New()
	require.NoError(t, os.WriteFile(projectConfig, []byte(fmt.Sprintf(`apiVersion: config.apoxy.dev/v1alpha1
kind: Config
currentProject: %[1]s
projects:
- id: %[1]s
  apiBaseURL: %[2]s
  apiBaseHost: localhost
  apiKey: test-key
`, id, srv.URL)), 0o600))

	osUser, err := user.Current()
	require.NoError(t, err)
	require.NotEmpty(t, osUser.Username)

	oldFile, oldLocal := config.ConfigFile, config.LocalMode
	t.Cleanup(func() { config.ConfigFile, config.LocalMode = oldFile, oldLocal })

	cases := []struct {
		name       string
		local      bool
		configFile string
		want       []string
	}{
		{name: "local mode with no config project", local: true, configFile: filepath.Join(dir, "none.yaml"), want: []string{"local:" + osUser.Username}},
		{name: "local mode with a config project", local: true, configFile: projectConfig},
		{name: "hosted mode", configFile: projectConfig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config.ConfigFile, config.LocalMode = tc.configFile, tc.local
			c, err := config.DefaultAPIClient()
			require.NoError(t, err)

			resp, err := c.SendRequest(http.MethodGet, "/apis", nil)
			require.NoError(t, err)
			resp.Body.Close()
			require.Equal(t, tc.want, <-got, "SendRequest")

			httpClient, err := k8srest.HTTPClientFor(c.RESTConfig)
			require.NoError(t, err)
			resp, err = httpClient.Get(c.RESTConfig.Host + "/apis")
			require.NoError(t, err)
			resp.Body.Close()
			require.Equal(t, tc.want, <-got, "API client")
		})
	}
}
