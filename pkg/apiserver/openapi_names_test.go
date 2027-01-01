package apiserver

import (
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"
	"k8s.io/kube-openapi/pkg/util"
	"k8s.io/kube-openapi/pkg/validation/spec"

	apoxyopenapi "github.com/apoxy-dev/apoxy/api/generated"
	serverstart "github.com/apoxy-dev/apoxy/pkg/apiserver/server/start"
)

func TestOpenAPINameOfEachKind(t *testing.T) {
	namer := serverstart.NewDefinitionNamer(scheme)
	definitions := apoxyopenapi.GetOpenAPIDefinitions(func(string) spec.Ref { return spec.Ref{} })

	kinds := 0
	for gvk, goType := range scheme.AllKnownTypes() {
		if !strings.HasPrefix(goType.PkgPath(), "github.com/apoxy-dev/") {
			continue
		}
		kinds++
		t.Run(gvk.GroupVersion().String()+"/"+gvk.Kind, func(t *testing.T) {
			key := util.GetCanonicalTypeName(reflect.New(goType).Interface())
			require.Contains(t, definitions, key)

			name, extensions := namer.GetDefinitionName(key)
			require.Equal(t, util.ToRESTFriendlyName(goType.PkgPath()+"."+goType.Name()), name)
			require.Contains(t, extensions["x-kubernetes-group-version-kind"], any(map[string]any{
				"group": gvk.Group, "version": gvk.Version, "kind": gvk.Kind,
			}))
		})
	}
	require.NotZero(t, kinds)
}

func TestOpenAPIPropertyNames(t *testing.T) {
	definitions := apoxyopenapi.GetOpenAPIDefinitions(func(string) spec.Ref { return spec.Ref{} })
	for name, definition := range definitions {
		// A check for "github.com/apoxy-dev/" would skip MetricSeriesSet.
		// Its OpenAPI name starts with "com.github.apoxy-dev".
		if !strings.Contains(name, "apoxy-dev") {
			continue
		}
		for property := range definition.Schema.Properties {
			require.True(t, unicode.IsLower(rune(property[0])), "property %s of %s", property, name)
		}
	}
}
