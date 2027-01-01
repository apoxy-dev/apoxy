package builder

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"

	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/conversion"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/registry/generic"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"
	registryrest "k8s.io/apiserver/pkg/registry/rest"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/apiserver/pkg/storage/names"
	openapicommon "k8s.io/kube-openapi/pkg/common"

	builderresource "github.com/apoxy-dev/apoxy/api/resource"
	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
	serverapiserver "github.com/apoxy-dev/apoxy/pkg/apiserver/server/apiserver"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/server/start"
)

type ServerOptions = start.ServerOptions
type StoreFn func(*runtime.Scheme, *genericregistry.Store, *generic.StoreOptions)

// Server builds an API server without going through apiserver-runtime's
// sample-apiserver command wiring.
type Server struct {
	apiScheme     *runtime.Scheme
	openapiScheme *runtime.Scheme

	apiSchemeBuilder     runtime.SchemeBuilder
	openapiSchemeBuilder runtime.SchemeBuilder

	codecs serializer.CodecFactory

	optionsFns []func(*ServerOptions) *ServerOptions
	configFns  []start.RecommendedConfigFn

	storageProviders map[schema.GroupResource]*singletonProvider
	apis             map[schema.GroupVersionResource]serverapiserver.StorageProvider

	registeredGroupVersions map[schema.GroupVersion]struct{}
	orderedGroupVersions    []schema.GroupVersion

	// trackGeneration enables CRD-style metadata.generation tracking
	// in the default strategy: PrepareForCreate sets generation=1, and
	// PrepareForUpdate bumps it when the object's Spec changed (compared
	// via apiequality.Semantic.DeepEqual). Off by default for backward
	// compatibility with consumers that registered resources before this
	// behavior was added.
	trackGeneration bool

	// generationTracked opts individual resources into the same behavior
	// without turning it on server-wide. Enabling generation changes what
	// every generation-reading predicate and observedGeneration comparison
	// sees, so it is audited and adopted one resource at a time.
	generationTracked map[schema.GroupVersionResource]struct{}
}

func NewServerBuilder() *Server {
	apiScheme := serverapiserver.NewScheme()
	openapiScheme := serverapiserver.NewScheme()

	return &Server{
		apiScheme:               apiScheme,
		openapiScheme:           openapiScheme,
		codecs:                  serializer.NewCodecFactory(apiScheme),
		storageProviders:        make(map[schema.GroupResource]*singletonProvider),
		apis:                    make(map[schema.GroupVersionResource]serverapiserver.StorageProvider),
		registeredGroupVersions: make(map[schema.GroupVersion]struct{}),
	}
}

func (s *Server) WithAdditionalSchemeInstallers(fns ...func(*runtime.Scheme) error) *Server {
	s.apiSchemeBuilder.Register(fns...)
	return s
}

func (s *Server) WithOptionsFns(fns ...func(*ServerOptions) *ServerOptions) *Server {
	s.optionsFns = append(s.optionsFns, fns...)
	return s
}

func (s *Server) WithConfigFns(fns ...func(*genericapiserver.RecommendedConfig) *genericapiserver.RecommendedConfig) *Server {
	for _, fn := range fns {
		s.configFns = append(s.configFns, start.RecommendedConfigFn(fn))
	}
	return s
}

func (s *Server) WithOpenAPIDefinitions(name, version string, defs openapicommon.GetOpenAPIDefinitions) *Server {
	s.configFns = append(s.configFns, start.SetOpenAPIDefinitionFn(s.openapiScheme, name, version, defs))
	return s
}

func (s *Server) DisableAuthorization() *Server {
	return s.WithOptionsFns(func(o *ServerOptions) *ServerOptions {
		o.RecommendedOptions.Authorization = nil
		return o
	})
}

func (s *Server) WithoutEtcd() *Server {
	return s.WithOptionsFns(func(o *ServerOptions) *ServerOptions {
		o.RecommendedOptions.Etcd = nil
		return o
	})
}

// WithGenerationTracking enables CRD-style metadata.generation handling
// on every resource subsequently registered with WithResourceAndStorage:
// PrepareForCreate sets generation=1, and PrepareForUpdate bumps it
// when the object's Spec field has changed (compared via
// apiequality.Semantic.DeepEqual). Off by default — opt-in so existing
// consumers (apoxy-cloud's project apiserver, etc.) keep their current
// behavior until they're independently audited for the change.
//
// Resources without a Spec field are unaffected (no field to compare,
// no generation bump). Per-type PrepareForUpdater hooks continue to
// fire after the generation bump.
func (s *Server) WithGenerationTracking() *Server {
	s.trackGeneration = true
	return s
}

// WithGenerationTrackingFor enables the same handling as
// WithGenerationTracking for just the named resources. Order-independent:
// the set is consulted when each resource is registered, so this may be
// called before or after WithResourceAndStorage.
//
// Prefer this over the server-wide switch. Turning generation on changes
// behavior for every consumer of a resource at once — predicates keyed on
// generation start firing where they were previously inert, and
// status.observedGeneration comparisons stop being vacuously true — so it
// wants a per-resource audit rather than a flag day.
func (s *Server) WithGenerationTrackingFor(objs ...builderresource.Object) *Server {
	if s.generationTracked == nil {
		s.generationTracked = make(map[schema.GroupVersionResource]struct{}, len(objs))
	}
	for _, obj := range objs {
		s.generationTracked[obj.GetGroupVersionResource()] = struct{}{}
	}
	return s
}

// tracksGeneration reports whether obj should get generation handling,
// from either the server-wide switch or the per-resource opt-in.
func (s *Server) tracksGeneration(obj builderresource.Object) bool {
	if s.trackGeneration {
		return true
	}
	_, ok := s.generationTracked[obj.GetGroupVersionResource()]
	return ok
}

func (s *Server) WithResourceAndStorage(obj builderresource.Object, fn StoreFn) *Server {
	s.apiSchemeBuilder.Register(builderresource.AddToScheme(obj))
	s.openapiSchemeBuilder.Register(func(scheme *runtime.Scheme) error {
		scheme.AddKnownTypes(obj.GetGroupVersionResource().GroupVersion(), obj.New(), obj.NewList())
		return nil
	})

	sp := newStorageProvider(obj, fn, s.tracksGeneration(obj))
	s.forGroupVersionResource(obj.GetGroupVersionResource(), sp)
	s.withStatusSubresource(obj, sp)
	return s
}

// WithResourceAndStorageProvider registers a kind in the scheme and mounts an
// arbitrary StorageProvider at its GVR — like WithResourceAndStorage, but the
// caller supplies the finished provider instead of a StoreFn, and the status
// subresource is NOT wired (providers that shape responses, e.g. redaction,
// would otherwise be bypassed by the status route's raw parent reads).
// Compose the provider from StandardStorageProvider to reuse the default
// genericregistry.Store construction.
func (s *Server) WithResourceAndStorageProvider(obj builderresource.Object, sp serverapiserver.StorageProvider) *Server {
	s.apiSchemeBuilder.Register(builderresource.AddToScheme(obj))
	s.openapiSchemeBuilder.Register(func(scheme *runtime.Scheme) error {
		scheme.AddKnownTypes(obj.GetGroupVersionResource().GroupVersion(), obj.New(), obj.NewList())
		return nil
	})
	s.forGroupVersionResource(obj.GetGroupVersionResource(), sp)
	return s
}

// StandardStorageProvider returns the same kine/etcd-backed
// genericregistry.Store provider that WithResourceAndStorage would install,
// for callers that need to wrap or share it (e.g. a main resource plus a
// custom subresource over one logical store).
func StandardStorageProvider(obj builderresource.Object, fn StoreFn, trackGeneration bool) serverapiserver.StorageProvider {
	return newStorageProvider(obj, fn, trackGeneration)
}

// WithSchemeKinds registers additional kinds in both the API and OpenAPI
// schemes — needed for custom subresource payload kinds (a WithStorage
// subresource whose storage News a type no resource.Object registers).
func (s *Server) WithSchemeKinds(gv schema.GroupVersion, objs ...runtime.Object) *Server {
	install := func(scheme *runtime.Scheme) error {
		scheme.AddKnownTypes(gv, objs...)
		return nil
	}
	s.apiSchemeBuilder.Register(install)
	s.openapiSchemeBuilder.Register(install)
	return s
}

// WithStorage registers a StorageProvider at an arbitrary GVR. If the
// Resource contains "/", it is mounted as a subresource; otherwise as
// a top-level resource. The returned rest.Storage's implemented rest.*
// interfaces drive method routing (GET/LIST/WATCH/POST/...); methods
// not implemented yield 405 from the generic apiserver handler.
//
// Unlike WithResourceAndStorage, this does NOT register the kind in
// the API scheme. Callers wire the scheme themselves via
// WithAdditionalSchemeInstallers; intentional for cases where one Go
// type is mounted at multiple GVRs (e.g. a top-level resource shared
// with per-parent subresources) and the scheme registration should
// not be duplicated.
func (s *Server) WithStorage(gvr schema.GroupVersionResource, sp serverapiserver.StorageProvider) *Server {
	if strings.Contains(gvr.Resource, "/") {
		s.forGroupVersionSubresource(gvr, sp)
	} else {
		s.forGroupVersionResource(gvr, sp)
	}
	return s
}

func (s *Server) Build() (*start.ApoxyServerOptions, error) {
	codec, err := s.buildCodec()
	if err != nil {
		return nil, err
	}

	opts := start.NewServerOptions(codec)
	for _, fn := range s.optionsFns {
		opts = fn(opts)
	}

	return start.NewApoxyServerOptions(
		s.apiScheme,
		s.codecs,
		codec,
		s.configFns,
		s.apis,
		opts,
	), nil
}

func (s *Server) buildCodec() (runtime.Codec, error) {
	registerGroupVersions := func(scheme *runtime.Scheme) error {
		versionsByGroup := make(map[string][]schema.GroupVersion)
		for _, gv := range s.orderedGroupVersions {
			versionsByGroup[gv.Group] = append(versionsByGroup[gv.Group], gv)
		}
		for _, versions := range versionsByGroup {
			if err := scheme.SetVersionPriority(versions...); err != nil {
				return err
			}
		}
		for _, gv := range s.orderedGroupVersions {
			metav1.AddToGroupVersion(scheme, gv)
		}
		return nil
	}

	s.apiSchemeBuilder.Register(registerGroupVersions)
	if err := s.apiSchemeBuilder.AddToScheme(s.apiScheme); err != nil {
		return nil, err
	}
	s.openapiSchemeBuilder.Register(registerGroupVersions)
	if err := s.openapiSchemeBuilder.AddToScheme(s.openapiScheme); err != nil {
		return nil, err
	}

	if len(s.orderedGroupVersions) == 0 {
		return nil, fmt.Errorf("no group versions registered")
	}

	// The scheme only resolves list conversions for exact type pairs; conversion-gen
	// would otherwise emit them per-type. Register them reflectively here so a
	// non-storage list (e.g. v1alpha.BackendList requested while v1alpha2 is
	// storage) round-trips through the singular converters.
	if err := registerListConversions(s.apiScheme); err != nil {
		return nil, fmt.Errorf("registering list conversions: %w", err)
	}

	return s.codecs.LegacyCodec(s.orderedGroupVersions...), nil
}

func registerListConversions(s *runtime.Scheme) error {
	listsByGroupKind := map[schema.GroupKind][]reflect.Type{}
	for gvk, t := range s.AllKnownTypes() {
		if gvk.Version == runtime.APIVersionInternal {
			continue
		}
		f, ok := t.FieldByName("Items")
		if !ok || f.Type.Kind() != reflect.Slice {
			continue
		}
		gk := schema.GroupKind{Group: gvk.Group, Kind: strings.TrimSuffix(gvk.Kind, "List")}
		listsByGroupKind[gk] = append(listsByGroupKind[gk], t)
	}

	for _, listTypes := range listsByGroupKind {
		for _, from := range listTypes {
			for _, to := range listTypes {
				if from == to {
					continue
				}
				fn, err := listConverter(from, to)
				if err != nil {
					return err
				}
				if err := s.AddConversionFunc(reflect.New(from).Interface(), reflect.New(to).Interface(), fn); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func listConverter(srcType, dstType reflect.Type) (conversion.ConversionFunc, error) {
	srcItems, err := requireField(srcType, "Items")
	if err != nil {
		return nil, err
	}
	dstItems, err := requireField(dstType, "Items")
	if err != nil {
		return nil, err
	}
	srcMeta, err := requireField(srcType, "ListMeta")
	if err != nil {
		return nil, err
	}
	dstMeta, err := requireField(dstType, "ListMeta")
	if err != nil {
		return nil, err
	}

	return func(srcObj, dstObj interface{}, scope conversion.Scope) error {
		srcVal := reflect.ValueOf(srcObj).Elem()
		dstVal := reflect.ValueOf(dstObj).Elem()
		dstVal.FieldByIndex(dstMeta.Index).Set(srcVal.FieldByIndex(srcMeta.Index))

		srcSlice := srcVal.FieldByIndex(srcItems.Index)
		n := srcSlice.Len()
		dstSlice := reflect.MakeSlice(dstItems.Type, n, n)
		for i := 0; i < n; i++ {
			if err := scope.Convert(srcSlice.Index(i).Addr().Interface(), dstSlice.Index(i).Addr().Interface()); err != nil {
				return fmt.Errorf("converting item %d: %w", i, err)
			}
		}
		dstVal.FieldByIndex(dstItems.Index).Set(dstSlice)
		return nil
	}, nil
}

func requireField(t reflect.Type, name string) (reflect.StructField, error) {
	f, ok := t.FieldByName(name)
	if !ok {
		return reflect.StructField{}, fmt.Errorf("%s missing %s field", t.Name(), name)
	}
	return f, nil
}

func (s *Server) withGroupVersions(versions ...schema.GroupVersion) {
	for _, gv := range versions {
		if _, ok := s.registeredGroupVersions[gv]; ok {
			continue
		}
		s.registeredGroupVersions[gv] = struct{}{}
		s.orderedGroupVersions = append(s.orderedGroupVersions, gv)
	}
}

func (s *Server) forGroupVersionResource(gvr schema.GroupVersionResource, sp serverapiserver.StorageProvider) {
	s.withGroupVersions(gvr.GroupVersion())

	if _, found := s.storageProviders[gvr.GroupResource()]; !found {
		s.storageProviders[gvr.GroupResource()] = &singletonProvider{provider: sp}
	}
	s.apis[gvr] = s.storageProviders[gvr.GroupResource()].Get
}

func (s *Server) forGroupVersionSubresource(gvr schema.GroupVersionResource, sp serverapiserver.StorageProvider) {
	if !strings.Contains(gvr.Resource, "/") {
		panic(fmt.Sprintf("expected subresource gvr, got %s", gvr))
	}
	s.withGroupVersions(gvr.GroupVersion())
	s.apis[gvr] = sp
}

func (s *Server) withStatusSubresource(obj builderresource.Object, parent serverapiserver.StorageProvider) {
	if _, ok := obj.(builderresource.ObjectWithStatusSubResource); !ok {
		return
	}

	parentGVR := obj.GetGroupVersionResource()
	statusGVR := parentGVR.GroupVersion().WithResource(parentGVR.Resource + "/status")
	s.forGroupVersionSubresource(statusGVR, (&statusSubresourceProvider{parent: parent}).Get)
}

type singletonProvider struct {
	once     sync.Once
	provider serverapiserver.StorageProvider
	storage  registryrest.Storage
	err      error
}

func (s *singletonProvider) Get(scheme *runtime.Scheme, optsGetter generic.RESTOptionsGetter) (registryrest.Storage, error) {
	s.once.Do(func() {
		s.storage, s.err = s.provider(scheme, optsGetter)
	})
	return s.storage, s.err
}

type statusSubresourceProvider struct {
	parent serverapiserver.StorageProvider
}

func (s *statusSubresourceProvider) Get(scheme *runtime.Scheme, optsGetter generic.RESTOptionsGetter) (registryrest.Storage, error) {
	parentStorage, err := s.parent(scheme, optsGetter)
	if err != nil {
		return nil, err
	}

	stdParentStorage, ok := parentStorage.(registryrest.StandardStorage)
	if !ok {
		return nil, fmt.Errorf("parent storage for status subresource must implement rest.StandardStorage: %T", parentStorage)
	}

	parentStore, ok := stdParentStorage.(*genericregistry.Store)
	if !ok {
		return nil, fmt.Errorf("status subresource parent must be *registry.Store: %T", stdParentStorage)
	}

	statusStore := *parentStore
	statusStore.UpdateStrategy = &statusSubresourceStrategy{RESTUpdateStrategy: parentStore.UpdateStrategy}

	return &statusSubresourceStorage{store: &statusStore}, nil
}

type statusSubresourceStorage struct {
	store *genericregistry.Store
}

func (s *statusSubresourceStorage) New() runtime.Object {
	return s.store.New()
}

func (s *statusSubresourceStorage) Destroy() {
	s.store.Destroy()
}

func (s *statusSubresourceStorage) Get(ctx context.Context, name string, options *metav1.GetOptions) (runtime.Object, error) {
	return s.store.Get(ctx, name, options)
}

func (s *statusSubresourceStorage) Update(
	ctx context.Context,
	name string,
	objInfo registryrest.UpdatedObjectInfo,
	createValidation registryrest.ValidateObjectFunc,
	updateValidation registryrest.ValidateObjectUpdateFunc,
	forceAllowCreate bool,
	options *metav1.UpdateOptions,
) (runtime.Object, bool, error) {
	return s.store.Update(ctx, name, objInfo, createValidation, updateValidation, forceAllowCreate, options)
}

type statusSubresourceStrategy struct {
	registryrest.RESTUpdateStrategy
}

func (s *statusSubresourceStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	statusObj := obj.(builderresource.ObjectWithStatusSubResource)
	statusOld := old.(builderresource.ObjectWithStatusSubResource)

	statusObj.GetStatus().CopyTo(statusOld)
	if err := builderresource.DeepCopy(statusOld, statusObj); err != nil {
		utilruntime.HandleError(err)
	}
}

func newStorageProvider(obj builderresource.Object, fn StoreFn, trackGeneration bool) serverapiserver.StorageProvider {
	return func(scheme *runtime.Scheme, optsGetter generic.RESTOptionsGetter) (registryrest.Storage, error) {
		gvr := obj.GetGroupVersionResource()
		strategy := &defaultStrategy{
			Object:          obj,
			ObjectTyper:     scheme,
			TableConvertor:  registryrest.NewDefaultTableConvertor(gvr.GroupResource()),
			trackGeneration: trackGeneration,
		}

		singular := gvr.GroupResource()
		if sn, ok := obj.(registryrest.SingularNameProvider); ok {
			if name := sn.GetSingularName(); name != "" {
				singular.Resource = name
			}
		}

		store := &genericregistry.Store{
			NewFunc:                   obj.New,
			NewListFunc:               obj.NewList,
			DefaultQualifiedResource:  gvr.GroupResource(),
			SingularQualifiedResource: singular,
			TableConvertor:            strategy,
			CreateStrategy:            strategy,
			UpdateStrategy:            strategy,
			DeleteStrategy:            strategy,
			StorageVersioner:          gvr.GroupVersion(),
		}

		options := &generic.StoreOptions{RESTOptions: optsGetter}
		if fn != nil {
			fn(scheme, store, options)
		}

		if err := store.CompleteWithOptions(options); err != nil {
			return nil, err
		}

		return store, nil
	}
}

type defaultStrategy struct {
	Object runtime.Object
	runtime.ObjectTyper
	TableConvertor registryrest.TableConvertor
	// trackGeneration mirrors the Server-level flag. When true,
	// PrepareForCreate seeds metadata.generation=1 and PrepareForUpdate
	// bumps it on Spec changes — matching upstream CRD strategy
	// (k8s.io/apiextensions-apiserver/pkg/registry/customresource).
	trackGeneration bool
	// namespaceScoped, when non-nil, forces the scope of the resource
	// instead of deriving it from Object. The external-type path
	// (newExternalStorageProvider, used by WithEvents) sets it because its
	// resource has no builderresource.Object to consult (Object is nil there).
	namespaceScoped *bool
}

func (d defaultStrategy) GenerateName(base string) string {
	if d.Object == nil {
		return names.SimpleNameGenerator.GenerateName(base)
	}
	if n, ok := d.Object.(names.NameGenerator); ok {
		return n.GenerateName(base)
	}
	return names.SimpleNameGenerator.GenerateName(base)
}

func (d defaultStrategy) NamespaceScoped() bool {
	if d.namespaceScoped != nil {
		return *d.namespaceScoped
	}
	if d.Object == nil {
		return true
	}
	if n, ok := d.Object.(registryrest.Scoper); ok {
		return n.NamespaceScoped()
	}
	return true
}

func (d defaultStrategy) PrepareForCreate(ctx context.Context, obj runtime.Object) {
	if d.trackGeneration {
		if accessor, err := meta.Accessor(obj); err == nil {
			accessor.SetGeneration(1)
		}
	}
	if v, ok := obj.(resourcestrategy.PrepareForCreater); ok {
		v.PrepareForCreate(ctx)
	}
}

func (d defaultStrategy) PrepareForUpdate(ctx context.Context, obj, old runtime.Object) {
	if v, ok := obj.(builderresource.ObjectWithStatusSubResource); ok {
		old.(builderresource.ObjectWithStatusSubResource).GetStatus().CopyTo(v)
	}
	if d.trackGeneration {
		// Compare Spec only — status writes go through statusSubresourceStrategy
		// (a separate path) so they don't reach this strategy. Metadata
		// changes (labels, annotations, finalizers, owner refs) intentionally
		// don't bump generation; matches upstream CRD strategy semantics.
		if specChanged(obj, old) {
			if newAcc, err := meta.Accessor(obj); err == nil {
				if oldAcc, oerr := meta.Accessor(old); oerr == nil {
					newAcc.SetGeneration(oldAcc.GetGeneration() + 1)
				}
			}
		}
	}
	if v, ok := obj.(resourcestrategy.PrepareForUpdater); ok {
		v.PrepareForUpdate(ctx, old)
	}
}

// specChanged reports whether the Spec field of newObj differs from
// the Spec field of oldObj. Returns false (== "treat as unchanged") for
// objects that don't expose a Spec field — those are pure-status types
// or non-spec resources where generation tracking doesn't apply.
func specChanged(newObj, oldObj runtime.Object) bool {
	newSpec, ok := extractSpec(newObj)
	if !ok {
		return false
	}
	oldSpec, ok := extractSpec(oldObj)
	if !ok {
		return false
	}
	return !apiequality.Semantic.DeepEqual(oldSpec, newSpec)
}

// extractSpec returns obj's "Spec" struct field via reflection. Returns
// (nil, false) when obj is nil, isn't a struct (or pointer-to-struct),
// or has no "Spec" field. The convention `Spec <Kind>Spec` is universal
// across kubebuilder/apiserver-runtime types; we lean on it here so the
// generic strategy doesn't need a type-specific shim per resource.
func extractSpec(obj runtime.Object) (any, bool) {
	v := reflect.ValueOf(obj)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}
	if !v.IsValid() || v.Kind() != reflect.Struct {
		return nil, false
	}
	f := v.FieldByName("Spec")
	if !f.IsValid() {
		return nil, false
	}
	return f.Interface(), true
}

func (d defaultStrategy) Validate(ctx context.Context, obj runtime.Object) field.ErrorList {
	if v, ok := obj.(resourcestrategy.Validater); ok {
		return v.Validate(ctx)
	}
	return nil
}

func (d defaultStrategy) AllowCreateOnUpdate(context.Context) bool {
	if d.Object == nil {
		return false
	}
	if n, ok := d.Object.(resourcestrategy.AllowCreateOnUpdater); ok {
		return n.AllowCreateOnUpdate()
	}
	return false
}

func (d defaultStrategy) AllowUnconditionalUpdate(context.Context) bool {
	if d.Object == nil {
		return false
	}
	if n, ok := d.Object.(resourcestrategy.AllowUnconditionalUpdater); ok {
		return n.AllowUnconditionalUpdate()
	}
	return false
}

func (d defaultStrategy) Canonicalize(obj runtime.Object) {
	if c, ok := obj.(resourcestrategy.Canonicalizer); ok {
		c.Canonicalize()
	}
}

func (d defaultStrategy) ValidateUpdate(ctx context.Context, obj, old runtime.Object) field.ErrorList {
	if v, ok := obj.(resourcestrategy.ValidateUpdater); ok {
		return v.ValidateUpdate(ctx, old)
	}
	return nil
}

func (d defaultStrategy) ConvertToTable(ctx context.Context, obj runtime.Object, tableOptions runtime.Object) (*metav1.Table, error) {
	if c, ok := obj.(resourcestrategy.TableConverter); ok {
		return c.ConvertToTable(ctx, tableOptions)
	}
	return d.TableConvertor.ConvertToTable(ctx, obj, tableOptions)
}

func (d defaultStrategy) WarningsOnCreate(context.Context, runtime.Object) []string {
	return nil
}

func (d defaultStrategy) WarningsOnUpdate(context.Context, runtime.Object, runtime.Object) []string {
	return nil
}

func (d defaultStrategy) GetSingularName() string {
	if d.Object == nil {
		return ""
	}
	if n, ok := d.Object.(registryrest.SingularNameProvider); ok {
		return n.GetSingularName()
	}
	return ""
}
