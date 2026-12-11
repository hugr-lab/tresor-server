package seed

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// Kube hands over by Kubernetes Secrets of one namespace, read and dropped through the API: the dynamic client,
// as the ref+k8s source (the typed one would link every built-in API type). A drop is of the Secret as read: one
// changed or made again since is kept (409).
type Kube struct {
	Dyn       dynamic.Interface
	Namespace string
	read      map[string]metav1.Preconditions
}

// NewKube hands over by the Secrets of namespace.
func NewKube(dyn dynamic.Interface, namespace string) *Kube {
	return &Kube{Dyn: dyn, Namespace: namespace, read: map[string]metav1.Preconditions{}}
}

var secretsResource = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}

func (k *Kube) Get(ctx context.Context, name string) (map[string][]byte, bool, error) {
	u, err := k.Dyn.Resource(secretsResource).Namespace(k.Namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, describe(err)
	}
	raw, _ := u.Object["data"].(map[string]any)
	data := make(map[string][]byte, len(raw))
	for key, v := range raw {
		text, ok := v.(string)
		if !ok {
			return nil, false, errors.New("the Secret's data does not read")
		}
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, false, errors.New("the Secret's data does not read")
		}
		data[key] = b
	}
	uid, version := u.GetUID(), u.GetResourceVersion()
	k.read[name] = metav1.Preconditions{UID: &uid, ResourceVersion: &version}
	return data, true, nil
}

func (k *Kube) Delete(ctx context.Context, name string) error {
	var opts metav1.DeleteOptions
	if pre, ok := k.read[name]; ok {
		opts.Preconditions = &pre
	}
	err := k.Dyn.Resource(secretsResource).Namespace(k.Namespace).Delete(ctx, name, opts)
	if err != nil && !apierrors.IsNotFound(err) {
		return describe(err)
	}
	return nil
}

// describe is an API error by its status and reason, never a body nor a message: a decoding error may quote the
// whole response, which for a Secret is its data.
func describe(err error) error {
	var status apierrors.APIStatus
	var urlErr *url.Error
	switch {
	case errors.As(err, &status):
		s := status.Status()
		return fmt.Errorf("the Kubernetes API answered %d %s", s.Code, s.Reason)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return errors.New("the Kubernetes API did not answer in time")
	case errors.As(err, &urlErr):
		return errors.New("the Kubernetes API is unreachable")
	}
	return errors.New("the Kubernetes API answered something unreadable")
}

// Dir hands over by directories: <Dir>/<handoff>/<key>, a file per key - the layout of a mounted Secret, whose
// hidden entries (..data and the like) are skipped.
type Dir string

func (d Dir) Get(_ context.Context, name string) (map[string][]byte, bool, error) {
	dir := filepath.Join(string(d), name)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("the hand-off's directory: %w", err)
	}
	data := map[string][]byte{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Stat(path) // a mounted Secret's keys are links
		if err != nil {
			return nil, false, fmt.Errorf("hand-off key %q: %w", e.Name(), err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, false, fmt.Errorf("hand-off key %q: %w", e.Name(), err)
		}
		data[e.Name()] = b
	}
	return data, true, nil
}

func (d Dir) Delete(_ context.Context, name string) error {
	return os.RemoveAll(filepath.Join(string(d), name))
}
