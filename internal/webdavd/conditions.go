// SPDX-License-Identifier: AGPL-3.0-only

package webdavd

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/drakkan/webdav"
	"golang.org/x/sync/semaphore"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/util"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

type validatorConnectionKey struct{}

var (
	davNamespace = semaphore.NewWeighted(namespaceCapacity)
	davFiles     = struct {
		sync.Mutex
		active map[*davFileLock]struct{}
	}{active: make(map[*davFileLock]struct{})}
	validatorKey = sync.OnceValue(func() []byte { return []byte(rand.Text()) })
)

const namespaceCapacity = 1 << 30

// Reserve the directory entry across unlink/atomic replacement, and the file
// identity across hard links. Parent identity also covers aliased home dirs.
type davFileLock struct {
	parent, file os.FileInfo
	leaf         string
	done         chan struct{}
}

func davFileIdentity(r *http.Request, prefix string, c *Connection) *davFileLock {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
	default:
		return nil
	}
	raw, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok || len(c.User.VirtualFolders) != 0 {
		return nil
	}
	fs, p, err := c.GetFsAndResolvedPath(util.CleanPath(raw))
	if err != nil || !vfs.IsLocalOsFs(fs) || fs.GetRelativePath(p) == "/" {
		return nil
	}
	leaf := filepath.Base(p)
	// Avoid filesystem-specific Unicode folding/normalization, alternate
	// streams, DOS short names and trailing-dot/space aliases.
	if strings.HasSuffix(leaf, ".") || !filepath.IsLocal(leaf) {
		return nil
	}
	for _, ch := range leaf {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("._-", ch)) {
			return nil
		}
	}
	parent, err := fs.Stat(filepath.Dir(p))
	if err != nil || !parent.IsDir() {
		return nil
	}
	file, err := fs.Lstat(p)
	if err != nil && !fs.IsNotExist(err) || err == nil && !file.Mode().IsRegular() {
		return nil
	}
	if runtime.GOOS == "windows" {
		// SameFile can load Windows file IDs lazily. Pin them before a
		// rename, and fail closed if the filesystem cannot supply them.
		check, err := fs.Stat(filepath.Dir(p))
		if err != nil || !os.SameFile(parent, check) {
			return nil
		}
		if file != nil {
			check, err = fs.Lstat(p)
			if err != nil || !os.SameFile(file, check) {
				return nil
			}
			longPath, err := filepath.EvalSymlinks(p)
			if err != nil || !strings.EqualFold(filepath.Base(longPath), leaf) {
				return nil
			}
		}
	}
	return &davFileLock{parent: parent, file: file, leaf: strings.ToLower(leaf), done: make(chan struct{})}
}

func lockDAVRequest(ctx context.Context, r *http.Request, prefix string, c *Connection) func() {
	if err := davNamespace.Acquire(ctx, 1); err != nil {
		return nil
	}
	for {
		id := davFileIdentity(r, prefix, c)
		if id == nil {
			// Never upgrade in place. Once exclusive, no classification
			// made before dropping the shared gate is relied upon.
			davNamespace.Release(1)
			if err := davNamespace.Acquire(ctx, namespaceCapacity); err != nil {
				return nil
			}
			return func() { davNamespace.Release(namespaceCapacity) }
		}
		var wait chan struct{}
		davFiles.Lock()
		for active := range davFiles.active {
			if (id.leaf == active.leaf && os.SameFile(id.parent, active.parent)) ||
				(id.file != nil && active.file != nil && os.SameFile(id.file, active.file)) {
				wait = active.done
				break
			}
		}
		if wait == nil {
			davFiles.active[id] = struct{}{}
		}
		davFiles.Unlock()
		if wait == nil {
			return func() {
				davFiles.Lock()
				delete(davFiles.active, id)
				close(id.done)
				davFiles.Unlock()
				davNamespace.Release(1)
			}
		}
		select {
		case <-ctx.Done():
			davNamespace.Release(1)
			return nil
		case <-wait:
			// The previous operation may have replaced the file.
		}
	}
}

// ETag is called for GET/HEAD, PROPFIND entries and the post-close PUT stat.
// Scope the digest to this principal and resource: a metadata reader must
// not be able to use the validator as an offline content fingerprint.
func (fi *webDavFileInfo) ETag(ctx context.Context) (string, error) {
	c, ok := ctx.Value(validatorConnectionKey{}).(*Connection)
	if !ok || !fi.Mode().IsRegular() {
		return "", webdav.ErrNotImplemented
	}
	name := util.CleanPath(fi.virtualPath)
	if !canInspectValidator(c, name) {
		return "", os.ErrPermission
	}
	fs, p, err := c.GetFsAndResolvedPath(name)
	if err != nil {
		return "", err
	}
	if !vfs.IsLocalOsFs(fs) {
		return "", webdav.ErrNotImplemented
	}
	info, err := fs.Lstat(p)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", webdav.ErrNotImplemented
	}
	return localValidator(ctx, c, fs, p, name)
}

func canInspectValidator(c *Connection, name string) bool {
	ok, _ := c.User.IsFileAllowed(name)
	return ok && c.User.HasPerm(dataprovider.PermListItems, path.Dir(name))
}

func localValidator(ctx context.Context, c *Connection, fs vfs.Fs, p, name string) (string, error) {
	f, pipe, cancel, err := fs.Open(p, 0)
	if err != nil {
		return "", err
	}
	defer releaseReader(f, pipe, cancel)
	var reader io.Reader = f
	if f == nil {
		reader = pipe
	}
	h := hmac.New(sha256.New, validatorKey())
	_, _ = io.WriteString(h, c.User.Username+"\x00"+name+"\x00")
	var buf [32768]byte
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := reader.Read(buf[:])
		_, _ = h.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return `"` + hex.EncodeToString(h.Sum(nil)) + `"`, nil
}

func checkDAVConditions(ctx context.Context, r *http.Request, prefix string, c *Connection) int {
	if ctx.Err() != nil {
		return http.StatusRequestTimeout
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, "PROPFIND":
		return 0
	}
	// The DAV lock implementation handles state tokens, not entity tags.
	if vals := r.Header.Values("If"); len(vals) > 1 || (len(vals) == 1 &&
		(strings.TrimSpace(vals[0]) == "" || strings.Contains(vals[0], "["))) {
		return http.StatusBadRequest
	}
	if r.Header.Values("If-Unmodified-Since") != nil || r.Header.Values("If-Modified-Since") != nil ||
		r.Header.Values("If-Range") != nil {
		return http.StatusBadRequest
	}
	match, none := r.Header.Values("If-Match"), r.Header.Values("If-None-Match")
	if match == nil && none == nil {
		return 0
	}
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		return http.StatusBadRequest
	}
	raw, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok {
		return http.StatusNotFound
	}
	name := util.CleanPath(raw)
	if !canInspectValidator(c, name) {
		return http.StatusForbidden
	}
	fs, p, err := c.GetFsAndResolvedPath(name)
	if err != nil {
		return http.StatusForbidden
	}
	if !vfs.IsLocalOsFs(fs) || !fs.IsAtomicUploadSupported() {
		return http.StatusBadRequest
	}
	fi, err := fs.Lstat(p)
	exists := err == nil
	switch {
	case exists && !fi.Mode().IsRegular():
		return http.StatusBadRequest
	case err != nil && !fs.IsNotExist(err):
		if fs.IsPermission(err) {
			return http.StatusForbidden
		}
		return http.StatusInternalServerError
	}
	if r.Method == http.MethodPut {
		perm := dataprovider.PermUpload
		if exists {
			perm = dataprovider.PermOverwrite
		}
		if !c.User.IsNewFileAllowed(name) || !c.User.HasPerm(perm, path.Dir(name)) {
			return http.StatusForbidden
		}
	} else if err := c.IsRemoveFileAllowed(name); err != nil {
		return http.StatusForbidden
	}
	tag := ""
	if exists && ((match != nil && strings.TrimSpace(strings.Join(match, ",")) != "*") ||
		(none != nil && strings.TrimSpace(strings.Join(none, ",")) != "*")) {
		tag, err = localValidator(ctx, c, fs, p, name)
		if err != nil {
			return http.StatusInternalServerError
		}
	}
	for i, vals := range [][]string{match, none} {
		if vals == nil {
			continue
		}
		hit, valid := matchDAVTags(strings.Join(vals, ","), tag, exists, i == 1)
		if !valid {
			return http.StatusBadRequest
		}
		if hit == (i == 1) {
			return http.StatusPreconditionFailed
		}
	}
	return 0
}

// Parse quoted opaque tags rather than splitting on commas (a valid tag byte).
func matchDAVTags(value, tag string, exists, weak bool) (bool, bool) {
	s := strings.Trim(value, " \t")
	if s == "*" {
		return exists, true
	}
	hit := false
	for {
		t, isWeak := strings.CutPrefix(s, "W/")
		if len(t) == 0 || t[0] != '"' {
			return false, false
		}
		end := strings.IndexByte(t[1:], '"') + 1
		if end == 0 {
			return false, false
		}
		for i := 1; i < end; i++ {
			if t[i] < 0x21 || t[i] == 0x7f {
				return false, false
			}
		}
		hit = hit || (exists && (weak || !isWeak) && t[:end+1] == tag)
		s = strings.TrimLeft(t[end+1:], " \t")
		if s == "" {
			return hit, true
		}
		if s[0] != ',' {
			return false, false
		}
		s = strings.TrimLeft(s[1:], " \t")
	}
}
