// Copyright (C) 2019 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package common

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/rs/xid"
	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/util"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

// MockOsFs mockable OsFs
type MockOsFs struct {
	vfs.Fs
	hasVirtualFolders bool
	name              string
}

// Name returns the name for the Fs implementation
func (fs *MockOsFs) Name() string {
	if fs.name != "" {
		return fs.name
	}
	return "mockOsFs"
}

// HasVirtualFolders returns true if folders are emulated
func (fs *MockOsFs) HasVirtualFolders() bool {
	return fs.hasVirtualFolders
}

func (fs *MockOsFs) IsUploadResumeSupported() bool {
	return !fs.hasVirtualFolders
}

func (fs *MockOsFs) Chtimes(_ string, _, _ time.Time, _ bool) error {
	return vfs.ErrVfsUnsupported
}

func (*MockOsFs) Walk(_ string, walkFn filepath.WalkFunc) error {
	return walkFn("fsfpath", vfs.NewFileInfo("fpath", false, 0, time.Now(), false), nil)
}

func (*MockOsFs) CanCheckRenamedEntries() bool {
	return true
}

func (*MockOsFs) RenameChecked(source, target string, _ int, onEntry vfs.EntryCheckFn) (int, int64, error) {
	if onEntry != nil {
		if err := onEntry(filepath.Join(source, "f.txt"), filepath.Join(target, "f.txt"),
			vfs.NewFileInfo("f.txt", false, 0, time.Now(), false)); err != nil {
			return 0, 0, err
		}
	}
	return 0, 0, vfs.ErrVfsUnsupported
}

func newMockOsFs(hasVirtualFolders bool, connectionID, rootDir, name string) vfs.Fs {
	return &MockOsFs{
		Fs:                vfs.NewOsFs(connectionID, rootDir, "", nil),
		name:              name,
		hasVirtualFolders: hasVirtualFolders,
	}
}

func TestRemoveErrors(t *testing.T) {
	mappedPath := filepath.Join(os.TempDir(), "map")
	homePath := filepath.Join(os.TempDir(), "home")

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "remove_errors_user",
			HomeDir:  homePath,
		},
		VirtualFolders: []vfs.VirtualFolder{
			{
				BaseVirtualFolder: vfs.BaseVirtualFolder{
					Name:       filepath.Base(mappedPath),
					MappedPath: mappedPath,
				},
				VirtualPath: "/virtualpath",
			},
		},
	}
	user.Permissions = make(map[string][]string)
	user.Permissions["/"] = []string{dataprovider.PermAny}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := NewBaseConnection("", ProtocolFTP, "", "", user)
	err := conn.IsRemoveDirAllowed(fs, mappedPath, "/virtualpath1")
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "permission denied")
	}
	err = conn.RemoveFile(fs, filepath.Join(homePath, "missing_file"), "/missing_file",
		vfs.NewFileInfo("info", false, 100, time.Now(), false))
	assert.Error(t, err)
}

func TestSetStatMode(t *testing.T) {
	oldSetStatMode := Config.SetstatMode
	Config.SetstatMode = 1

	fakePath := "fake path"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir: os.TempDir(),
		},
	}
	user.Permissions = make(map[string][]string)
	user.Permissions["/"] = []string{dataprovider.PermAny}
	fs := newMockOsFs(true, "", user.GetHomeDir(), "")
	conn := NewBaseConnection("", ProtocolWebDAV, "", "", user)
	err := conn.handleChmod(fs, fakePath, fakePath, fakePath, nil)
	assert.NoError(t, err)
	err = conn.handleChown(fs, fakePath, fakePath, fakePath, nil)
	assert.NoError(t, err)
	err = conn.handleChtimes(fs, fakePath, fakePath, fakePath, nil)
	assert.NoError(t, err)

	Config.SetstatMode = 2
	err = conn.handleChmod(fs, fakePath, fakePath, fakePath, nil)
	assert.NoError(t, err)
	err = conn.handleChtimes(fs, fakePath, fakePath, fakePath, &StatAttributes{
		Atime: time.Now(),
		Mtime: time.Now(),
	})
	assert.NoError(t, err)

	Config.SetstatMode = oldSetStatMode
}

func TestRenameEntryChecks(t *testing.T) {
	conn := NewBaseConnection("", ProtocolWebDAV, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			Permissions: map[string][]string{
				"/":       {dataprovider.PermAny},
				"/target": {dataprovider.PermListItems, dataprovider.PermRenameDirs},
			},
		},
	})
	fs := vfs.NewOsFs("", filepath.Clean(os.TempDir()), "", nil)
	defer fs.Close()
	sourcePath := filepath.Join(os.TempDir(), "source")
	targetPath := filepath.Join(os.TempDir(), "target")
	// the rename permissions are partial, the entries must be checked one by one
	assert.True(t, conn.renameNeedsEntryChecks("/source", "/target"))
	onEntry := conn.getRenameEntryCheckFn(fs, fs)
	err := onEntry(filepath.Join(sourcePath, "sub"), filepath.Join(targetPath, "sub"),
		vfs.NewFileInfo("sub", true, 0, time.Now(), false))
	assert.NoError(t, err)
	// renaming a file requires a permission the user does not have
	err = onEntry(filepath.Join(sourcePath, "f.txt"), filepath.Join(targetPath, "f.txt"),
		vfs.NewFileInfo("f.txt", false, 0, time.Now(), false))
	if assert.Error(t, err) {
		assert.EqualError(t, err, conn.GetPermissionDeniedError().Error())
	}
	// a filesystem that renames a directory in a single operation cannot check the
	// entries that rename carries, so the rename is refused
	err = conn.checkFolderRename(fs, fs, sourcePath, targetPath, "/source", "/target")
	assert.ErrorIs(t, err, os.ErrPermission)
	// a filesystem that recurses walks the tree first
	mockFs := newMockOsFs(false, "mockID", filepath.Clean(os.TempDir()), "S3Fs")
	defer mockFs.Close()
	err = conn.checkFolderRename(mockFs, mockFs, sourcePath, targetPath, "/source", "/target")
	if assert.Error(t, err) {
		assert.EqualError(t, err, conn.GetOpUnsupportedError().Error())
	}
	// all the rename permissions are granted and no filter is defined: the tree is
	// renamed as a single entry
	conn.User.Permissions = map[string][]string{"/": {dataprovider.PermAny}}
	assert.False(t, conn.renameNeedsEntryChecks("/source", "/target"))
	err = conn.checkFolderRename(fs, fs, sourcePath, targetPath, "/source", "/target")
	assert.NoError(t, err)
	// a permission that restricts renaming inside either tree turns the checks on,
	// wherever the tree is going
	for _, permPath := range []string{"/source/sub", "/target/sub", "/*/sub"} {
		conn.User.Permissions = map[string][]string{
			"/":      {dataprovider.PermAny},
			permPath: {dataprovider.PermListItems, dataprovider.PermDownload},
		}
		assert.True(t, conn.renameNeedsEntryChecks("/source", "/target"), permPath)
	}
	// a permission that allows renaming both files and directories inside the tree
	// changes nothing, and neither does one on a path that only shares a prefix
	conn.User.Permissions = map[string][]string{
		"/":            {dataprovider.PermAny},
		"/source/sub":  {dataprovider.PermRename, dataprovider.PermListItems},
		"/target/sub2": {dataprovider.PermRenameFiles, dataprovider.PermRenameDirs},
		"/sourceother": {dataprovider.PermListItems},
	}
	assert.False(t, conn.renameNeedsEntryChecks("/source", "/target"))
	conn.User.Permissions = map[string][]string{"/": {dataprovider.PermAny}}
	// a filter defined on the target tree changes the scope
	conn.User.Filters.FilePatterns = []sdk.PatternsFilter{
		{
			Path:           "/target",
			DeniedPatterns: []string{"*.php"},
		},
	}
	assert.True(t, conn.renameNeedsEntryChecks("/source", "/target"))
	onEntry = conn.getRenameEntryCheckFn(fs, fs)
	err = onEntry(filepath.Join(sourcePath, "shell.php"), filepath.Join(targetPath, "shell.php"),
		vfs.NewFileInfo("shell.php", false, 0, time.Now(), false))
	if assert.Error(t, err) {
		assert.EqualError(t, err, conn.GetPermissionDeniedError().Error())
	}
	// renaming files and directories granted separately is not a restriction
	// attached to a location: the walk decides, so an empty directory is renamed
	conn.User.Filters.FilePatterns = nil
	conn.User.Permissions = map[string][]string{"/": {
		dataprovider.PermListItems, dataprovider.PermUpload, dataprovider.PermRenameDirs,
	}}
	assert.True(t, conn.renameNeedsEntryChecks("/source", "/target"))
	assert.False(t, conn.renameCrossesEntryRestrictions("/source", "/target"))
	assert.NoError(t, os.MkdirAll(sourcePath, os.ModePerm))
	assert.NoError(t, conn.checkFolderRename(fs, fs, sourcePath, targetPath, "/source", "/target"))
	// a file inside it requires a permission the user does not have
	assert.NoError(t, os.WriteFile(filepath.Join(sourcePath, "f.txt"), []byte("f"), 0o600))
	err = conn.checkFolderRename(fs, fs, sourcePath, targetPath, "/source", "/target")
	assert.ErrorIs(t, err, os.ErrPermission)
	assert.NoError(t, os.RemoveAll(sourcePath))
	conn.User.Permissions = map[string][]string{"/": {dataprovider.PermAny}}

	// a permission defined below the renamed name selects the checks whether or not
	// the path is a directory now: a change of type would activate it
	conn.User.Filters.FilePatterns = nil
	conn.User.Permissions = map[string][]string{
		"/":                   {dataprovider.PermAny},
		"/data/dir/sub/inner": {dataprovider.PermListItems},
	}
	assert.True(t, conn.renameNeedsEntryChecks("/data/dir/sub", "/elsewhere/sub"))
	// a permission on the parent selects the checks through the parent clause
	conn.User.Permissions = map[string][]string{
		"/":         {dataprovider.PermAny},
		"/data/dir": {dataprovider.PermListItems, dataprovider.PermRenameFiles},
	}
	assert.True(t, conn.renameNeedsEntryChecks("/data/dir/sub", "/elsewhere/sub"))
	// nothing defined at or below either path and both parents granting renaming in
	// full: whatever the path becomes, its entries resolve to those same permissions
	conn.User.Permissions = map[string][]string{
		"/":          {dataprovider.PermAny},
		"/data/dir":  {dataprovider.PermRename, dataprovider.PermListItems},
		"/elsewhere": {dataprovider.PermRename},
	}
	assert.False(t, conn.renameNeedsEntryChecks("/data/dir/sub", "/elsewhere/sub"))
	conn.User.Permissions = map[string][]string{"/": {dataprovider.PermAny}}

	// an entry hidden where it is now is denied, it must not report the tree as missing
	conn.User.Filters.FilePatterns = []sdk.PatternsFilter{
		{
			Path:           "/source",
			DeniedPatterns: []string{"*.php"},
			DenyPolicy:     sdk.DenyPolicyHide,
		},
	}
	assert.True(t, conn.renameNeedsEntryChecks("/source", "/target"))
	onEntry = conn.getRenameEntryCheckFn(fs, fs)
	err = onEntry(filepath.Join(sourcePath, "hidden.php"), filepath.Join(targetPath, "hidden.php"),
		vfs.NewFileInfo("hidden.php", false, 0, time.Now(), false))
	if assert.Error(t, err) {
		assert.EqualError(t, err, conn.GetPermissionDeniedError().Error())
	}
}

func TestRenameSourceTypeChanged(t *testing.T) {
	root := filepath.Join(os.TempDir(), "renametype")
	require.NoError(t, os.RemoveAll(root))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "adir"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(root, "afile"), []byte("f"), 0o600))
	defer os.RemoveAll(root)

	conn := NewBaseConnection("", ProtocolWebDAV, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	})
	fs := vfs.NewOsFs("", root, "", nil)
	defer fs.Close()
	dirInfo := vfs.NewFileInfo("x", true, 0, time.Now(), false)
	fileInfo := vfs.NewFileInfo("x", false, 0, time.Now(), false)

	for _, test := range []struct {
		name     string
		fsPath   string
		srcInfo  os.FileInfo
		expected error
	}{
		{"a directory that is still a directory", "adir", dirInfo, nil},
		{"a file that is still a file", "afile", fileInfo, nil},
		{"a file replaced by a directory", "adir", fileInfo, os.ErrPermission},
		{"a directory replaced by a file", "afile", dirInfo, os.ErrPermission},
		{"a source that disappeared", "missing", fileInfo, os.ErrNotExist},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := conn.checkRenameSourceType(fs, filepath.Join(root, test.fsPath), "/"+test.fsPath, test.srcInfo)
			if test.expected == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, test.expected)
			}
		})
	}
}

func TestCrossRenameFsErrors(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("this test is not available on Windows")
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := NewBaseConnection("", ProtocolWebDAV, "", "", dataprovider.User{})
	dirPath := filepath.Join(os.TempDir(), "d")
	err := os.Mkdir(dirPath, os.ModePerm)
	assert.NoError(t, err)
	err = os.Chmod(dirPath, 0001)
	assert.NoError(t, err)
	srcInfo := vfs.NewFileInfo(filepath.Base(dirPath), true, 0, time.Now(), false)
	res := conn.hasSpaceForCrossRename(fs, vfs.QuotaCheckResult{}, 1, dirPath, srcInfo)
	assert.False(t, res)

	err = os.Chmod(dirPath, os.ModePerm)
	assert.NoError(t, err)
	err = os.Remove(dirPath)
	assert.NoError(t, err)
}

func TestRenameVirtualFolders(t *testing.T) {
	vdir := "/avdir"
	u := dataprovider.User{}
	u.VirtualFolders = append(u.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			Name:       "name",
			MappedPath: "mappedPath",
		},
		VirtualPath: vdir,
	})
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := NewBaseConnection("", ProtocolFTP, "", "", u)
	err := conn.checkRenamePermissions(fs, fs, "source", "target", vdir, "vdirtarget", nil)
	assert.ErrorIs(t, err, os.ErrPermission)
}

func TestRenameDeniedSourcePolicy(t *testing.T) {
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)

	for _, tc := range []struct {
		name     string
		policy   int
		expected error
	}{
		{name: "default policy", policy: sdk.DenyPolicyDefault, expected: os.ErrPermission},
		{name: "hide policy", policy: sdk.DenyPolicyHide, expected: os.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := dataprovider.User{
				BaseUser: sdk.BaseUser{
					Username:    "user",
					HomeDir:     filepath.Clean(os.TempDir()),
					Permissions: map[string][]string{"/": {dataprovider.PermAny}},
				},
			}
			u.Filters.FilePatterns = []sdk.PatternsFilter{
				{Path: "/", DeniedPatterns: []string{"*.dat"}, DenyPolicy: tc.policy},
			}
			conn := NewBaseConnection("", ProtocolHTTP, "", "", u)
			srcInfo := vfs.NewFileInfo("report.dat", false, 123, time.Now(), false)
			// a denied source reports the configured policy
			err := conn.checkRenamePermissions(fs, fs, filepath.Join(os.TempDir(), "report.dat"),
				filepath.Join(os.TempDir(), "report.txt"), "/report.dat", "/report.txt", srcInfo)
			assert.ErrorIs(t, err, tc.expected)
			// a denied target is always a permission error, it is a path being written
			err = conn.checkRenamePermissions(fs, fs, filepath.Join(os.TempDir(), "doc.txt"),
				filepath.Join(os.TempDir(), "doc.dat"), "/doc.txt", "/doc.dat", srcInfo)
			assert.ErrorIs(t, err, os.ErrPermission)
			// an allowed rename is permitted
			err = conn.checkRenamePermissions(fs, fs, filepath.Join(os.TempDir(), "doc.txt"),
				filepath.Join(os.TempDir(), "doc2.txt"), "/doc.txt", "/doc2.txt", srcInfo)
			assert.NoError(t, err)
		})
	}
}

func TestRenamePerms(t *testing.T) {
	src := "source"
	target := "target"
	sub := "/sub"
	subTarget := sub + "/target"
	u := dataprovider.User{}
	u.Permissions = map[string][]string{}
	u.Permissions["/"] = []string{dataprovider.PermCreateDirs, dataprovider.PermUpload, dataprovider.PermCreateSymlinks,
		dataprovider.PermDeleteFiles}
	conn := NewBaseConnection("", ProtocolSFTP, "", "", u)
	assert.False(t, conn.hasRenamePerms(src, target, nil))
	u.Permissions["/"] = []string{dataprovider.PermRename}
	assert.True(t, conn.hasRenamePerms(src, target, nil))
	u.Permissions["/"] = []string{dataprovider.PermCreateDirs, dataprovider.PermUpload, dataprovider.PermDeleteFiles,
		dataprovider.PermDeleteDirs}
	assert.False(t, conn.hasRenamePerms(src, target, nil))

	info := vfs.NewFileInfo(src, true, 0, time.Now(), false)
	u.Permissions["/"] = []string{dataprovider.PermRenameFiles}
	assert.False(t, conn.hasRenamePerms(src, target, info))
	u.Permissions["/"] = []string{dataprovider.PermRenameDirs}
	assert.True(t, conn.hasRenamePerms(src, target, info))
	u.Permissions["/"] = []string{dataprovider.PermRename}
	assert.True(t, conn.hasRenamePerms(src, target, info))
	u.Permissions["/"] = []string{dataprovider.PermDownload, dataprovider.PermUpload, dataprovider.PermDeleteDirs}
	assert.False(t, conn.hasRenamePerms(src, target, info))
	// test with different permissions between source and target
	u.Permissions["/"] = []string{dataprovider.PermRename}
	u.Permissions[sub] = []string{dataprovider.PermRenameFiles}
	assert.False(t, conn.hasRenamePerms(src, subTarget, info))
	u.Permissions[sub] = []string{dataprovider.PermRenameDirs}
	assert.True(t, conn.hasRenamePerms(src, subTarget, info))
	// test files
	info = vfs.NewFileInfo(src, false, 0, time.Now(), false)
	u.Permissions["/"] = []string{dataprovider.PermRenameDirs}
	assert.False(t, conn.hasRenamePerms(src, target, info))
	u.Permissions["/"] = []string{dataprovider.PermRenameFiles}
	assert.True(t, conn.hasRenamePerms(src, target, info))
	u.Permissions["/"] = []string{dataprovider.PermRename}
	assert.True(t, conn.hasRenamePerms(src, target, info))
	// test with different permissions between source and target
	u.Permissions["/"] = []string{dataprovider.PermRename}
	u.Permissions[sub] = []string{dataprovider.PermRenameDirs}
	assert.False(t, conn.hasRenamePerms(src, subTarget, info))
	u.Permissions[sub] = []string{dataprovider.PermRenameFiles}
	assert.True(t, conn.hasRenamePerms(src, subTarget, info))
}

func TestRenameNestedFolders(t *testing.T) {
	u := dataprovider.User{}
	u.VirtualFolders = append(u.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			Name:       "vfolder",
			MappedPath: filepath.Join(os.TempDir(), "f"),
		},
		VirtualPath: "/vdirs/f",
	})
	conn := NewBaseConnection("", ProtocolSFTP, "", "", u)
	err := conn.checkFolderRename(nil, nil, filepath.Clean(os.TempDir()), filepath.Join(os.TempDir(), "subdir"), "/src", "/dst")
	assert.Error(t, err)
	err = conn.checkFolderRename(nil, nil, filepath.Join(os.TempDir(), "subdir"), filepath.Clean(os.TempDir()), "/src", "/dst")
	assert.Error(t, err)
	err = conn.checkFolderRename(nil, nil, "", "", "/src/sub", "/src")
	assert.Error(t, err)
	err = conn.checkFolderRename(nil, nil, filepath.Join(os.TempDir(), "src"), filepath.Join(os.TempDir(), "vdirs"), "/src", "/vdirs")
	assert.Error(t, err)
}

func TestUpdateQuotaAfterRename(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: userTestUsername,
			HomeDir:  filepath.Join(os.TempDir(), "home"),
		},
	}
	mappedPath := filepath.Join(os.TempDir(), "vdir")
	user.Permissions = make(map[string][]string)
	user.Permissions["/"] = []string{dataprovider.PermAny}
	user.VirtualFolders = append(user.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			MappedPath: mappedPath,
		},
		VirtualPath: "/vdir",
		QuotaFiles:  -1,
		QuotaSize:   -1,
	})
	user.VirtualFolders = append(user.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			MappedPath: mappedPath,
		},
		VirtualPath: "/vdir1",
		QuotaFiles:  -1,
		QuotaSize:   -1,
	})
	err := os.MkdirAll(user.GetHomeDir(), os.ModePerm)
	assert.NoError(t, err)
	err = os.MkdirAll(mappedPath, os.ModePerm)
	assert.NoError(t, err)
	fs, err := user.GetFilesystemForPath("/vdir/file", "id")
	assert.NoError(t, err)
	c := NewBaseConnection("", ProtocolSFTP, "", "", user)
	request := sftp.NewRequest("Rename", "/testfile")
	if runtime.GOOS != osWindows {
		request.Filepath = "/dir"
		request.Target = path.Join("/vdir", "dir")
		testDirPath := filepath.Join(mappedPath, "dir")
		err := os.MkdirAll(testDirPath, os.ModePerm)
		assert.NoError(t, err)
		err = os.Chmod(testDirPath, 0001)
		assert.NoError(t, err)
		err = c.updateQuotaAfterRename(fs, request.Filepath, request.Target, testDirPath, 0, -1, -1)
		assert.Error(t, err)
		err = os.Chmod(testDirPath, os.ModePerm)
		assert.NoError(t, err)
	}
	testFile1 := "/testfile1"
	request.Target = testFile1
	request.Filepath = path.Join("/vdir", "file")
	err = c.updateQuotaAfterRename(fs, request.Filepath, request.Target, filepath.Join(mappedPath, "file"), 0, -1, -1)
	assert.Error(t, err)
	err = os.WriteFile(filepath.Join(mappedPath, "file"), []byte("test content"), os.ModePerm)
	assert.NoError(t, err)
	request.Filepath = testFile1
	request.Target = path.Join("/vdir", "file")
	err = c.updateQuotaAfterRename(fs, request.Filepath, request.Target, filepath.Join(mappedPath, "file"), 12, -1, -1)
	assert.NoError(t, err)
	err = os.WriteFile(filepath.Join(user.GetHomeDir(), "testfile1"), []byte("test content"), os.ModePerm)
	assert.NoError(t, err)
	request.Target = testFile1
	request.Filepath = path.Join("/vdir", "file")
	err = c.updateQuotaAfterRename(fs, request.Filepath, request.Target, filepath.Join(mappedPath, "file"), 12, -1, -1)
	assert.NoError(t, err)
	request.Target = path.Join("/vdir1", "file")
	request.Filepath = path.Join("/vdir", "file")
	err = c.updateQuotaAfterRename(fs, request.Filepath, request.Target, filepath.Join(mappedPath, "file"), 12, -1, -1)
	assert.NoError(t, err)
	err = c.updateQuotaAfterRename(fs, request.Filepath, request.Target, filepath.Join(mappedPath, "file"), 12, 1, 100)
	assert.NoError(t, err)

	err = user.CloseFs()
	assert.NoError(t, err)
	err = os.RemoveAll(mappedPath)
	assert.NoError(t, err)
	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
}

func TestErrorsMapping(t *testing.T) {
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{BaseUser: sdk.BaseUser{HomeDir: os.TempDir()}})
	osErrorsProtocols := []string{ProtocolWebDAV, ProtocolFTP, ProtocolHTTP, ProtocolHTTPShare,
		ProtocolDataRetention, ProtocolOIDC, protocolEventAction}
	for _, protocol := range supportedProtocols {
		conn.SetProtocol(protocol)
		err := conn.GetFsError(fs, os.ErrNotExist)
		if protocol == ProtocolSFTP {
			assert.ErrorIs(t, err, sftp.ErrSSHFxNoSuchFile)
		} else if slices.Contains(osErrorsProtocols, protocol) {
			assert.EqualError(t, err, os.ErrNotExist.Error())
		} else {
			assert.EqualError(t, err, ErrNotExist.Error())
		}
		err = conn.GetFsError(fs, os.ErrPermission)
		if protocol == ProtocolSFTP {
			assert.EqualError(t, err, sftp.ErrSSHFxPermissionDenied.Error())
		} else {
			assert.EqualError(t, err, ErrPermissionDenied.Error())
		}
		err = conn.GetFsError(fs, os.ErrClosed)
		if protocol == ProtocolSFTP {
			assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
		} else {
			assert.EqualError(t, err, ErrGenericFailure.Error())
		}
		err = conn.GetFsError(fs, ErrPermissionDenied)
		if protocol == ProtocolSFTP {
			assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
		} else {
			assert.EqualError(t, err, ErrPermissionDenied.Error())
		}
		err = conn.GetFsError(fs, vfs.ErrVfsUnsupported)
		if protocol == ProtocolSFTP {
			assert.EqualError(t, err, sftp.ErrSSHFxOpUnsupported.Error())
		} else {
			assert.EqualError(t, err, ErrOpUnsupported.Error())
		}
		err = conn.GetFsError(fs, vfs.ErrStorageSizeUnavailable)
		if protocol == ProtocolSFTP {
			assert.ErrorIs(t, err, sftp.ErrSSHFxOpUnsupported)
			assert.Contains(t, err.Error(), vfs.ErrStorageSizeUnavailable.Error())
		} else {
			assert.EqualError(t, err, vfs.ErrStorageSizeUnavailable.Error())
		}
		err = conn.GetQuotaExceededError()
		assert.True(t, conn.IsQuotaExceededError(err))
		err = conn.GetReadQuotaExceededError()
		if protocol == ProtocolSFTP {
			assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
			assert.Contains(t, err.Error(), ErrReadQuotaExceeded.Error())
		} else {
			assert.ErrorIs(t, err, ErrReadQuotaExceeded)
		}
		err = conn.GetNotExistError()
		assert.True(t, conn.IsNotExistError(err))
		err = conn.GetFsError(fs, nil)
		assert.NoError(t, err)
		err = conn.GetOpUnsupportedError()
		if protocol == ProtocolSFTP {
			assert.EqualError(t, err, sftp.ErrSSHFxOpUnsupported.Error())
		} else {
			assert.EqualError(t, err, ErrOpUnsupported.Error())
		}
		err = conn.GetFsError(fs, ErrShuttingDown)
		if protocol == ProtocolSFTP {
			assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
			assert.Contains(t, err.Error(), ErrShuttingDown.Error())
		} else {
			assert.EqualError(t, err, ErrShuttingDown.Error())
		}
	}
}

func TestMaxWriteSize(t *testing.T) {
	permissions := make(map[string][]string)
	permissions["/"] = []string{dataprovider.PermAny}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			Permissions: permissions,
			HomeDir:     filepath.Clean(os.TempDir()),
		},
	}
	fs, err := user.GetFilesystem("123")
	assert.NoError(t, err)
	conn := NewBaseConnection("", ProtocolFTP, "", "", user)
	quotaResult := vfs.QuotaCheckResult{
		HasSpace: true,
	}
	size, err := conn.GetMaxWriteSize(quotaResult, false, 0, fs.IsUploadResumeSupported())
	assert.NoError(t, err)
	assert.Equal(t, int64(0), size)

	conn.User.Filters.MaxUploadFileSize = 100
	size, err = conn.GetMaxWriteSize(quotaResult, false, 0, fs.IsUploadResumeSupported())
	assert.NoError(t, err)
	assert.Equal(t, int64(100), size)

	quotaResult.QuotaSize = 1000
	size, err = conn.GetMaxWriteSize(quotaResult, false, 50, fs.IsUploadResumeSupported())
	assert.NoError(t, err)
	assert.Equal(t, int64(100), size)

	quotaResult.QuotaSize = 1000
	quotaResult.UsedSize = 990
	size, err = conn.GetMaxWriteSize(quotaResult, false, 50, fs.IsUploadResumeSupported())
	assert.NoError(t, err)
	assert.Equal(t, int64(60), size)

	quotaResult.QuotaSize = 0
	quotaResult.UsedSize = 0
	size, err = conn.GetMaxWriteSize(quotaResult, true, 100, fs.IsUploadResumeSupported())
	assert.True(t, conn.IsQuotaExceededError(err))
	assert.Equal(t, int64(0), size)

	size, err = conn.GetMaxWriteSize(quotaResult, true, 10, fs.IsUploadResumeSupported())
	assert.NoError(t, err)
	assert.Equal(t, int64(90), size)

	fs = newMockOsFs(true, fs.ConnectionID(), user.GetHomeDir(), "")
	size, err = conn.GetMaxWriteSize(quotaResult, true, 100, fs.IsUploadResumeSupported())
	assert.EqualError(t, err, ErrOpUnsupported.Error())
	assert.Equal(t, int64(0), size)
}

func TestCheckParentDirsErrors(t *testing.T) {
	permissions := make(map[string][]string)
	permissions["/"] = []string{dataprovider.PermAny}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			Permissions: permissions,
			HomeDir:     filepath.Clean(os.TempDir()),
		},
		FsConfig: vfs.Filesystem{
			Provider: sdk.CryptedFilesystemProvider,
		},
	}
	c := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	err := c.CheckParentDirs("/a/dir")
	assert.Error(t, err)

	user.FsConfig.Provider = sdk.LocalFilesystemProvider
	user.VirtualFolders = nil
	user.VirtualFolders = append(user.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			FsConfig: vfs.Filesystem{
				Provider: sdk.CryptedFilesystemProvider,
			},
		},
		VirtualPath: "/vdir",
	})
	user.VirtualFolders = append(user.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			MappedPath: filepath.Clean(os.TempDir()),
		},
		VirtualPath: "/vdir/sub",
	})
	c = NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	err = c.CheckParentDirs("/vdir/sub/dir")
	assert.Error(t, err)

	user = dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			Permissions: permissions,
			HomeDir:     filepath.Clean(os.TempDir()),
		},
		FsConfig: vfs.Filesystem{
			Provider: sdk.S3FilesystemProvider,
			S3Config: vfs.S3FsConfig{
				BaseS3FsConfig: sdk.BaseS3FsConfig{
					Bucket:    "buck",
					Region:    "us-east-1",
					AccessKey: "key",
					Endpoint:  "http://127.0.0.1:1",
				},
				AccessSecret: kms.NewPlainSecret("s3secret"),
			},
		},
	}
	c = NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	err = c.CheckParentDirs("/a/dir")
	assert.Error(t, err)

	user.VirtualFolders = append(user.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			MappedPath: filepath.Clean(os.TempDir()),
		},
		VirtualPath: "/local/dir",
	})

	c = NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	err = c.CheckParentDirs("/local/dir/sub-dir")
	assert.NoError(t, err)
	err = os.RemoveAll(filepath.Join(os.TempDir(), "sub-dir"))
	assert.NoError(t, err)
}

func TestErrorResolvePath(t *testing.T) {
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir: filepath.Join(os.TempDir(), "u"),
			Status:  1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
	}
	u.FsConfig.Provider = sdk.GCSFilesystemProvider
	u.FsConfig.GCSConfig.Bucket = "test"
	u.FsConfig.GCSConfig.Credentials = kms.NewPlainSecret("invalid JSON for credentials")
	u.VirtualFolders = []vfs.VirtualFolder{
		{
			BaseVirtualFolder: vfs.BaseVirtualFolder{
				Name:       "f",
				MappedPath: filepath.Join(os.TempDir(), "f"),
			},
			VirtualPath: "/f",
		},
	}

	conn := NewBaseConnection("", ProtocolSFTP, "", "", u)
	err := conn.doRecursiveRemoveDirEntry("/vpath", nil, 0)
	assert.Error(t, err)
	err = conn.doRecursiveRemove(nil, "/fspath", "/vpath", vfs.NewFileInfo("vpath", true, 0, time.Now(), false), 2000)
	assert.Error(t, err, util.ErrRecursionTooDeep)
	err = conn.doRecursiveCopy("/src", "/src", "/dst", vfs.NewFileInfo("src", true, 0, time.Now(), false), nil, false, 2000)
	assert.Error(t, err, util.ErrRecursionTooDeep)
	err = conn.checkCopy(vfs.NewFileInfo("name", true, 0, time.Unix(0, 0), false), nil, "/source", "/target")
	assert.Error(t, err)
	sourceFile := filepath.Join(os.TempDir(), "f", "source")
	err = os.MkdirAll(filepath.Dir(sourceFile), os.ModePerm)
	assert.NoError(t, err)
	err = os.WriteFile(sourceFile, []byte(""), 0666)
	assert.NoError(t, err)
	err = conn.checkCopy(vfs.NewFileInfo("name", true, 0, time.Unix(0, 0), false), nil, "/f/source", "/target")
	assert.Error(t, err)
	err = conn.checkCopy(vfs.NewFileInfo("source", false, 0, time.Unix(0, 0), false), vfs.NewFileInfo("target", true, 0, time.Unix(0, 0), false), "/f/source", "/f/target")
	assert.Error(t, err)
	err = conn.CloseFS()
	assert.NoError(t, err)
	err = os.RemoveAll(filepath.Dir(sourceFile))
	assert.NoError(t, err)
}

func TestConnectionKeepAlive(t *testing.T) {
	conn := NewBaseConnection("", ProtocolWebDAV, "", "", dataprovider.User{})
	lastActivity := conn.GetLastActivity()

	stop := keepConnectionAlive(conn, 50*time.Millisecond)
	defer stop()

	time.Sleep(200 * time.Millisecond)
	assert.Greater(t, conn.GetLastActivity(), lastActivity)
}

func TestFsFileCopier(t *testing.T) {
	fs := vfs.Fs(&vfs.AzureBlobFs{})
	_, ok := fs.(vfs.FsFileCopier)
	assert.True(t, ok)
	fs = vfs.Fs(&vfs.OsFs{})
	_, ok = fs.(vfs.FsFileCopier)
	assert.False(t, ok)
	fs = vfs.Fs(&vfs.SFTPFs{})
	_, ok = fs.(vfs.FsFileCopier)
	assert.False(t, ok)
	fs = vfs.Fs(&vfs.GCSFs{})
	_, ok = fs.(vfs.FsFileCopier)
	assert.True(t, ok)
	fs = vfs.Fs(&vfs.S3Fs{})
	_, ok = fs.(vfs.FsFileCopier)
	assert.True(t, ok)
}

func TestFsCheckedRenamer(t *testing.T) {
	for _, test := range []struct {
		name     string
		fs       vfs.Fs
		expected bool
	}{
		{"S3Fs", &vfs.S3Fs{}, true},
		{"GCSFs", &vfs.GCSFs{}, true},
		{"AzureBlobFs", &vfs.AzureBlobFs{}, true},
		{"OsFs", &vfs.OsFs{}, false},
		{"CryptFs", &vfs.CryptFs{}, false},
		{"SFTPFs", &vfs.SFTPFs{}, false},
		{"HTTPFs", &vfs.HTTPFs{}, false},
	} {
		_, ok := test.fs.(vfs.FsCheckedRenamer)
		assert.Equal(t, test.expected, ok, test.name)
	}
}

func TestFilePatterns(t *testing.T) {
	filters := dataprovider.UserFilters{
		BaseUserFilters: sdk.BaseUserFilters{
			FilePatterns: []sdk.PatternsFilter{
				{
					Path:            "/dir1",
					DenyPolicy:      sdk.DenyPolicyDefault,
					AllowedPatterns: []string{"*.jpg"},
				},
				{
					Path:            "/dir2",
					DenyPolicy:      sdk.DenyPolicyHide,
					AllowedPatterns: []string{"*.jpg"},
				},
				{
					Path:           "/dir3",
					DenyPolicy:     sdk.DenyPolicyDefault,
					DeniedPatterns: []string{"*.jpg"},
				},
				{
					Path:           "/dir4",
					DenyPolicy:     sdk.DenyPolicyHide,
					DeniedPatterns: []string{"*"},
				},
			},
		},
	}
	virtualFolders := []vfs.VirtualFolder{
		{
			VirtualPath: "/dir1/vdir1",
		},
		{
			VirtualPath: "/dir1/vdir2",
		},
		{
			VirtualPath: "/dir1/vdir3",
		},
		{
			VirtualPath: "/dir2/vdir1",
		},
		{
			VirtualPath: "/dir2/vdir2",
		},
		{
			VirtualPath: "/dir2/vdir3.jpg",
		},
	}
	user := dataprovider.User{
		Filters:        filters,
		VirtualFolders: virtualFolders,
	}

	getFilteredInfo := func(dirContents []os.FileInfo, virtualPath string) []os.FileInfo {
		result := user.FilterListDir(dirContents, virtualPath)
		result = append(result, user.GetVirtualFoldersInfo(virtualPath)...)
		return result
	}

	dirContents := []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}
	// dirContents are modified in place, we need to redefine them each time
	filtered := getFilteredInfo(dirContents, "/dir1")
	assert.Len(t, filtered, 5)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir1/vdir1")
	assert.Len(t, filtered, 2)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir2/vdir2")
	require.Len(t, filtered, 1)
	assert.Equal(t, "file1.jpg", filtered[0].Name())

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir2/vdir2/sub")
	require.Len(t, filtered, 1)
	assert.Equal(t, "file1.jpg", filtered[0].Name())

	res, _ := user.IsFileAllowed("/dir1/vdir1/file.txt")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir1/vdir1/sub/file.txt")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir1/vdir1/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir1/vdir1/sub/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/dir1/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/dir1/sub/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir4/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir4/dir1/sub/file.jpg")
	assert.False(t, res)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir4")
	require.Len(t, filtered, 0)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir4/vdir2/sub")
	require.Len(t, filtered, 0)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}

	filtered = getFilteredInfo(dirContents, "/dir2")
	assert.Len(t, filtered, 2)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}

	filtered = getFilteredInfo(dirContents, "/dir4")
	assert.Len(t, filtered, 0)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
	}

	filtered = getFilteredInfo(dirContents, "/dir4/sub")
	assert.Len(t, filtered, 0)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("vdir3.jpg", false, 123, time.Now(), false),
	}

	filtered = getFilteredInfo(dirContents, "/dir1")
	assert.Len(t, filtered, 5)

	filtered = getFilteredInfo(dirContents, "/dir2")
	if assert.Len(t, filtered, 1) {
		assert.True(t, filtered[0].IsDir())
	}

	user.VirtualFolders = nil
	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("vdir3.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir1")
	assert.Len(t, filtered, 2)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("vdir3.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir2")
	if assert.Len(t, filtered, 1) {
		assert.False(t, filtered[0].IsDir())
	}

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("vdir3.jpg", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir2")
	if assert.Len(t, filtered, 2) {
		assert.False(t, filtered[0].IsDir())
		assert.False(t, filtered[1].IsDir())
	}

	user.VirtualFolders = virtualFolders
	user.Filters = filters
	filtered = getFilteredInfo(nil, "/dir1")
	assert.Len(t, filtered, 3)
	filtered = getFilteredInfo(nil, "/dir2")
	assert.Len(t, filtered, 1)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jPg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("vdir3.jpg", false, 456, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir2")
	assert.Len(t, filtered, 2)

	user = dataprovider.User{
		Filters: dataprovider.UserFilters{
			BaseUserFilters: sdk.BaseUserFilters{
				FilePatterns: []sdk.PatternsFilter{
					{
						Path:            "/dir3",
						AllowedPatterns: []string{"ic35"},
						DeniedPatterns:  []string{"*"},
						DenyPolicy:      sdk.DenyPolicyHide,
					},
				},
			},
		},
	}
	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("vdir3.jpg", false, 456, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3")
	assert.Len(t, filtered, 0)

	dirContents = nil
	for i := range 100 {
		dirContents = append(dirContents, vfs.NewFileInfo(fmt.Sprintf("ic%02d", i), i%2 == 0, int64(i), time.Now(), false))
	}
	dirContents = append(dirContents, vfs.NewFileInfo("ic350", false, 123, time.Now(), false))
	dirContents = append(dirContents, vfs.NewFileInfo(".ic35", false, 123, time.Now(), false))
	dirContents = append(dirContents, vfs.NewFileInfo("ic35.", false, 123, time.Now(), false))
	dirContents = append(dirContents, vfs.NewFileInfo("*ic35", false, 123, time.Now(), false))
	dirContents = append(dirContents, vfs.NewFileInfo("ic35*", false, 123, time.Now(), false))
	dirContents = append(dirContents, vfs.NewFileInfo("ic35.*", false, 123, time.Now(), false))
	dirContents = append(dirContents, vfs.NewFileInfo("file.jpg", false, 123, time.Now(), false))

	filtered = getFilteredInfo(dirContents, "/dir3")
	require.Len(t, filtered, 1)
	assert.Equal(t, "ic35", filtered[0].Name())

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic36")
	require.Len(t, filtered, 0)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35")
	require.Len(t, filtered, 3)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35/sub")
	require.Len(t, filtered, 3)

	res, _ = user.IsFileAllowed("/dir3/file.txt")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35a")
	assert.False(t, res)
	res, policy := user.IsFileAllowed("/dir3/ic35a/file")
	assert.False(t, res)
	assert.Equal(t, sdk.DenyPolicyHide, policy)
	res, _ = user.IsFileAllowed("/dir3/ic35")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/file.txt")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub/file.txt")
	assert.True(t, res)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35/sub")
	require.Len(t, filtered, 3)

	user.Filters.FilePatterns = append(user.Filters.FilePatterns, sdk.PatternsFilter{
		Path:            "/dir3/ic35/sub1",
		AllowedPatterns: []string{"*.jpg"},
		DenyPolicy:      sdk.DenyPolicyDefault,
	})
	user.Filters.FilePatterns = append(user.Filters.FilePatterns, sdk.PatternsFilter{
		Path:           "/dir3/ic35/sub2",
		DeniedPatterns: []string{"*.jpg"},
		DenyPolicy:     sdk.DenyPolicyHide,
	})

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35/sub1")
	require.Len(t, filtered, 3)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35/sub2")
	require.Len(t, filtered, 2)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35/sub2/sub1")
	require.Len(t, filtered, 2)

	res, _ = user.IsFileAllowed("/dir3/ic35/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/file.txt")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub/dir/file.txt")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub/dir/file.jpg")
	assert.True(t, res)

	res, _ = user.IsFileAllowed("/dir3/ic35/sub1/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub1/file.txt")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub1/sub/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub1/sub2/file.txt")
	assert.False(t, res)

	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/file.txt")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/sub/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/sub1/file.txt")
	assert.True(t, res)

	user.Filters.FilePatterns = append(user.Filters.FilePatterns, sdk.PatternsFilter{
		Path:           "/dir3/ic35",
		DeniedPatterns: []string{"*.txt"},
		DenyPolicy:     sdk.DenyPolicyHide,
	})
	res, _ = user.IsFileAllowed("/dir3/ic35/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/file.txt")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/adir/sub/file.jpg")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/adir/file.txt")
	assert.False(t, res)

	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/file.txt")
	assert.True(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/sub/file.jpg")
	assert.False(t, res)
	res, _ = user.IsFileAllowed("/dir3/ic35/sub2/sub1/file.txt")
	assert.True(t, res)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35")
	require.Len(t, filtered, 1)

	dirContents = []os.FileInfo{
		vfs.NewFileInfo("file1.jpg", false, 123, time.Now(), false),
		vfs.NewFileInfo("file1.txt", false, 123, time.Now(), false),
		vfs.NewFileInfo("file2.txt", false, 123, time.Now(), false),
	}
	filtered = getFilteredInfo(dirContents, "/dir3/ic35/abc")
	require.Len(t, filtered, 1)
}

func TestCheckCopyPermissions(t *testing.T) {
	allPerms := []string{dataprovider.PermAny}
	noDownload := []string{dataprovider.PermListItems, dataprovider.PermUpload, dataprovider.PermCopy}
	noCopy := []string{dataprovider.PermListItems, dataprovider.PermUpload, dataprovider.PermDownload}

	testCases := []struct {
		name        string
		permissions map[string][]string
		patterns    []sdk.PatternsFilter
		source      string
		target      string
		expected    error
	}{
		{
			name:        "all permissions, no patterns",
			permissions: map[string][]string{"/": allPerms},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
		},
		{
			name:        "no copy permission on the source dir",
			permissions: map[string][]string{"/": allPerms, "/src": noCopy},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
			expected:    os.ErrPermission,
		},
		{
			name:        "no copy permission on the target dir",
			permissions: map[string][]string{"/": allPerms, "/dst": noCopy},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
			expected:    os.ErrPermission,
		},
		{
			name:        "no download permission on the source dir",
			permissions: map[string][]string{"/": allPerms, "/src": noDownload},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
			expected:    os.ErrPermission,
		},
		{
			name:        "glob permission key matching the file only",
			permissions: map[string][]string{"/": allPerms, "/src/*": noCopy},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
		},
		{
			name:        "glob permission key matching the source dir",
			permissions: map[string][]string{"/": allPerms, "/sr*": noCopy},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
			expected:    os.ErrPermission,
		},
		{
			name:        "download permission is not required on the target dir",
			permissions: map[string][]string{"/": allPerms, "/dst": noDownload},
			source:      "/src/file.txt",
			target:      "/dst/file.txt",
		},
		{
			name:        "denied source, default policy",
			permissions: map[string][]string{"/": allPerms},
			patterns: []sdk.PatternsFilter{
				{Path: "/", DeniedPatterns: []string{"*.dat"}, DenyPolicy: sdk.DenyPolicyDefault},
			},
			source:   "/src/report.dat",
			target:   "/dst/report.txt",
			expected: os.ErrPermission,
		},
		{
			name:        "denied source, hide policy",
			permissions: map[string][]string{"/": allPerms},
			patterns: []sdk.PatternsFilter{
				{Path: "/", DeniedPatterns: []string{"*.dat"}, DenyPolicy: sdk.DenyPolicyHide},
			},
			source:   "/src/report.dat",
			target:   "/dst/report.txt",
			expected: os.ErrNotExist,
		},
		{
			name:        "hidden source parent dir",
			permissions: map[string][]string{"/": allPerms},
			patterns: []sdk.PatternsFilter{
				{Path: "/", DeniedPatterns: []string{"hidden"}, DenyPolicy: sdk.DenyPolicyHide},
			},
			source:   "/hidden/file.txt",
			target:   "/dst/file.txt",
			expected: os.ErrNotExist,
		},
		{
			// the hide policy is not forwarded for a path being written
			name:        "denied target, hide policy",
			permissions: map[string][]string{"/": allPerms},
			patterns: []sdk.PatternsFilter{
				{Path: "/", DeniedPatterns: []string{"*.dat"}, DenyPolicy: sdk.DenyPolicyHide},
			},
			source:   "/src/file.txt",
			target:   "/dst/report.dat",
			expected: os.ErrPermission,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			user := dataprovider.User{
				BaseUser: sdk.BaseUser{
					Username:    "user",
					HomeDir:     filepath.Clean(os.TempDir()),
					Permissions: tc.permissions,
				},
			}
			user.Filters.FilePatterns = tc.patterns
			conn := NewBaseConnection("", ProtocolHTTP, "", "", user)
			err := conn.checkCopyPermissions(tc.source, tc.target)
			if tc.expected == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, tc.expected)
			}
		})
	}
}

func TestFilePatternsDirNameScope(t *testing.T) {
	newUser := func(patterns []sdk.PatternsFilter) dataprovider.User {
		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    userTestUsername,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		user.Filters.FilePatterns = patterns
		return user
	}

	user := newUser([]sdk.PatternsFilter{
		{Path: "/", DeniedPatterns: []string{"reports"}, DenyPolicy: sdk.DenyPolicyHide},
		{Path: "/reports", DeniedPatterns: []string{"*.exe"}, DenyPolicy: sdk.DenyPolicyHide},
	})
	// the filter on /reports describes its entries, the name is denied by the one on /
	ok, policy := user.IsFileAllowed("/reports/a.txt")
	assert.False(t, ok)
	assert.Equal(t, sdk.DenyPolicyHide, policy)
	ok, _ = user.IsFileAllowed("/reports/sub/a.txt")
	assert.False(t, ok)
	ok, _ = user.IsFileAllowed("/other/a.txt")
	assert.True(t, ok)

	// the same holds for an allowed list: the subdirectory name must match the
	// patterns of its parent to stay reachable
	user = newUser([]sdk.PatternsFilter{
		{Path: "/", AllowedPatterns: []string{"*.txt"}, DenyPolicy: sdk.DenyPolicyHide},
		{Path: "/docs", AllowedPatterns: []string{"*.pdf"}, DenyPolicy: sdk.DenyPolicyHide},
	})
	ok, _ = user.IsFileAllowed("/docs/a.pdf")
	assert.False(t, ok, "the name docs does not match the patterns defined on /")
	ok, _ = user.IsFileAllowed("/a.txt")
	assert.True(t, ok)

	// listing the name of docs on / follows the same rule
	user = newUser([]sdk.PatternsFilter{
		{Path: "/", AllowedPatterns: []string{"*.txt", "docs"}, DenyPolicy: sdk.DenyPolicyHide},
		{Path: "/docs", AllowedPatterns: []string{"*.pdf"}, DenyPolicy: sdk.DenyPolicyHide},
	})
	ok, _ = user.IsFileAllowed("/docs/a.pdf")
	assert.True(t, ok)
	ok, _ = user.IsFileAllowed("/docs/a.txt")
	assert.False(t, ok)
}

func TestRenameFilePatternsScope(t *testing.T) {
	homeDir := filepath.Join(os.TempDir(), "renamescope")

	var conn *BaseConnection
	setup := func(patterns []sdk.PatternsFilter) *BaseConnection {
		if conn != nil {
			assert.NoError(t, conn.CloseFS())
		}
		err := os.RemoveAll(homeDir)
		assert.NoError(t, err)
		err = os.MkdirAll(filepath.Join(homeDir, "alpha", "sub"), os.ModePerm)
		assert.NoError(t, err)
		err = os.WriteFile(filepath.Join(homeDir, "alpha", "report.dat"), []byte("k"), 0o600)
		assert.NoError(t, err)
		err = os.WriteFile(filepath.Join(homeDir, "alpha", "doc.txt"), []byte("d"), 0o600)
		assert.NoError(t, err)

		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    userTestUsername,
				HomeDir:     homeDir,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		user.Filters.FilePatterns = patterns
		conn = NewBaseConnection("", ProtocolHTTP, "", "", user)
		return conn
	}
	scoped := []sdk.PatternsFilter{
		{Path: "/alpha", DeniedPatterns: []string{"*.dat"}},
	}

	// the denied file cannot be moved out directly
	conn = setup(scoped)
	assert.ErrorIs(t, conn.Rename("/alpha/report.dat", "/report.dat"), os.ErrPermission)
	assert.ErrorIs(t, conn.Rename("/alpha", "/beta"), os.ErrPermission)
	_, err := os.Stat(filepath.Join(homeDir, "beta"))
	assert.True(t, os.IsNotExist(err), "a refused rename moves nothing")
	assert.ErrorIs(t, conn.Rename("/alpha", "/alpha2"), os.ErrPermission)
	// a rename that keeps the same filter in scope is still allowed
	assert.NoError(t, conn.Rename("/alpha/doc.txt", "/alpha/doc2.txt"))
	assert.NoError(t, conn.Rename("/alpha/sub", "/alpha/sub2"))

	conn = setup([]sdk.PatternsFilter{
		{Path: "/", DeniedPatterns: []string{"*.dat"}},
		{Path: "/alpha", AllowedPatterns: []string{"*"}},
	})
	assert.ErrorIs(t, conn.Rename("/alpha", "/beta"), os.ErrPermission)

	conn = setup([]sdk.PatternsFilter{
		{Path: "/alpha", DeniedPatterns: []string{"*.bin"}},
	})
	assert.ErrorIs(t, conn.Rename("/alpha", "/beta"), os.ErrPermission)
	_, err = os.Stat(filepath.Join(homeDir, "beta"))
	assert.True(t, os.IsNotExist(err), "a refused rename moves nothing")
	// the entries stay reachable where they are
	for _, name := range []string{"report.dat", "doc.txt"} {
		_, err = os.Stat(filepath.Join(homeDir, "alpha", name))
		assert.NoError(t, err, name)
	}

	conn = setup(nil)
	assert.NoError(t, conn.Rename("/alpha", "/beta"))
	conn = setup([]sdk.PatternsFilter{{Path: "/", DeniedPatterns: []string{"*.dat"}}})
	assert.NoError(t, conn.Rename("/alpha", "/beta"))
	// a filter defined below both paths governs neither of them
	conn = setup([]sdk.PatternsFilter{{Path: "/other/sub", DeniedPatterns: []string{"*.dat"}}})
	assert.NoError(t, conn.Rename("/alpha", "/beta"))

	assert.NoError(t, conn.CloseFS())
	err = os.RemoveAll(homeDir)
	assert.NoError(t, err)
}

func TestHiddenVirtualFolderStat(t *testing.T) {
	mappedPath := filepath.Join(os.TempDir(), "vdirhidden")
	homeDir := filepath.Join(os.TempDir(), "homehidden")
	err := os.MkdirAll(mappedPath, os.ModePerm)
	assert.NoError(t, err)
	err = os.MkdirAll(homeDir, os.ModePerm)
	assert.NoError(t, err)

	var conn *BaseConnection
	newConn := func(patterns []sdk.PatternsFilter) *BaseConnection {
		if conn != nil {
			assert.NoError(t, conn.CloseFS())
		}
		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    userTestUsername,
				HomeDir:     homeDir,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		user.VirtualFolders = append(user.VirtualFolders, vfs.VirtualFolder{
			BaseVirtualFolder: vfs.BaseVirtualFolder{MappedPath: mappedPath},
			VirtualPath:       "/1/2/vdir",
			QuotaFiles:        -1,
			QuotaSize:         -1,
		})
		user.Filters.FilePatterns = patterns
		conn = NewBaseConnection("", ProtocolHTTP, "", "", user)
		return conn
	}
	statErr := func(conn *BaseConnection, virtualPath string) error {
		_, err := conn.DoStat(virtualPath, 0, true)
		return err
	}
	listErr := func(conn *BaseConnection, virtualPath string) error {
		lister, err := conn.ListDir(virtualPath)
		if lister != nil {
			lister.Close()
		}
		return err
	}

	// no filters: every mount path segment resolves even if it does not exist
	// on the filesystem, this is why the shortcut exists
	conn = newConn(nil)
	for _, p := range []string{"/1", "/1/2", "/1/2/vdir"} {
		assert.NoError(t, statErr(conn, p), p)
	}
	assert.NoError(t, listErr(conn, "/1/2/vdir"))

	// the mount point is hidden: stat and list report it as missing, the
	// segments above it are unaffected
	conn = newConn([]sdk.PatternsFilter{
		{Path: "/1/2", DeniedPatterns: []string{"vdir"}, DenyPolicy: sdk.DenyPolicyHide},
	})
	assert.ErrorIs(t, statErr(conn, "/1/2/vdir"), os.ErrNotExist)
	assert.ErrorIs(t, listErr(conn, "/1/2/vdir"), os.ErrNotExist)
	assert.NoError(t, statErr(conn, "/1"))
	assert.NoError(t, statErr(conn, "/1/2"))

	// an outer segment is hidden: the whole mount path is missing
	conn = newConn([]sdk.PatternsFilter{
		{Path: "/", DeniedPatterns: []string{"1"}, DenyPolicy: sdk.DenyPolicyHide},
	})
	for _, p := range []string{"/1", "/1/2", "/1/2/vdir"} {
		assert.ErrorIs(t, statErr(conn, p), os.ErrNotExist, p)
		assert.ErrorIs(t, listErr(conn, p), os.ErrNotExist, p)
	}

	// the default policy does not hide anything: the mount stays reachable
	conn = newConn([]sdk.PatternsFilter{
		{Path: "/1/2", DeniedPatterns: []string{"vdir"}, DenyPolicy: sdk.DenyPolicyDefault},
	})
	assert.NoError(t, statErr(conn, "/1/2/vdir"))
	assert.NoError(t, listErr(conn, "/1/2/vdir"))

	assert.NoError(t, conn.CloseFS())
	err = os.RemoveAll(mappedPath)
	assert.NoError(t, err)
	err = os.RemoveAll(homeDir)
	assert.NoError(t, err)
}

func TestServerSideCopyWriteChecks(t *testing.T) {
	newConn := func(perms []string) *BaseConnection {
		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    userTestUsername,
				HomeDir:     filepath.Clean(os.TempDir()),
				Permissions: map[string][]string{"/": perms},
			},
			FsConfig: vfs.Filesystem{
				Provider: sdk.S3FilesystemProvider,
				S3Config: vfs.S3FsConfig{
					BaseS3FsConfig: sdk.BaseS3FsConfig{
						Bucket:    "buck",
						Region:    "us-east-1",
						AccessKey: "key",
					},
					AccessSecret: kms.NewPlainSecret("s3secret"),
				},
			},
		}
		return NewBaseConnection(xid.New().String(), ProtocolHTTP, "", "", user)
	}
	srcInfo := vfs.NewFileInfo("a.txt", false, 100, time.Now(), false)
	dstInfo := vfs.NewFileInfo("b.txt", false, 10, time.Now(), false)

	// the target exists: the overwrite permission is required, upload is not enough
	conn := newConn([]string{dataprovider.PermListItems, dataprovider.PermDownload,
		dataprovider.PermUpload, dataprovider.PermCopy})
	assert.ErrorIs(t, conn.copyFile("/a.txt", "/b.txt", srcInfo, dstInfo), os.ErrPermission)

	// the target does not exist: the upload permission is required, overwrite is not enough
	conn = newConn([]string{dataprovider.PermListItems, dataprovider.PermDownload,
		dataprovider.PermOverwrite, dataprovider.PermCopy})
	assert.ErrorIs(t, conn.copyFile("/a.txt", "/b.txt", srcInfo, nil), os.ErrPermission)
}

func TestServerSideCopyError(t *testing.T) {
	var copyRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			copyRequests.Add(1)
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     filepath.Clean(os.TempDir()),
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
		FsConfig: vfs.Filesystem{
			Provider: sdk.AzureBlobFilesystemProvider,
			AzBlobConfig: vfs.AzBlobFsConfig{
				SASURL: kms.NewPlainSecret(server.URL + "/account/container?sv=2021-08-06&sr=c&sp=racwdl&sig=c2VjcmV0"),
			},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolHTTP, "", "", user)
	srcInfo := vfs.NewFileInfo("a.txt", false, 100, time.Now(), false)
	err := conn.copyFile("/a.txt", "/b.txt", srcInfo, nil)
	assert.ErrorIs(t, err, ErrGenericFailure)
	assert.Equal(t, ErrGenericFailure.Error(), err.Error())
	assert.Equal(t, int32(1), copyRequests.Load())
	assert.NoError(t, conn.CloseFS())
}

func TestServerSideCopyMissingParent(t *testing.T) {
	var mu sync.Mutex
	keys := map[string]bool{"a.txt": true, "dir/b.txt": true}
	hasKey := func(key string) bool {
		mu.Lock()
		defer mu.Unlock()

		return keys[key]
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/buck"), "/")
		switch {
		case r.Method == http.MethodHead && keys[key]:
			w.Header().Set("Content-Length", "4")
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		case r.Method == http.MethodGet && key == "":
			prefix := r.URL.Query().Get("prefix")
			fmt.Fprint(w, "<ListBucketResult>")
			for k := range keys {
				if strings.HasPrefix(k, prefix) {
					fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>4</Size></Contents>", k)
				}
			}
			fmt.Fprint(w, "</ListBucketResult>")
		case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
			keys[key] = true
			fmt.Fprint(w, "<CopyObjectResult><ETag>etag</ETag></CopyObjectResult>")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	newConn := func(perms ...string) *BaseConnection {
		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    userTestUsername,
				HomeDir:     filepath.Clean(os.TempDir()),
				Permissions: map[string][]string{"/": perms},
			},
			FsConfig: vfs.Filesystem{
				Provider: sdk.S3FilesystemProvider,
				S3Config: vfs.S3FsConfig{
					BaseS3FsConfig: sdk.BaseS3FsConfig{
						Bucket:         "buck",
						Region:         "us-east-1",
						Endpoint:       server.URL,
						ForcePathStyle: true,
						AccessKey:      "key",
					},
					AccessSecret: kms.NewPlainSecret("s3secret"),
				},
			},
		}
		return NewBaseConnection(xid.New().String(), ProtocolHTTP, "", "", user)
	}

	conn := newConn(dataprovider.PermListItems, dataprovider.PermDownload, dataprovider.PermUpload,
		dataprovider.PermOverwrite, dataprovider.PermCopy)
	// the missing parent directory is not created without the create_dirs permission
	assert.ErrorIs(t, conn.Copy("/a.txt", "/missing/a.txt"), os.ErrNotExist)
	assert.ErrorIs(t, conn.Copy("/a.txt", "/dir/missing/a.txt"), os.ErrNotExist)
	assert.ErrorIs(t, conn.Copy("/dir", "/missing"), os.ErrPermission)
	assert.False(t, hasKey("missing/a.txt"))
	assert.False(t, hasKey("dir/missing/a.txt"))
	assert.False(t, hasKey("missing/b.txt"))
	// the parent directory exists
	assert.NoError(t, conn.Copy("/a.txt", "/c.txt"))
	assert.True(t, hasKey("c.txt"))
	assert.NoError(t, conn.Copy("/a.txt", "/dir/a.txt"))
	assert.True(t, hasKey("dir/a.txt"))
	// the target exists
	assert.NoError(t, conn.Copy("/a.txt", "/dir/b.txt"))
	assert.NoError(t, conn.CloseFS())

	conn = newConn(dataprovider.PermAny)
	assert.NoError(t, conn.Copy("/a.txt", "/missing/a.txt"))
	assert.True(t, hasKey("missing/a.txt"))
	assert.NoError(t, conn.CloseFS())
}

func TestRecursiveRenameHiddenEntry(t *testing.T) {
	homeDir := filepath.Join(os.TempDir(), "renamewalk")
	err := os.RemoveAll(homeDir)
	assert.NoError(t, err)
	err = os.MkdirAll(filepath.Join(homeDir, "alpha"), os.ModePerm)
	assert.NoError(t, err)
	err = os.WriteFile(filepath.Join(homeDir, "alpha", "a.dat"), []byte("a"), 0o600)
	assert.NoError(t, err)

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: userTestUsername,
			HomeDir:  homeDir,
			Permissions: map[string][]string{"/": {
				dataprovider.PermListItems, dataprovider.PermDownload, dataprovider.PermUpload,
				dataprovider.PermRenameDirs, dataprovider.PermCreateDirs, dataprovider.PermDelete,
			}},
		},
	}
	user.Filters.FilePatterns = []sdk.PatternsFilter{
		{Path: "/", DeniedPatterns: []string{"*.dat"}, DenyPolicy: sdk.DenyPolicyHide},
	}
	conn := NewBaseConnection("", ProtocolHTTP, "", "", user)
	assert.ErrorIs(t, conn.Rename("/alpha", "/gamma"), os.ErrPermission)
	_, err = os.Stat(filepath.Join(homeDir, "alpha", "a.dat"))
	assert.NoError(t, err)
	_, err = os.Stat(filepath.Join(homeDir, "gamma"))
	assert.True(t, os.IsNotExist(err), "nothing is moved")

	// the filesystem holds the home dir open until it is closed
	assert.NoError(t, conn.CloseFS())
	err = os.RemoveAll(homeDir)
	assert.NoError(t, err)
}

func TestStatForOngoingTransfers(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: xid.New().String(),
			Password: xid.New().String(),
			HomeDir:  filepath.Clean(os.TempDir()),
			Status:   1,
			Permissions: map[string][]string{
				"/": {"*"},
			},
		},
	}
	fileName := xid.New().String() + ".txt"
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	tr := NewBaseTransfer(nil, conn, nil, filepath.Join(os.TempDir(), fileName), filepath.Join(os.TempDir(), fileName),
		"/"+fileName, TransferUpload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	_, err := conn.DoStat("/"+fileName, 0, false)
	assert.NoError(t, err)
	err = tr.Close()
	assert.NoError(t, err)
	tr = NewBaseTransfer(nil, conn, nil, filepath.Join(os.TempDir(), fileName), filepath.Join(os.TempDir(), fileName),
		"/"+fileName, TransferDownload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	_, err = conn.DoStat("/"+fileName, 0, false)
	assert.Error(t, err)
	err = tr.Close()
	assert.NoError(t, err)
	err = conn.CloseFS()
	assert.NoError(t, err)
}

func TestListerAt(t *testing.T) {
	dir := t.TempDir()
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "u",
			Password: "p",
			HomeDir:  dir,
			Status:   1,
			Permissions: map[string][]string{
				"/": {"*"},
			},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	lister, err := conn.ListDir("/")
	require.NoError(t, err)
	files, err := lister.Next(1)
	require.ErrorIs(t, err, io.EOF)
	require.Len(t, files, 0)
	err = lister.Close()
	require.NoError(t, err)

	conn.User.VirtualFolders = []vfs.VirtualFolder{
		{
			VirtualPath: "p1",
		},
		{
			VirtualPath: "p2",
		},
		{
			VirtualPath: "p3",
		},
	}
	lister, err = conn.ListDir("/")
	require.NoError(t, err)
	files, err = lister.Next(2)
	// virtual directories exceeds the limit
	require.ErrorIs(t, err, io.EOF)
	require.Len(t, files, 3)
	files, err = lister.Next(2)
	require.ErrorIs(t, err, io.EOF)
	require.Len(t, files, 0)
	_, err = lister.Next(-1)
	require.ErrorContains(t, err, conn.GetGenericError(err).Error())
	err = lister.Close()
	require.NoError(t, err)

	lister, err = conn.ListDir("/")
	require.NoError(t, err)
	_, err = lister.ListAt(nil, 0)
	require.ErrorContains(t, err, "zero size")
	err = lister.Close()
	require.NoError(t, err)

	for i := range 100 {
		f, err := os.Create(filepath.Join(dir, strconv.Itoa(i)))
		require.NoError(t, err)
		err = f.Close()
		require.NoError(t, err)
	}
	lister, err = conn.ListDir("/")
	require.NoError(t, err)
	files = make([]os.FileInfo, 18)
	n, err := lister.ListAt(files, 0)
	require.NoError(t, err)
	require.Equal(t, 18, n)
	n, err = lister.ListAt(files, 0)
	require.NoError(t, err)
	require.Equal(t, 18, n)
	files = make([]os.FileInfo, 100)
	n, err = lister.ListAt(files, 0)
	require.NoError(t, err)
	require.Equal(t, 64+3, n)
	n, err = lister.ListAt(files, 0)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 0, n)
	n, err = lister.ListAt(files, 0)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 0, n)
	err = lister.Close()
	require.NoError(t, err)
	n, err = lister.ListAt(files, 0)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, io.EOF)
	require.Equal(t, 0, n)
	lister, err = conn.ListDir("/")
	require.NoError(t, err)
	lister.Prepend(vfs.NewFileInfo("..", true, 0, time.Unix(0, 0), false))
	lister.Prepend(vfs.NewFileInfo(".", true, 0, time.Unix(0, 0), false))
	files = make([]os.FileInfo, 1)
	n, err = lister.ListAt(files, 0)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	assert.Equal(t, ".", files[0].Name())
	files = make([]os.FileInfo, 2)
	n, err = lister.ListAt(files, 0)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	assert.Equal(t, "..", files[0].Name())
	vfolders := []string{files[1].Name()}
	files = make([]os.FileInfo, 200)
	n, err = lister.ListAt(files, 0)
	require.NoError(t, err)
	require.Equal(t, 102, n)
	vfolders = append(vfolders, files[0].Name())
	vfolders = append(vfolders, files[1].Name())
	assert.Contains(t, vfolders, "p1")
	assert.Contains(t, vfolders, "p2")
	assert.Contains(t, vfolders, "p3")
	err = lister.Close()
	require.NoError(t, err)
	// on Windows the open root would prevent the TempDir cleanup
	err = conn.CloseFS()
	require.NoError(t, err)
}

func TestGetFsAndResolvedPath(t *testing.T) {
	homeDir := filepath.Join(os.TempDir(), "home_test")
	localVdir := filepath.Join(os.TempDir(), "local_mount_test")

	err := os.MkdirAll(homeDir, 0777)
	require.NoError(t, err)
	err = os.MkdirAll(localVdir, 0777)
	require.NoError(t, err)

	t.Cleanup(func() {
		os.RemoveAll(homeDir)
		os.RemoveAll(localVdir)
	})

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: xid.New().String(),
			Status:   1,
			HomeDir:  homeDir,
		},
		VirtualFolders: []vfs.VirtualFolder{
			{
				BaseVirtualFolder: vfs.BaseVirtualFolder{
					Name:       "s3",
					MappedPath: "",
					FsConfig: vfs.Filesystem{
						Provider: sdk.S3FilesystemProvider,
						S3Config: vfs.S3FsConfig{
							BaseS3FsConfig: sdk.BaseS3FsConfig{
								Bucket: "my-test-bucket",
								Region: "us-east-1",
							},
						},
					},
				},
				VirtualPath: "/s3",
			},
			{
				BaseVirtualFolder: vfs.BaseVirtualFolder{
					Name:       "local",
					MappedPath: localVdir,
					FsConfig: vfs.Filesystem{
						Provider: sdk.LocalFilesystemProvider,
					},
				},
				VirtualPath: "/local",
			},
		},
	}

	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)

	tests := []struct {
		name                 string
		inputVirtualPath     string
		expectedFsType       string
		expectedPhyPath      string // The resolved path on the target FS
		expectedRelativePath string
	}{
		{
			name:                 "Root File",
			inputVirtualPath:     "/file.txt",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(homeDir, "file.txt"),
			expectedRelativePath: "/file.txt",
		},
		{
			name:                 "Standard S3 File",
			inputVirtualPath:     "/s3/image.png",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "image.png",
			expectedRelativePath: "/s3/image.png",
		},
		{
			name:                 "Standard Local Mount File",
			inputVirtualPath:     "/local/config.json",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(localVdir, "config.json"),
			expectedRelativePath: "/local/config.json",
		},

		{
			name:                 "Backslash Separator -> Should hit S3",
			inputVirtualPath:     "\\s3\\doc.txt",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "doc.txt",
			expectedRelativePath: "/s3/doc.txt",
		},
		{
			name:                 "Mixed Separators -> Should hit Local Mount",
			inputVirtualPath:     "/local\\subdir/test.txt",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(localVdir, "subdir", "test.txt"),
			expectedRelativePath: "/local/subdir/test.txt",
		},
		{
			name:                 "Double Slash -> Should normalize and hit S3",
			inputVirtualPath:     "//s3//dir @1/data.csv",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "dir @1/data.csv",
			expectedRelativePath: "/s3/dir @1/data.csv",
		},

		{
			name:                 "Local Mount Traversal (Attempt to escape)",
			inputVirtualPath:     "/local/../../etc/passwd",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(homeDir, "/etc/passwd"),
			expectedRelativePath: "/etc/passwd",
		},
		{
			name:                 "Traversal Out of S3 (Valid)",
			inputVirtualPath:     "/s3/../../secret.txt",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(homeDir, "secret.txt"),
			expectedRelativePath: "/secret.txt",
		},
		{
			name:                 "Traversal Inside S3",
			inputVirtualPath:     "/s3/subdir/../image.png",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "image.png",
			expectedRelativePath: "/s3/image.png",
		},
		{
			name:                 "Mount Point Bypass -> Target Local Mount",
			inputVirtualPath:     "/s3\\..\\local\\secret.txt",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(localVdir, "secret.txt"),
			expectedRelativePath: "/local/secret.txt",
		},
		{
			name:                 "Dirty Relative Path (Your Case)",
			inputVirtualPath:     "test\\..\\..\\oops/file.txt",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(homeDir, "oops", "file.txt"),
			expectedRelativePath: "/oops/file.txt",
		},
		{
			name:                 "Relative Path targeting S3 (No leading slash)",
			inputVirtualPath:     "s3//sub/../image.png",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "image.png",
			expectedRelativePath: "/s3/image.png",
		},
		{
			name:                 "Windows Path starting with Backslash",
			inputVirtualPath:     "\\s3\\doc/dir\\doc.txt",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "doc/dir/doc.txt",
			expectedRelativePath: "/s3/doc/dir/doc.txt",
		},
		{
			name:                 "Filesystem Juggling (Relative)",
			inputVirtualPath:     "local/../s3/file.txt",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "file.txt",
			expectedRelativePath: "/s3/file.txt",
		},
		{
			name:                 "Triple Dot Filename (Valid Name)",
			inputVirtualPath:     "/...hidden/secret",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(homeDir, "...hidden", "secret"),
			expectedRelativePath: "/...hidden/secret",
		},
		{
			name:                 "Dot Slash Prefix",
			inputVirtualPath:     "./local/file.txt",
			expectedFsType:       "osfs",
			expectedPhyPath:      filepath.Join(localVdir, "file.txt"),
			expectedRelativePath: "/local/file.txt",
		},
		{
			name:                 "Root of Local Mount Exactly",
			inputVirtualPath:     "/local/",
			expectedFsType:       "osfs",
			expectedPhyPath:      localVdir,
			expectedRelativePath: "/local",
		},
		{
			name:                 "Root of S3 Mount Exactly",
			inputVirtualPath:     "/s3/",
			expectedFsType:       "S3Fs",
			expectedPhyPath:      "",
			expectedRelativePath: "/s3",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The input path is sanitized by the protocol handler
			// implementations before reaching GetFsAndResolvedPath.
			cleanInput := util.CleanPath(tc.inputVirtualPath)
			fs, resolvedPath, err := conn.GetFsAndResolvedPath(cleanInput)
			if assert.NoError(t, err, "did not expect error for path: %q, got: %v", tc.inputVirtualPath, err) {
				assert.Contains(t, fs.Name(), tc.expectedFsType,
					"routing error: input %q but expected fs %q, got %q", tc.inputVirtualPath, tc.expectedFsType, fs.Name())
				assert.Equal(t, tc.expectedPhyPath, resolvedPath,
					"resolution error: input %q resolved to %q expected %q", tc.inputVirtualPath, resolvedPath, tc.expectedPhyPath)
				relativePath := fs.GetRelativePath(resolvedPath)
				assert.Equal(t, tc.expectedRelativePath, relativePath,
					"relative path error, input %q, got %q, expected %q", tc.inputVirtualPath, tc.expectedRelativePath, relativePath)
			}
		})
	}
}

func TestOsFsGetRelativePath(t *testing.T) {
	homeDir := filepath.Join(os.TempDir(), "home_test")
	localVdir := filepath.Join(os.TempDir(), "local_mount_test")

	err := os.MkdirAll(homeDir, 0777)
	require.NoError(t, err)
	err = os.MkdirAll(localVdir, 0777)
	require.NoError(t, err)

	t.Cleanup(func() {
		os.RemoveAll(homeDir)
		os.RemoveAll(localVdir)
	})

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: xid.New().String(),
			Status:   1,
			HomeDir:  homeDir,
		},
		VirtualFolders: []vfs.VirtualFolder{
			{
				BaseVirtualFolder: vfs.BaseVirtualFolder{
					Name:       "local",
					MappedPath: localVdir,
					FsConfig: vfs.Filesystem{
						Provider: sdk.LocalFilesystemProvider,
					},
				},
				VirtualPath: "/local",
			},
		},
	}

	connID := xid.New().String()
	rootFs, err := user.GetFilesystemForPath("/", connID)
	require.NoError(t, err)

	localFs, err := user.GetFilesystemForPath("/local", connID)
	require.NoError(t, err)

	tests := []struct {
		name        string
		fs          vfs.Fs
		inputPath   string // The physical path to reverse-map
		expectedRel string // The expected virtual path
	}{
		{
			name:        "Root FS - Inside root",
			fs:          rootFs,
			inputPath:   filepath.Join(homeDir, "docs", "file.txt"),
			expectedRel: "/docs/file.txt",
		},
		{
			name:        "Root FS - Exact root directory",
			fs:          rootFs,
			inputPath:   homeDir,
			expectedRel: "/",
		},
		{
			name:        "Root FS - External absolute path (Jail to /)",
			fs:          rootFs,
			inputPath:   "/etc/passwd",
			expectedRel: "/",
		},
		{
			name:        "Root FS - Traversal escape (Jail to /)",
			fs:          rootFs,
			inputPath:   filepath.Join(homeDir, "..", "escaped.txt"),
			expectedRel: "/",
		},
		{
			name:        "Root FS - Valid file named with triple dots",
			fs:          rootFs,
			inputPath:   filepath.Join(homeDir, "..."),
			expectedRel: "/...",
		},
		{
			name:        "Local FS - Up path in dir",
			fs:          rootFs,
			inputPath:   homeDir + "/../" + filepath.Base(homeDir) + "/dir/test.txt",
			expectedRel: "/dir/test.txt",
		},

		{
			name:        "Local FS - Inside mount",
			fs:          localFs,
			inputPath:   filepath.Join(localVdir, "data", "config.json"),
			expectedRel: "/local/data/config.json",
		},
		{
			name:        "Local FS - Exact mount directory",
			fs:          localFs,
			inputPath:   localVdir,
			expectedRel: "/local",
		},
		{
			name:        "Local FS - External absolute path (Jail to /local)",
			fs:          localFs,
			inputPath:   "/var/log/syslog",
			expectedRel: "/local",
		},
		{
			name:        "Local FS - Traversal escape (Jail to /local)",
			fs:          localFs,
			inputPath:   filepath.Join(localVdir, "..", "..", "etc", "passwd"),
			expectedRel: "/local",
		},
		{
			name:        "Local FS - Partial prefix (Jail to /local)",
			fs:          localFs,
			inputPath:   localVdir + "_backup",
			expectedRel: "/local",
		},
		{
			name:        "Local FS - Relative traversal matching virual dir",
			fs:          localFs,
			inputPath:   localVdir + "/../" + filepath.Base(localVdir) + "/dir/test.txt",
			expectedRel: "/local/dir/test.txt",
		},
		{
			name:        "Local FS - Valid file starting with two dots",
			fs:          localFs,
			inputPath:   filepath.Join(localVdir, "..hidden_file.txt"),
			expectedRel: "/local/..hidden_file.txt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			actualRel := tc.fs.GetRelativePath(tc.inputPath)
			assert.Equal(t, tc.expectedRel, actualRel,
				"Failed mapping physical path %q on FS %q", tc.inputPath, tc.fs.Name())
		})
	}
}

func TestOsFsLinkTargetEscapes(t *testing.T) {
	linkTargetEscapes := func(target string) bool {
		return filepath.IsAbs(target) || filepath.VolumeName(target) != "" ||
			(len(target) > 0 && os.IsPathSeparator(target[0]))
	}

	assert.True(t, linkTargetEscapes("/etc/passwd"))
	assert.False(t, linkTargetEscapes("target"))
	assert.False(t, linkTargetEscapes("sub/target"))
	assert.False(t, linkTargetEscapes("../sibling/target"))
	assert.False(t, linkTargetEscapes(""))
	if runtime.GOOS == osWindows {
		for _, target := range []string{`\foo`, `/foo`, `C:foo`, `C:\foo`, `\\server\share\foo`} {
			assert.True(t, linkTargetEscapes(target), "target %q must be treated as an escape", target)
		}
		for _, target := range []string{`sub\target`, `..\sibling\target`, "target"} {
			assert.False(t, linkTargetEscapes(target), "relative target %q must not be treated as an escape", target)
		}
	}
}

func TestCopyFileOntoItself(t *testing.T) {
	homeDir := t.TempDir()
	content := []byte("original content")
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "dir"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "f1.txt"), content, 0666))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "dir", "f2.txt"), content, 0666))
	require.NoError(t, os.Link(filepath.Join(homeDir, "f1.txt"), filepath.Join(homeDir, "hardlink.txt")))
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	defer conn.CloseFS()
	assertContent := func(name string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(homeDir, name))
		require.NoError(t, err)
		assert.Equal(t, content, data)
	}

	err := conn.Copy("/f1.txt", "/hardlink.txt")
	assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
	assertContent("f1.txt")
	if err := os.Symlink("f1.txt", filepath.Join(homeDir, "lnk.txt")); err == nil {
		err = conn.Copy("/f1.txt", "/lnk.txt")
		assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
		assertContent("f1.txt")
	}
	// the contents of a directory onto one holding a hard link to an entry
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "linked"), os.ModePerm))
	require.NoError(t, os.Link(filepath.Join(homeDir, "dir", "f2.txt"), filepath.Join(homeDir, "linked", "f2.txt")))
	err = conn.Copy("/dir/", "/linked")
	assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
	assertContent(filepath.Join("dir", "f2.txt"))
	if _, err := os.Stat(filepath.Join(homeDir, "F1.TXT")); err == nil {
		// case-insensitive storage
		err = conn.Copy("/f1.txt", "/F1.TXT")
		assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
		assertContent("f1.txt")
		err = conn.Copy("/dir/", "/DIR")
		assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
		assertContent(filepath.Join("dir", "f2.txt"))
	}
	// a distinct target is still overwritten
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "other.txt"), []byte("other"), 0666))
	err = conn.Copy("/f1.txt", "/other.txt")
	require.NoError(t, err)
	assertContent("other.txt")
}

func TestRenameAcrossRootsOntoItself(t *testing.T) {
	homeDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "f.txt"), []byte("content"), 0666))
	// the folder reaches the home directory through a link
	mappedPath := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(homeDir, mappedPath); err != nil {
		t.Skipf("unable to create a symlink: %v", err)
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
		VirtualFolders: []vfs.VirtualFolder{
			{
				BaseVirtualFolder: vfs.BaseVirtualFolder{
					Name:       "alias",
					MappedPath: mappedPath,
				},
				VirtualPath: "/vf",
			},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	defer conn.CloseFS()

	err := conn.Rename("/f.txt", "/vf/f.txt")
	assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
	data, err := os.ReadFile(filepath.Join(homeDir, "f.txt"))
	require.NoError(t, err)
	assert.Equal(t, []byte("content"), data)
}

func TestCopyIntoItselfThroughFolder(t *testing.T) {
	homeDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "src", "a", "a", "a"), os.ModePerm))
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "dst"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "src", "f.txt"), []byte("content"), 0666))
	// a folder mounted inside the source reaches the copy target through a link
	mappedPath := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Join(homeDir, "dst"), mappedPath); err != nil {
		t.Skipf("unable to create a symlink: %v", err)
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
		VirtualFolders: []vfs.VirtualFolder{
			{
				BaseVirtualFolder: vfs.BaseVirtualFolder{
					Name:       "alias",
					MappedPath: mappedPath,
				},
				VirtualPath: "/src/m",
			},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	defer conn.CloseFS()

	err := conn.Copy("/src", "/dst")
	assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
	// the walk stops when it reaches the target
	_, err = os.Stat(filepath.Join(homeDir, "dst", "m", "m"))
	assert.True(t, os.IsNotExist(err), "unexpected error: %v", err)
	// a directory holding one named as its first level directory is compared and
	// copied; a new target, the folder keeps its root open on "dst"
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "out"), os.ModePerm))
	err = conn.Copy("/src/a", "/out")
	assert.NoError(t, err)
	_, err = os.Stat(filepath.Join(homeDir, "out", "a", "a", "a"))
	assert.NoError(t, err)
}

func TestCopyMirroredPathLink(t *testing.T) {
	homeDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "src", "x"), os.ModePerm))
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "dst"), os.ModePerm))
	// a link at the path checked for the copy target directory, dangling until the
	// copy creates it: the walk skips links, so the copy is not inside its source
	if err := os.Symlink(filepath.Join("..", "..", "dst", "x"), filepath.Join(homeDir, "src", "x", "x")); err != nil {
		t.Skipf("unable to create a symlink: %v", err)
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	defer conn.CloseFS()

	err := conn.Copy("/src/", "/dst")
	assert.NoError(t, err)
	info, err := os.Stat(filepath.Join(homeDir, "dst", "x"))
	if assert.NoError(t, err) {
		assert.True(t, info.IsDir())
	}
}

func TestCopyDirIntoItselfThroughAnotherName(t *testing.T) {
	homeDir := t.TempDir()
	// the directory the copy would create at the first level is already there
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "data", "t", "t"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "data", "t", "payload"), []byte("content"), 0666))
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	defer conn.CloseFS()

	assertRefused := func(source, target string) {
		t.Helper()
		err := conn.Copy(source, target)
		assert.ErrorIs(t, err, conn.GetOpUnsupportedError(), "%q -> %q", source, target)
		assert.NoFileExists(t, filepath.Join(homeDir, "data", "t", "t", "payload"), "%q -> %q", source, target)
		assert.NoDirExists(t, filepath.Join(homeDir, "data", "t", "t", "t"), "%q -> %q", source, target)
	}
	assertRefused("/data/", "/data/t")
	if err := os.Symlink("data", filepath.Join(homeDir, "lnk")); err == nil {
		// the target is below the source, the source is below the target
		assertRefused("/data/", "/lnk/t")
		assertRefused("/data", "/lnk/t")
		assertRefused("/lnk/t/", "/data")
	}
	if _, err := os.Stat(filepath.Join(homeDir, "DATA")); err == nil {
		// case-insensitive storage
		assertRefused("/data/", "/DATA/t")
		assertRefused("/DATA/", "/data/t")
	}
	// a distinct target is still copied
	err := conn.Copy("/data/", "/other")
	assert.NoError(t, err)
	assert.FileExists(t, filepath.Join(homeDir, "other", "t", "payload"))
	assert.DirExists(t, filepath.Join(homeDir, "other", "t", "t"))
}

func TestCheckCopyMoveOverlap(t *testing.T) {
	homeDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "dir"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "dir", "f"), []byte("data"), 0666))
	require.NoError(t, os.Link(filepath.Join(homeDir, "dir", "f"), filepath.Join(homeDir, "hardlink")))
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolWebDAV, "", "", user)
	defer conn.CloseFS()

	assertOverlap := func(source, target string, overlap bool) {
		t.Helper()
		err := conn.CheckCopyMoveOverlap(source, target)
		if overlap {
			assert.ErrorIs(t, err, conn.GetOpUnsupportedError(), "%q -> %q", source, target)
		} else {
			assert.NoError(t, err, "%q -> %q", source, target)
		}
	}
	for _, paths := range [][2]string{{"/dir/f", "/dir"}, {"/dir", "/dir/sub"}, {"/", "/dir"}} {
		assertOverlap(paths[0], paths[1], true)
	}
	assertOverlap("/dir/f", "/dir2", false)
	// another name of the same entry
	assertOverlap("/dir/f", "/hardlink", true)
	if err := os.Symlink("dir", filepath.Join(homeDir, "lnk")); err == nil {
		// a target below the source reached through a link, a source below the target
		assertOverlap("/dir", "/lnk/sub", true)
		assertOverlap("/lnk/f", "/dir", true)
		// a target link is replaced as an entry, what it points to is untouched
		assertOverlap("/dir/f", "/lnk", false)
	}
	// case variants overlap where the storage resolves them to one entry
	_, statErr := os.Stat(filepath.Join(homeDir, "DIR"))
	caseInsensitive := statErr == nil
	assertOverlap("/dir/f", "/DIR", caseInsensitive)
	assertOverlap("/dir", "/DIR/sub", caseInsensitive)
	assertOverlap("/dir/f", "/dir/F", caseInsensitive)
}

func TestCopySkipsNonRegularOntoExisting(t *testing.T) {
	homeDir := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "src"), os.ModePerm))
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "dst"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "f"), []byte("outside"), 0666))
	if err := os.Symlink(filepath.Join(outside, "f"), filepath.Join(homeDir, "src", "lnk")); err != nil {
		t.Skipf("unable to create a symlink: %v", err)
	}
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, "dst", "lnk"), []byte("existing"), 0666))
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	conn := NewBaseConnection(xid.New().String(), ProtocolSFTP, "", "", user)
	defer conn.CloseFS()
	// a link escaping the root is skipped as any non-regular entry, without
	// resolving its target for the same file check
	err := conn.Copy("/src/", "/dst")
	assert.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(homeDir, "dst", "lnk"))
	require.NoError(t, err)
	assert.Equal(t, []byte("existing"), data)
}

func TestRenameDirectoryOntoFile(t *testing.T) {
	root := filepath.Join(os.TempDir(), "renamedironfile")
	require.NoError(t, os.RemoveAll(root))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "adir"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(root, "afile"), []byte("f"), 0o600))
	defer os.RemoveAll(root)

	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir:     root,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	})
	err := conn.Rename("/adir", "/afile")
	assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
	assert.DirExists(t, filepath.Join(root, "adir"))
	assert.FileExists(t, filepath.Join(root, "afile"))
}

func TestPathLengthLimit(t *testing.T) {
	root := t.TempDir()
	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir:     root,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	})
	defer conn.CloseFS() //nolint:errcheck
	longPath := strings.Repeat("/a", util.MaxPathLength/2+1)
	err := conn.CheckParentDirs(longPath)
	assert.ErrorIs(t, err, conn.GetPermissionDeniedError())
	assert.NoDirExists(t, filepath.Join(root, "a"))
	err = conn.CheckCopyMoveOverlap("/src", longPath)
	assert.ErrorIs(t, err, conn.GetPermissionDeniedError())
	err = conn.CheckCopyMoveOverlap(longPath, "/dst")
	assert.ErrorIs(t, err, conn.GetPermissionDeniedError())
	err = conn.CreateDir(longPath)
	assert.ErrorIs(t, err, conn.GetPermissionDeniedError())
	_, err = conn.DoStat(longPath, 0, true)
	assert.ErrorIs(t, err, conn.GetNotExistError())
	err = conn.CheckParentDirs("/a/b/c")
	assert.NoError(t, err)
	assert.DirExists(t, filepath.Join(root, "a", "b", "c"))
}

func TestCreateDirExistingPath(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "dir"), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("f"), 0o600))
	for _, protocol := range []string{ProtocolSFTP, ProtocolSCP, ProtocolFTP, ProtocolWebDAV, ProtocolHTTP} {
		conn := NewBaseConnection("", protocol, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				HomeDir:     root,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		})
		for _, name := range []string{"/dir", "/file"} {
			err := conn.CreateDir(name)
			assert.ErrorIs(t, err, ErrExist, "protocol %s, path %q", protocol, name)
			if protocol == ProtocolSFTP {
				assert.ErrorIs(t, err, sftp.ErrSSHFxFailure, "path %q", name)
			}
		}
		assert.NoError(t, conn.CloseFS())
	}
}

func TestControlCharsInNewNames(t *testing.T) {
	root := t.TempDir()
	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir:     root,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	})
	defer conn.CloseFS() //nolint:errcheck
	require.NoError(t, os.WriteFile(filepath.Join(root, "file"), []byte("f"), 0o600))
	// the local filesystem refuses NUL by itself
	assert.False(t, conn.User.IsNewFileAllowed("/a\x00b"))
	assert.False(t, conn.User.IsNewFileAllowed("/dir/a\x00b"))
	assert.True(t, conn.User.IsNewFileAllowed("/a\x00b/c"))
	for _, name := range []string{"a\x01b", "a\nb", "a\x1fb", "a\x7fb"} {
		// on Windows stat refuses control characters before the name check
		assertStatDenied := func(err error) {
			if runtime.GOOS == osWindows && name != "a\x7fb" {
				assert.Error(t, err, "name %q", name)
				return
			}
			assert.ErrorIs(t, err, conn.GetPermissionDeniedError(), "name %q", name)
		}
		err := conn.CreateDir("/" + name)
		assert.ErrorIs(t, err, conn.GetPermissionDeniedError(), "name %q", name)
		err = conn.CheckParentDirs("/dir/" + name + "/sub")
		assertStatDenied(err)
		err = conn.Rename("/file", "/"+name)
		assert.ErrorIs(t, err, conn.GetPermissionDeniedError(), "name %q", name)
		err = conn.Copy("/file", "/"+name)
		assertStatDenied(err)
	}
	assert.FileExists(t, filepath.Join(root, "file"))
	if runtime.GOOS == osWindows {
		return
	}
	for _, name := range []string{"a\tb", "Icon\r"} {
		err := conn.CreateDir("/" + name)
		assert.NoError(t, err, "name %q", name)
		err = conn.Copy("/file", "/"+name+"/copy")
		assert.NoError(t, err, "name %q", name)
	}
	// existing entries are not affected
	require.NoError(t, os.WriteFile(filepath.Join(root, "a\x01b"), []byte("f"), 0o600))
	_, err := conn.DoStat("/a\x01b", 0, true)
	assert.NoError(t, err)
	err = conn.Rename("/a\x01b", "/renamed")
	assert.NoError(t, err)
}

func TestPermissionsPathLengthLimit(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir: t.TempDir(),
			Permissions: map[string][]string{
				"/":                    {dataprovider.PermAny},
				"/customers/*/private": {dataprovider.PermListItems},
			},
		},
	}
	conn := NewBaseConnection("", ProtocolSFTP, "", "", user)
	name := strings.Repeat("x", util.MaxPathLength/2)
	dir := "/customers/" + name + "/private"
	assert.Equal(t, []string{dataprovider.PermAny}, user.GetPermissionsForPath("/customers/"+name))
	assert.Equal(t, []string{dataprovider.PermListItems}, user.GetPermissionsForPath(dir))
	assert.Equal(t, []string{dataprovider.PermListItems}, user.GetPermissionsForPath(dir+"/a/b"))
	// no permissions are granted on the paths exceeding the maximum length
	longPath := dir + strings.Repeat("/a", util.MaxPathLength/4)
	assert.Empty(t, user.GetPermissionsForPath(longPath))
	assert.False(t, user.HasPerm(dataprovider.PermListItems, longPath))
	_, err := conn.ListDir(longPath)
	assert.ErrorIs(t, err, conn.GetPermissionDeniedError())
}

func TestOsFsWalkNonUTF8Name(t *testing.T) {
	if runtime.GOOS == osWindows || runtime.GOOS == "darwin" {
		t.Skip("non-UTF-8 names are not allowed by the filesystem")
	}
	homeDir := t.TempDir()
	dirPath := filepath.Join(homeDir, "\xff")
	require.NoError(t, os.Mkdir(dirPath, os.ModePerm))
	filePath := filepath.Join(dirPath, "f.txt")
	require.NoError(t, os.WriteFile(filePath, []byte("content"), 0666))
	fs := vfs.NewOsFs(xid.New().String(), homeDir, "", nil)
	defer fs.Close()

	var walked []string
	err := fs.Walk(homeDir, func(fsPath string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		walked = append(walked, fsPath)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{homeDir, dirPath, filePath}, walked)

	numFiles, size, err := fs.GetDirSize(homeDir)
	require.NoError(t, err)
	assert.Equal(t, 1, numFiles)
	assert.Equal(t, int64(7), size)
}

// mkdirWithLength creates nested directories whose path, relative to r, has the
// specified length and returns that path
func mkdirWithLength(t *testing.T, r *os.Root, length int) string {
	t.Helper()
	rel := ""
	for len(rel) < length {
		n := length - len(rel)
		if rel != "" {
			n--
		}
		if n > 250 {
			n = min(250, n-2)
		}
		rel = path.Join(rel, strings.Repeat("d", n))
		require.NoError(t, r.Mkdir(rel, os.ModePerm))
	}
	require.Len(t, rel, length)
	return rel
}

func TestOsFsWalkPathLengthLimit(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("this test is not available on Windows")
	}
	homeDir := t.TempDir()
	r, err := os.OpenRoot(homeDir)
	require.NoError(t, err)
	defer r.Close()

	maxLength := util.MaxPathLength + util.MaxFolderSubpathLength
	require.NoError(t, r.WriteFile("file", []byte("0123456789"), 0666))
	dir := mkdirWithLength(t, r, maxLength-2)
	// walked, longer than the virtual paths as in a folder with a sub-path
	require.NoError(t, r.WriteFile(path.Join(dir, "x"), []byte("abc"), 0666))

	fs := vfs.NewOsFs(xid.New().String(), homeDir, "", nil)
	defer fs.Close()

	fsDir := filepath.Join(homeDir, filepath.FromSlash(dir))
	walked := make(map[string]bool)
	err = fs.Walk(homeDir, func(fsPath string, _ os.FileInfo, err error) error {
		walked[fsPath] = true
		return err
	})
	require.NoError(t, err)
	assert.True(t, walked[filepath.Join(fsDir, "x")])
	numFiles, size, err := fs.ScanRootDirContents()
	require.NoError(t, err)
	assert.Equal(t, 2, numFiles)
	assert.Equal(t, int64(13), size)
	// too long
	require.NoError(t, r.Mkdir(path.Join(dir, "bbbbb"), os.ModePerm))
	require.NoError(t, r.WriteFile(path.Join(dir, "bbbbb", "f"), []byte("abc"), 0666))
	_, _, err = fs.ScanRootDirContents()
	assert.ErrorIs(t, err, util.ErrRecursionTooDeep)
	_, _, err = fs.GetDirSize(homeDir)
	assert.ErrorIs(t, err, util.ErrRecursionTooDeep)
	err = fs.Walk(filepath.Join(fsDir, "bbbbb"), func(_ string, _ os.FileInfo, _ error) error {
		assert.Fail(t, "a root longer than the limit must not be walked")
		return nil
	})
	assert.ErrorIs(t, err, util.ErrRecursionTooDeep)

	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir:     homeDir,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	})
	defer conn.CloseFS() //nolint:errcheck
	topDir := strings.Split(dir, "/")[0]
	err = conn.checkRecursiveRenameDirPermissions(fs, fs, filepath.Join(homeDir, topDir),
		filepath.Join(homeDir, "renamed"), "/"+topDir)
	assert.Error(t, err)
}

func TestRemoveFileStaleInfo(t *testing.T) {
	username := "stale_remove_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:  username,
			Password:  "testpwd",
			HomeDir:   filepath.Join(os.TempDir(), username),
			Status:    1,
			QuotaSize: 10000,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
	}
	err := dataprovider.AddUser(&user, "", "", "")
	require.NoError(t, err)
	user, err = dataprovider.GetUserWithGroupSettings(username, "")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(user.HomeDir, os.ModePerm))
	fs := vfs.NewOsFs("", user.HomeDir, "", nil)
	conn := NewBaseConnection("", ProtocolSFTP, "", "", user)
	checkQuota := func(files int, size int64) {
		t.Helper()
		usedFiles, usedSize, _, _, err := dataprovider.GetUsedQuota(username)
		assert.NoError(t, err)
		assert.Equal(t, files, usedFiles)
		assert.Equal(t, size, usedSize)
	}
	// the info, for example from a directory listing, reports a larger file
	fsPath := filepath.Join(user.HomeDir, "file")
	require.NoError(t, os.WriteFile(fsPath, []byte("0123456789"), 0666))
	require.NoError(t, dataprovider.UpdateUserQuota(&user, 2, 510, true))
	err = conn.refreshAndRemoveFile(fs, fsPath, "/file", vfs.NewFileInfo("file", false, 100, time.Now(), false))
	assert.NoError(t, err)
	assert.NoFileExists(t, fsPath)
	checkQuota(1, 500)
	// a file replaced by a directory is not removed
	dirPath := filepath.Join(user.HomeDir, "dir")
	require.NoError(t, os.Mkdir(dirPath, os.ModePerm))
	err = conn.refreshAndRemoveFile(fs, dirPath, "/dir", vfs.NewFileInfo("dir", false, 100, time.Now(), false))
	assert.Error(t, err)
	assert.DirExists(t, dirPath)
	checkQuota(1, 500)

	assert.NoError(t, fs.Close())
	assert.NoError(t, conn.CloseFS())
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
	assert.NoError(t, os.RemoveAll(user.HomeDir))
}
