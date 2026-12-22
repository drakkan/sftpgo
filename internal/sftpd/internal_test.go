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

package sftpd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eikenb/pipeat"
	"github.com/pkg/sftp"
	"github.com/rs/xid"
	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/drakkan/sftpgo/v2/internal/common"
	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/util"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

const (
	osWindows = "windows"
)

var (
	configDir = filepath.Join(".", "..", "..")
)

type MockChannel struct {
	Buffer        *bytes.Buffer
	StdErrBuffer  *bytes.Buffer
	ReadError     error
	WriteError    error
	ShortWriteErr bool
}

func (c *MockChannel) Read(data []byte) (int, error) {
	if c.ReadError != nil {
		return 0, c.ReadError
	}
	return c.Buffer.Read(data)
}

func (c *MockChannel) Write(data []byte) (int, error) {
	if c.WriteError != nil {
		return 0, c.WriteError
	}
	if c.ShortWriteErr {
		return 0, nil
	}
	return c.Buffer.Write(data)
}

func (c *MockChannel) Close() error {
	return nil
}

func (c *MockChannel) CloseWrite() error {
	return nil
}

func (c *MockChannel) SendRequest(_ string, _ bool, _ []byte) (bool, error) {
	return true, nil
}

func (c *MockChannel) Stderr() io.ReadWriter {
	return c.StdErrBuffer
}

// MockOsFs mockable OsFs
type MockOsFs struct {
	vfs.Fs
	err                     error
	statErr                 error
	isAtomicUploadSupported bool
}

// Name returns the name for the Fs implementation
func (fs MockOsFs) Name() string {
	return "mockOsFs"
}

// IsUploadResumeSupported returns true if resuming uploads is supported
func (MockOsFs) IsUploadResumeSupported() bool {
	return false
}

// IsConditionalUploadResumeSupported returns if resuming uploads is supported
// for the specified size
func (MockOsFs) IsConditionalUploadResumeSupported(_ int64) bool {
	return false
}

// IsAtomicUploadSupported returns true if atomic upload is supported
func (fs MockOsFs) IsAtomicUploadSupported() bool {
	return fs.isAtomicUploadSupported
}

// Stat returns a FileInfo describing the named file
func (fs MockOsFs) Stat(name string) (os.FileInfo, error) {
	if fs.statErr != nil {
		return nil, fs.statErr
	}
	return os.Stat(name)
}

// Lstat returns a FileInfo describing the named file
func (fs MockOsFs) Lstat(name string) (os.FileInfo, error) {
	if fs.statErr != nil {
		return nil, fs.statErr
	}
	return os.Lstat(name)
}

// Remove removes the named file or (empty) directory.
func (fs MockOsFs) Remove(name string, _ bool) error {
	if fs.err != nil {
		return fs.err
	}
	return os.Remove(name)
}

// Rename renames (moves) source to target
func (fs MockOsFs) Rename(source, target string, _ int) (int, int64, error) {
	if fs.err != nil {
		return -1, -1, fs.err
	}
	err := os.Rename(source, target)
	return -1, -1, err
}

func newMockOsFs(err, statErr error, atomicUpload bool, connectionID, rootDir string) vfs.Fs {
	return &MockOsFs{
		Fs:                      vfs.NewOsFs(connectionID, rootDir, "", nil),
		err:                     err,
		statErr:                 statErr,
		isAtomicUploadSupported: atomicUpload,
	}
}

func TestRemoveNonexistentQuotaScan(t *testing.T) {
	assert.False(t, common.QuotaScans.RemoveUserQuotaScan("username"))
}

func TestConnectionIDFromSessionID(t *testing.T) {
	for _, size := range []int{0, 20, sha256.Size, sha512.Size384, sha512.Size} {
		sessionID := make([]byte, size)
		_, err := rand.Read(sessionID)
		assert.NoError(t, err)
		connID := getConnectionID(sessionID)
		assert.Equal(t, hex.EncodeToString(sessionID[:min(size, sha256.Size)]), connID)
		conn := common.NewBaseConnection(fmt.Sprintf("%s_%d", connID, int64(math.MaxInt64)), common.ProtocolSFTP,
			"", "", dataprovider.User{})
		assert.LessOrEqual(t, len(conn.GetID()), 100)
	}
}

func TestGetOSOpenFlags(t *testing.T) {
	var flags sftp.FileOpenFlags
	flags.Write = true
	flags.Excl = true
	osFlags := getOSOpenFlags(flags)
	assert.NotEqual(t, 0, osFlags&os.O_WRONLY)
	assert.NotEqual(t, 0, osFlags&os.O_EXCL)

	flags.Append = true
	// append flag should be ignored to allow resume
	assert.NotEqual(t, 0, osFlags&os.O_WRONLY)
	assert.NotEqual(t, 0, osFlags&os.O_EXCL)

	// an append only open is a write without truncation, the flags must not be 0
	// since vfs.Fs.Create truncates the file in this case
	assert.Equal(t, os.O_WRONLY, getOSOpenFlags(sftp.FileOpenFlags{Append: true}))
	assert.Equal(t, os.O_RDWR, getOSOpenFlags(sftp.FileOpenFlags{Read: true, Append: true}))
	assert.Equal(t, os.O_WRONLY|os.O_CREATE, getOSOpenFlags(sftp.FileOpenFlags{Creat: true}))
	assert.Equal(t, os.O_WRONLY|os.O_TRUNC, getOSOpenFlags(sftp.FileOpenFlags{Trunc: true}))
	assert.Equal(t, os.O_RDWR|os.O_CREATE|os.O_TRUNC, getOSOpenFlags(sftp.FileOpenFlags{Read: true, Write: true, Creat: true, Trunc: true}))
}

func TestUploadResumeInvalidOffset(t *testing.T) {
	testfile := "testfile"
	file, err := os.Create(testfile)
	assert.NoError(t, err)
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	baseTransfer := common.NewBaseTransfer(file, conn, nil, file.Name(), file.Name(), testfile,
		common.TransferUpload, 10, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)
	_, err = transfer.WriteAt([]byte("test"), 0)
	assert.Error(t, err, "upload with invalid offset must fail")
	if assert.Error(t, transfer.ErrTransfer) {
		assert.EqualError(t, err, transfer.ErrTransfer.Error())
		assert.Contains(t, transfer.ErrTransfer.Error(), "invalid write offset")
	}

	err = transfer.Close()
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
	}

	err = os.Remove(testfile)
	assert.NoError(t, err)
}

func TestUploadWriteOffsetExceedsLimit(t *testing.T) {
	testfile := filepath.Join(os.TempDir(), "testfile_offset")
	file, err := os.Create(testfile)
	require.NoError(t, err)
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
			HomeDir:  os.TempDir(),
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	baseTransfer := common.NewBaseTransfer(file, conn, nil, testfile, testfile, "/testfile_offset",
		common.TransferUpload, 0, 0, 10, 0, true, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)
	n, err := transfer.WriteAt([]byte("test"), 6)
	assert.NoError(t, err)
	assert.Equal(t, 4, n)
	// a few bytes at a far offset must not grow the file beyond the allowed size
	n, err = transfer.WriteAt([]byte("test"), 1<<30)
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
	}
	assert.Equal(t, 0, n)
	assert.True(t, conn.IsQuotaExceededError(transfer.ErrTransfer))
	fi, err := file.Stat()
	if assert.NoError(t, err) {
		assert.Equal(t, int64(10), fi.Size())
	}
	err = transfer.Close()
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
	}
	// the quota error removed the partial upload
	assert.NoFileExists(t, testfile)
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestReadWriteErrors(t *testing.T) {
	testfile := "testfile"
	file, err := os.Create(testfile)
	assert.NoError(t, err)

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	baseTransfer := common.NewBaseTransfer(file, conn, nil, file.Name(), file.Name(), testfile, common.TransferDownload,
		0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)
	err = file.Close()
	assert.NoError(t, err)
	_, err = transfer.WriteAt([]byte("test"), 0)
	assert.Error(t, err, "writing to closed file must fail")
	buf := make([]byte, 32768)
	_, err = transfer.ReadAt(buf, 0)
	assert.Error(t, err, "reading from a closed file must fail")
	err = transfer.Close()
	assert.Error(t, err)

	r, _, err := pipeat.Pipe()
	assert.NoError(t, err)
	baseTransfer = common.NewBaseTransfer(nil, conn, nil, file.Name(), file.Name(), testfile, common.TransferDownload,
		0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer = newTransfer(baseTransfer, nil, vfs.NewPipeReader(r), nil)
	err = transfer.Close()
	assert.NoError(t, err)
	_, err = transfer.ReadAt(buf, 0)
	assert.Error(t, err, "reading from a closed pipe must fail")

	r, w, err := pipeat.Pipe()
	assert.NoError(t, err)
	pipeWriter := vfs.NewPipeWriter(w)
	baseTransfer = common.NewBaseTransfer(nil, conn, nil, file.Name(), file.Name(), testfile, common.TransferUpload,
		0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer = newTransfer(baseTransfer, pipeWriter, nil, nil)

	err = r.Close()
	assert.NoError(t, err)
	errFake := fmt.Errorf("fake upload error")
	go func() {
		time.Sleep(100 * time.Millisecond)
		pipeWriter.Done(errFake)
	}()
	err = transfer.closeIO()
	assert.EqualError(t, err, errFake.Error())
	_, err = transfer.WriteAt([]byte("test"), 0)
	assert.Error(t, err, "writing to closed pipe must fail")
	err = transfer.BaseTransfer.Close()
	assert.EqualError(t, err, errFake.Error())

	err = os.Remove(testfile)
	assert.NoError(t, err)
	assert.Len(t, conn.GetTransfers(), 0)
	assert.Equal(t, int32(0), common.Connections.GetTotalTransfers())
}

func TestUnsupportedListOP(t *testing.T) {
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", dataprovider.User{})
	sftpConn := Connection{
		BaseConnection: conn,
	}
	request := sftp.NewRequest("Unsupported", "")
	_, err := sftpConn.Filelist(request)
	assert.EqualError(t, err, sftp.ErrSSHFxOpUnsupported.Error())
}

func TestTransferCancelFn(t *testing.T) {
	testfile := "testfile"
	file, err := os.Create(testfile)
	assert.NoError(t, err)
	isCancelled := false
	cancelFn := func() {
		isCancelled = true
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	baseTransfer := common.NewBaseTransfer(file, conn, cancelFn, file.Name(), file.Name(), testfile, common.TransferDownload,
		0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)

	errFake := errors.New("fake error, this will trigger cancelFn")
	transfer.TransferError(errFake)
	err = transfer.Close()
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
	}
	if assert.Error(t, transfer.ErrTransfer) {
		assert.EqualError(t, transfer.ErrTransfer, errFake.Error())
	}
	assert.True(t, isCancelled, "cancelFn not called!")

	err = os.Remove(testfile)
	assert.NoError(t, err)
}

func TestUploadFiles(t *testing.T) {
	common.Config.UploadMode = common.UploadModeAtomic
	fs := vfs.NewOsFs("123", os.TempDir(), "", nil)
	u := dataprovider.User{}
	c := Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", u),
	}
	var flags sftp.FileOpenFlags
	flags.Write = true
	flags.Trunc = true
	_, err := c.handleSFTPUploadToExistingFile(fs, flags, "missing_path", "other_missing_path", 0, "/missing_path", nil)
	assert.Error(t, err, "upload to existing file must fail if one or both paths are invalid")

	common.Config.UploadMode = common.UploadModeStandard
	_, err = c.handleSFTPUploadToExistingFile(fs, flags, "missing_path", "other_missing_path", 0, "/missing_path", nil)
	assert.Error(t, err, "upload to existing file must fail if one or both paths are invalid")

	missingFile := "missing/relative/file.txt"
	if runtime.GOOS == osWindows {
		missingFile = "missing\\relative\\file.txt"
	}
	_, err = c.handleSFTPUploadToNewFile(fs, flags, ".", missingFile, "/missing", nil)
	assert.Error(t, err, "upload new file in missing path must fail")

	fs = newMockOsFs(nil, nil, false, "123", os.TempDir())
	f, err := os.CreateTemp("", "temp")
	assert.NoError(t, err)
	err = f.Close()
	assert.NoError(t, err)

	tr, err := c.handleSFTPUploadToExistingFile(fs, flags, f.Name(), f.Name(), 123, f.Name(), nil)
	if assert.NoError(t, err) {
		transfer := tr.(*transfer)
		transfers := c.GetTransfers()
		if assert.Equal(t, 1, len(transfers)) {
			assert.Equal(t, transfers[0].ID, transfer.GetID())
			assert.Equal(t, int64(123), transfer.InitialSize)
			err = transfer.Close()
			assert.NoError(t, err)
			assert.Equal(t, 0, len(c.GetTransfers()))
		}
	}
	err = os.Remove(f.Name())
	assert.NoError(t, err)
	common.Config.UploadMode = common.UploadModeAtomicWithResume
}

func TestWithInvalidHome(t *testing.T) {
	u := dataprovider.User{}
	u.HomeDir = "home_rel_path"
	_, err := loginUser(&u, dataprovider.LoginMethodPassword, "", nil)
	assert.Error(t, err, "login a user with an invalid home_dir must fail")

	u.HomeDir = os.TempDir()
	fs, err := u.GetFilesystem("123")
	assert.NoError(t, err)
	c := Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", u),
	}
	resolved, err := fs.ResolvePath("../upper_path")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(u.HomeDir, "upper_path"), resolved)
	_, err = c.StatVFS(&sftp.Request{
		Method:   "StatVFS",
		Filepath: "../unresolvable-path",
	})
	assert.Error(t, err)
}

func TestResolveWithRootDir(t *testing.T) {
	u := dataprovider.User{}
	if runtime.GOOS == osWindows {
		u.HomeDir = "C:\\"
	} else {
		u.HomeDir = "/"
	}
	fs, err := u.GetFilesystem("")
	assert.NoError(t, err)
	rel, err := filepath.Rel(u.HomeDir, os.TempDir())
	assert.NoError(t, err)
	p, err := fs.ResolvePath(rel)
	assert.NoError(t, err, "path %v", p)
}

func TestSFTPGetUsedQuota(t *testing.T) {
	u := dataprovider.User{}
	u.HomeDir = "home_rel_path"
	u.Username = "test_invalid_user"
	u.QuotaSize = 4096
	u.QuotaFiles = 1
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermAny}
	connection := Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", u),
	}
	quotaResult, _ := connection.HasSpace(false, false, "/")
	assert.False(t, quotaResult.HasSpace)
}

func TestSupportedSSHCommands(t *testing.T) {
	cmds := GetSupportedSSHCommands()
	assert.Equal(t, len(supportedSSHCommands), len(cmds))

	for _, c := range cmds {
		assert.True(t, slices.Contains(supportedSSHCommands, c))
	}
}

func TestSSHCommandPath(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
	}
	connection := &Connection{
		channel:        &mockSSHChannel,
		BaseConnection: common.NewBaseConnection("", common.ProtocolSSH, "", "", dataprovider.User{}),
	}
	sshCommand := sshCommand{
		command:    "test",
		connection: connection,
		args:       []string{},
	}
	assert.Equal(t, "", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "/tmp/../path"}
	assert.Equal(t, "/path", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "/tmp/"}
	assert.Equal(t, "/tmp/", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "tmp/"}
	assert.Equal(t, "/tmp/", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "/tmp/../../../path"}
	assert.Equal(t, "/path", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", ".."}
	assert.Equal(t, "/", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "."}
	assert.Equal(t, "/", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "//"}
	assert.Equal(t, "/", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "../.."}
	assert.Equal(t, "/", sshCommand.getDestPath())

	sshCommand.args = []string{"-t", "/.."}
	assert.Equal(t, "/", sshCommand.getDestPath())

	sshCommand.args = []string{"-f", "/a space.txt"}
	assert.Equal(t, "/a space.txt", sshCommand.getDestPath())
	for _, cmd := range []string{`test '/dir/name'"'"''`, `test "/dir/name'"`, `test /dir/name\'`} {
		_, args, err := parseCommandPayload(cmd)
		assert.NoError(t, err)
		sshCommand.args = args
		assert.Equal(t, "/dir/name'", sshCommand.getDestPath())
	}
	sshCommand.args = []string{"/dir/'"}
	assert.Equal(t, "/dir/'", sshCommand.getDestPath())
	sshCommand.args = []string{"\"/dir/name\"", "'/dir/name'/"}
	assert.Equal(t, "/\"/dir/name\"", sshCommand.getSourcePath())
	assert.Equal(t, "/'/dir/name'/", sshCommand.getDestPath())
}

func TestSSHParseCommandPayload(t *testing.T) {
	cmd := "command -a  -f  /ab\\ à/some\\ spaces\\ \\ \\(\\).txt"
	name, args, _ := parseCommandPayload(cmd)
	assert.Equal(t, "command", name)
	assert.Equal(t, 3, len(args))
	assert.Equal(t, "/ab à/some spaces  ().txt", args[2])

	_, _, err := parseCommandPayload("")
	assert.Error(t, err, "parsing invalid command must fail")
}

func TestSSHCommandErrors(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
	}
	server, client := net.Pipe()
	defer func() {
		err := server.Close()
		assert.NoError(t, err)
	}()
	defer func() {
		err := client.Close()
		assert.NoError(t, err)
	}()
	user := dataprovider.User{}
	user.Permissions = map[string][]string{
		"/": {dataprovider.PermAny},
	}
	connection := Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSSH, "", "", user),
		channel:        &mockSSHChannel,
	}
	cmd := sshCommand{
		command:    "md5sum",
		connection: &connection,
		args:       []string{},
	}
	err := cmd.handle()
	assert.Error(t, err, "ssh command must fail, we are sending a fake error")

	cmd = sshCommand{
		command:    "md5sum",
		connection: &connection,
		args:       []string{"/../../test_file_ftp.dat"},
	}
	err = cmd.handle()
	assert.Error(t, err, "ssh command must fail, we are requesting an invalid path")

	user = dataprovider.User{}
	user.Permissions = map[string][]string{
		"/": {dataprovider.PermAny},
	}
	user.HomeDir = filepath.Clean(os.TempDir())
	user.QuotaFiles = 1
	user.UsedQuotaFiles = 2
	cmd.connection.User = user
	_, err = cmd.connection.User.GetFilesystem("123")
	assert.NoError(t, err)

	cmd = sshCommand{
		command:    "sftpgo-remove",
		connection: &connection,
		args:       []string{"/../../src"},
	}
	err = cmd.handle()
	assert.Error(t, err, "ssh command must fail, we are requesting an invalid path")

	cmd = sshCommand{
		command:    "sftpgo-copy",
		connection: &connection,
		args:       []string{"/../../test_src", "."},
	}
	err = cmd.handle()
	assert.Error(t, err, "ssh command must fail, we are requesting an invalid path")

	err = common.Initialize(common.Config, 0)
	assert.NoError(t, err)
}

func TestCommandsWithExtensionsFilter(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "test",
			HomeDir:  os.TempDir(),
			Status:   1,
		},
	}
	user.Permissions = map[string][]string{
		"/": {dataprovider.PermAny},
	}
	user.Filters.FilePatterns = []sdk.PatternsFilter{
		{
			Path:            "/subdir",
			AllowedPatterns: []string{".jpg"},
			DeniedPatterns:  []string{},
		},
	}

	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSSH, "", "", user),
		channel:        &mockSSHChannel,
	}
	cmd := sshCommand{
		command:    "md5sum",
		connection: connection,
		args:       []string{"subdir/test.png"},
	}
	err := cmd.handleHashCommands()
	assert.EqualError(t, err, common.ErrPermissionDenied.Error())
}

func TestHashCommandPathPermissions(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	homeDir := filepath.Join(os.TempDir(), "hash_path_perms")
	err := os.MkdirAll(filepath.Join(homeDir, "data", "sub"), os.ModePerm)
	assert.NoError(t, err)

	defer os.RemoveAll(homeDir)

	err = os.WriteFile(filepath.Join(homeDir, "data", "secret.txt"), []byte("secret"), 0o600)
	assert.NoError(t, err)
	err = os.WriteFile(filepath.Join(homeDir, "data", "sub", "file.txt"), []byte("sub"), 0o600)
	assert.NoError(t, err)

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "test",
			HomeDir:  homeDir,
			Status:   1,
		},
	}
	// the pattern matches the subdirectories of "/data", not "/data" itself, so the
	// files directly inside it are governed by the root permissions
	user.Permissions = map[string][]string{
		"/":       {dataprovider.PermListItems},
		"/data/*": {dataprovider.PermAny},
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSSH, "", "", user),
		channel:        &mockSSHChannel,
	}
	cmd := sshCommand{
		command:    "md5sum",
		connection: connection,
		args:       []string{"/data/secret.txt"},
	}
	err = cmd.handleHashCommands()
	assert.EqualError(t, err, common.ErrPermissionDenied.Error())
	cmd = sshCommand{
		command:    "md5sum",
		connection: connection,
		args:       []string{"/data/secret.txt/"},
	}
	err = cmd.handleHashCommands()
	assert.ErrorContains(t, err, "directory")
	// the pattern grants the permission where it is meant to
	cmd = sshCommand{
		command:    "md5sum",
		connection: connection,
		args:       []string{"/data/sub/file.txt"},
	}
	err = cmd.handleHashCommands()
	assert.NoError(t, err)
}

func TestSSHCommandsRemoteFs(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	user := dataprovider.User{}
	user.FsConfig = vfs.Filesystem{
		Provider: sdk.S3FilesystemProvider,
		S3Config: vfs.S3FsConfig{
			BaseS3FsConfig: sdk.BaseS3FsConfig{
				Bucket:   "s3bucket",
				Endpoint: "endpoint",
				Region:   "eu-west-1",
			},
		},
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", user),
		channel:        &mockSSHChannel,
	}
	cmd := sshCommand{
		command:    "md5sum",
		connection: connection,
		args:       []string{},
	}

	err := cmd.handleSFTPGoCopy()
	assert.Error(t, err)
	cmd = sshCommand{
		command:    "sftpgo-remove",
		connection: connection,
		args:       []string{},
	}
	err = cmd.handleSFTPGoRemove()
	assert.Error(t, err)
}

func TestSSHCmdGetFsErrors(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir: "relative path",
		},
	}
	user.Permissions = map[string][]string{}
	user.Permissions["/"] = []string{dataprovider.PermAny}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", user),
		channel:        &mockSSHChannel,
	}
	cmd := sshCommand{
		command:    "sftpgo-remove",
		connection: connection,
		args:       []string{"path"},
	}
	err := cmd.handleSFTPGoRemove()
	assert.Error(t, err)

	cmd = sshCommand{
		command:    "sftpgo-copy",
		connection: connection,
		args:       []string{"path1", "path2"},
	}
	err = cmd.handleSFTPGoCopy()
	assert.Error(t, err)

	err = os.RemoveAll(user.GetHomeDir())
	assert.NoError(t, err)
}

func TestCommandGetFsError(t *testing.T) {
	user := dataprovider.User{
		FsConfig: vfs.Filesystem{
			Provider: sdk.CryptedFilesystemProvider,
		},
	}

	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
	}
	conn := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", user),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: conn,
			args:       []string{"-t", "/tmp"},
		},
	}

	err := scpCommand.handleRecursiveUpload()
	assert.Error(t, err)
	err = scpCommand.handleDownload("", 0)
	assert.Error(t, err)
}

func TestSCPFileMode(t *testing.T) {
	mode := getFileModeAsString(0, true)
	assert.Equal(t, "0755", mode)

	mode = getFileModeAsString(0700, true)
	assert.Equal(t, "0700", mode)

	mode = getFileModeAsString(0750, true)
	assert.Equal(t, "0750", mode)

	mode = getFileModeAsString(0777, true)
	assert.Equal(t, "0777", mode)

	mode = getFileModeAsString(0640, false)
	assert.Equal(t, "0640", mode)

	mode = getFileModeAsString(0600, false)
	assert.Equal(t, "0600", mode)

	mode = getFileModeAsString(0, false)
	assert.Equal(t, "0644", mode)

	fileMode := uint32(0777)
	fileMode = fileMode | uint32(os.ModeSetgid)
	fileMode = fileMode | uint32(os.ModeSetuid)
	fileMode = fileMode | uint32(os.ModeSticky)
	mode = getFileModeAsString(os.FileMode(fileMode), false)
	assert.Equal(t, "7777", mode)

	fileMode = uint32(0644)
	fileMode = fileMode | uint32(os.ModeSetgid)
	mode = getFileModeAsString(os.FileMode(fileMode), false)
	assert.Equal(t, "4644", mode)

	fileMode = uint32(0600)
	fileMode = fileMode | uint32(os.ModeSetuid)
	mode = getFileModeAsString(os.FileMode(fileMode), false)
	assert.Equal(t, "2600", mode)

	fileMode = uint32(0044)
	fileMode = fileMode | uint32(os.ModeSticky)
	mode = getFileModeAsString(os.FileMode(fileMode), false)
	assert.Equal(t, "1044", mode)
}

func TestSCPUploadError(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   writeErr,
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir:     filepath.Join(os.TempDir()),
			Permissions: make(map[string][]string),
		},
	}
	user.Permissions["/"] = []string{dataprovider.PermAny}

	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", user),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-t", "/"},
		},
	}
	err := scpCommand.handle()
	assert.EqualError(t, err, writeErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer([]byte("D0755 0 testdir\n")),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   writeErr,
	}
	err = scpCommand.handleRecursiveUpload()
	assert.EqualError(t, err, writeErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer([]byte("D0755 a testdir\n")),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}
	err = scpCommand.handleRecursiveUpload()
	assert.Error(t, err)
}

func TestSCPInvalidEndDir(t *testing.T) {
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer([]byte("E\n")),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				HomeDir: os.TempDir(),
			},
		}),
		channel: &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-t", "/tmp"},
		},
	}
	err := scpCommand.handleRecursiveUpload()
	assert.EqualError(t, err, "unacceptable end dir command")
}

func TestSCPMessageSizeLimit(t *testing.T) {
	stdErrBuf := make([]byte, 65535)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				HomeDir: os.TempDir(),
			},
		}),
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-t", "/tmp"},
		},
	}

	protocolMsg := bytes.Repeat([]byte("A"), maxSCPMessageSize+1)
	connection.channel = &MockChannel{
		Buffer:       bytes.NewBuffer(protocolMsg),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	_, err := scpCommand.readProtocolMessage()
	assert.ErrorContains(t, err, "scp protocol message too long")

	confirmationMsg := append([]byte{warnMsg[0]}, bytes.Repeat([]byte("A"), maxSCPMessageSize+1)...)
	connection.channel = &MockChannel{
		Buffer:       bytes.NewBuffer(confirmationMsg),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	err = scpCommand.readConfirmationMessage()
	assert.ErrorContains(t, err, "scp error message too long")

	assert.Len(t, common.Connections.GetStats(""), 0)
	assert.Equal(t, int32(0), common.Connections.GetTotalTransfers())
}

func TestSCPParseUploadMessage(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				HomeDir: os.TempDir(),
			},
		}),
		channel: &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-t", "/tmp"},
		},
	}
	_, _, err := scpCommand.parseUploadMessage(fs, "invalid")
	assert.Error(t, err, "parsing invalid upload message must fail")

	_, _, err = scpCommand.parseUploadMessage(fs, "D0755 0")
	assert.Error(t, err, "parsing incomplete upload message must fail")

	_, _, err = scpCommand.parseUploadMessage(fs, "D0755 invalidsize testdir")
	assert.Error(t, err, "parsing upload message with invalid size must fail")

	_, _, err = scpCommand.parseUploadMessage(fs, "C0644 -1 testfile")
	assert.ErrorContains(t, err, "invalid size")

	_, _, err = scpCommand.parseUploadMessage(fs, "D0755 0 ")
	assert.Error(t, err, "parsing upload message with invalid name must fail")

	for _, name := range []string{".", "..", "../name", "sub/name", `..\name`, `sub\name`, "/name"} {
		_, _, err = scpCommand.parseUploadMessage(fs, "C0644 5 "+name)
		assert.ErrorContains(t, err, "invalid name", "name %q must be rejected", name)

		_, _, err = scpCommand.parseUploadMessage(fs, "D0755 0 "+name)
		assert.ErrorContains(t, err, "invalid name", "name %q must be rejected", name)
	}

	for _, name := range []string{"file with spaces.txt", ".bashrc", "..foo", "a.b.c", "...", "-", "name ", "name."} {
		size, parsed, err := scpCommand.parseUploadMessage(fs, "C0644 5 "+name)
		assert.NoError(t, err, "name %q must be accepted", name)
		assert.Equal(t, int64(5), size)
		assert.Equal(t, name, parsed)
	}
}

func TestSCPUploadDestinationScope(t *testing.T) {
	runUpload := func(t *testing.T, stream string) (string, error) {
		t.Helper()

		homeDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(homeDir, "base", "sub"), os.ModePerm))

		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				HomeDir:     homeDir,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		mockSSHChannel := MockChannel{
			Buffer:       bytes.NewBuffer([]byte(stream)),
			StdErrBuffer: bytes.NewBuffer(make([]byte, 65535)),
		}
		connection := &Connection{
			BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", user),
			channel:        &mockSSHChannel,
		}
		defer connection.CloseFS()
		scpCommand := scpCommand{
			sshCommand: sshCommand{
				command:    "scp",
				connection: connection,
				args:       []string{"-r", "-t", "/base/sub"},
			},
		}
		return homeDir, scpCommand.handleRecursiveUpload()
	}

	// The whole tree is compared, so a write nested anywhere is detected too.
	treeOf := func(t *testing.T, homeDir string) []string {
		t.Helper()

		var entries []string
		require.NoError(t, filepath.WalkDir(homeDir, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if rel, err := filepath.Rel(homeDir, p); err == nil && rel != "." {
				entries = append(entries, filepath.ToSlash(rel))
			}
			return nil
		}))
		return entries
	}

	for _, stream := range []string{
		"D0755 0 .\nE\nD0755 0 .\nE\nC0644 5 file1\nhello\x00",
		"C0644 5 ../../file1\nhello\x00",
		"C0644 5 ..\\..\\..\\file1\nhello\x00",
		"D0755 0 ../../dir1\n",
		"E\n",
	} {
		homeDir, err := runUpload(t, stream)
		assert.Error(t, err, "stream %q must be rejected", stream)
		assert.Equal(t, []string{"base", "base/sub"}, treeOf(t, homeDir),
			"stream %q must not create anything", stream)
	}

	// A well formed recursive upload, as a control that the check does not
	// reject the ordinary case.
	homeDir, err := runUpload(t, "D0755 0 dir1\nC0644 5 file1\nhello\x00D0755 0 dir2\nC0644 5 file2\nhello\x00E\nE\n")
	assert.NoError(t, err)
	assert.Equal(t, []string{
		"base", "base/sub", "base/sub/dir1", "base/sub/dir1/dir2",
		"base/sub/dir1/dir2/file2", "base/sub/dir1/file1",
	}, treeOf(t, homeDir))
}

func TestSCPProtocolMessages(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{}),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-t", "/tmp"},
		},
	}
	_, err := scpCommand.readProtocolMessage()
	assert.EqualError(t, err, readErr.Error())

	err = scpCommand.sendConfirmationMessage()
	assert.EqualError(t, err, writeErr.Error())

	err = scpCommand.sendProtocolMessage("E\n")
	assert.EqualError(t, err, writeErr.Error())

	_, err = scpCommand.getNextUploadProtocolMessage()
	assert.EqualError(t, err, readErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer([]byte("T1183832947 0 1183833773 0\n")),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   writeErr,
	}
	scpCommand.connection.channel = &mockSSHChannel
	_, err = scpCommand.getNextUploadProtocolMessage()
	assert.EqualError(t, err, writeErr.Error())

	respBuffer := []byte{0x02}
	protocolErrorMsg := "protocol error msg"
	respBuffer = append(respBuffer, protocolErrorMsg...)
	respBuffer = append(respBuffer, 0x0A)
	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(respBuffer),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}
	scpCommand.connection.channel = &mockSSHChannel
	err = scpCommand.readConfirmationMessage()
	if assert.Error(t, err) {
		assert.Equal(t, protocolErrorMsg, err.Error())
	}

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(respBuffer),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   writeErr,
	}
	scpCommand.connection.channel = &mockSSHChannel

	err = scpCommand.downloadDirs(nil, 0)
	assert.ErrorIs(t, err, writeErr)
}

func TestSCPTestDownloadProtocolMessages(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{}),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-f", "-p", "/tmp"},
		},
	}
	path := "testDir"
	err := os.Mkdir(path, os.ModePerm)
	assert.NoError(t, err)
	stat, err := os.Stat(path)
	assert.NoError(t, err)
	err = scpCommand.sendDownloadProtocolMessages(path, stat)
	assert.EqualError(t, err, writeErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   nil,
	}

	err = scpCommand.sendDownloadProtocolMessages(path, stat)
	assert.EqualError(t, err, readErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	scpCommand.args = []string{"-f", "/tmp"}
	scpCommand.connection.channel = &mockSSHChannel
	err = scpCommand.sendDownloadProtocolMessages(path, stat)
	assert.EqualError(t, err, writeErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   nil,
	}
	scpCommand.connection.channel = &mockSSHChannel
	err = scpCommand.sendDownloadProtocolMessages(path, stat)
	assert.EqualError(t, err, readErr.Error())

	err = os.Remove(path)
	assert.NoError(t, err)
}

func TestSCPCommandHandleErrors(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	server, client := net.Pipe()
	defer func() {
		err := server.Close()
		assert.NoError(t, err)
	}()
	defer func() {
		err := client.Close()
		assert.NoError(t, err)
	}()
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{}),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-f", "/tmp"},
		},
	}
	err := scpCommand.handle()
	assert.EqualError(t, err, readErr.Error())
	scpCommand.args = []string{"-i", "/tmp"}
	err = scpCommand.handle()
	assert.Error(t, err, "invalid scp command must fail")
}

func TestSCPErrorsMockFs(t *testing.T) {
	errFake := errors.New("fake error")
	u := dataprovider.User{}
	u.Username = "test"
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermAny}
	u.HomeDir = os.TempDir()
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}
	server, client := net.Pipe()
	defer func() {
		err := server.Close()
		assert.NoError(t, err)
	}()
	defer func() {
		err := client.Close()
		assert.NoError(t, err)
	}()
	connection := &Connection{
		channel:        &mockSSHChannel,
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", u),
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-t", "/tmp"},
		},
	}
	testfile := filepath.Join(u.HomeDir, "testfile")
	err := os.WriteFile(testfile, []byte("test"), os.ModePerm)
	assert.NoError(t, err)

	fs := newMockOsFs(errFake, nil, true, "123", os.TempDir())
	err = scpCommand.handleUploadFile(fs, testfile, testfile, 0, false, 4, "/testfile")
	assert.NoError(t, err)
	err = os.Remove(testfile)
	assert.NoError(t, err)
}

func TestSCPRecursiveDownloadErrors(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	server, client := net.Pipe()
	defer func() {
		err := server.Close()
		assert.NoError(t, err)
	}()
	defer func() {
		err := client.Close()
		assert.NoError(t, err)
	}()
	fs := vfs.NewOsFs("123", os.TempDir(), "", nil)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				HomeDir: os.TempDir(),
			},
		}),
		channel: &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-f", "/tmp"},
		},
	}
	path := "testDir"
	err := os.Mkdir(path, os.ModePerm)
	assert.NoError(t, err)
	stat, err := os.Stat(path)
	assert.NoError(t, err)
	err = scpCommand.handleRecursiveDownload(fs, "invalid_dir", "invalid_dir", stat, 0)
	assert.EqualError(t, err, writeErr.Error())

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}
	scpCommand.connection.channel = &mockSSHChannel
	err = scpCommand.handleRecursiveDownload(fs, "invalid_dir", "invalid_dir", stat, 0)
	assert.Error(t, err, "recursive upload download must fail for a non existing dir")

	err = scpCommand.handleRecursiveDownload(fs, "invalid_dir", "invalid_dir", stat, util.MaxRecursion)
	assert.ErrorIs(t, err, util.ErrRecursionTooDeep)

	err = os.Remove(path)
	assert.NoError(t, err)
}

func TestSCPRecursiveUploadErrors(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{}),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-t", "/tmp"},
		},
	}
	err := scpCommand.handleRecursiveUpload()
	assert.Error(t, err, "recursive upload must fail, we send a fake error message")

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   nil,
	}
	scpCommand.connection.channel = &mockSSHChannel
	err = scpCommand.handleRecursiveUpload()
	assert.Error(t, err, "recursive upload must fail, we send a fake error message")
}

func TestSCPCreateDirs(t *testing.T) {
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	u := dataprovider.User{}
	u.HomeDir = "home_rel_path"
	u.Username = "test"
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermAny}
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}
	fs, err := u.GetFilesystem("123")
	assert.NoError(t, err)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", u),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-t", "/tmp"},
		},
	}
	err = scpCommand.handleCreateDir(fs, "invalid_dir")
	assert.Error(t, err, "create invalid dir must fail")
}

func TestSCPDownloadFileData(t *testing.T) {
	testfile := "testfile"
	buf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	stdErrBuf := make([]byte, 65535)
	mockSSHChannelReadErr := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   nil,
	}
	mockSSHChannelWriteErr := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   writeErr,
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{BaseUser: sdk.BaseUser{HomeDir: os.TempDir()}}),
		channel:        &mockSSHChannelReadErr,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-f", "/tmp"},
		},
	}
	err := os.WriteFile(testfile, []byte("test"), os.ModePerm)
	assert.NoError(t, err)
	stat, err := os.Stat(testfile)
	assert.NoError(t, err)
	err = scpCommand.sendDownloadFileData(fs, testfile, stat, nil)
	assert.EqualError(t, err, readErr.Error())

	scpCommand.connection.channel = &mockSSHChannelWriteErr
	err = scpCommand.sendDownloadFileData(fs, testfile, stat, nil)
	assert.EqualError(t, err, writeErr.Error())

	scpCommand.args = []string{"-r", "-p", "-f", "/tmp"}
	err = scpCommand.sendDownloadFileData(fs, testfile, stat, nil)
	assert.EqualError(t, err, writeErr.Error())

	scpCommand.connection.channel = &mockSSHChannelReadErr
	err = scpCommand.sendDownloadFileData(fs, testfile, stat, nil)
	assert.EqualError(t, err, readErr.Error())

	err = os.Remove(testfile)
	assert.NoError(t, err)
}

type scpTestChannel struct {
	MockChannel
	in  *bytes.Buffer
	out bytes.Buffer
}

func (c *scpTestChannel) Read(data []byte) (int, error) {
	return c.in.Read(data)
}

func (c *scpTestChannel) Write(data []byte) (int, error) {
	return c.out.Write(data)
}

func TestSCPDownloadSizeAndName(t *testing.T) {
	assert.Equal(t, "T1183832947 0 1183832947 0\n", getSCPTimeMessage(time.Unix(1183832947, 500)))
	assert.Equal(t, "T0 0 0 0\n", getSCPTimeMessage(time.Unix(-86400, 0)))
	assert.Equal(t, "T0 0 0 0\n", getSCPTimeMessage(time.Date(1500, 1, 1, 0, 0, 0, 0, time.UTC)))
	assert.Equal(t, "file.txt", encodeSCPName("file.txt"))
	assert.Equal(t, `a\^JE\^J`, encodeSCPName("a\nE\n"))

	testDir := t.TempDir()
	testFile := filepath.Join(testDir, "testfile")
	err := os.WriteFile(testFile, []byte("test"), os.ModePerm)
	assert.NoError(t, err)
	stat, err := os.Stat(testFile)
	assert.NoError(t, err)
	dirStat, err := os.Stat(testDir)
	assert.NoError(t, err)

	fs := vfs.NewOsFs("", testDir, "", nil)
	defer fs.Close()
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{HomeDir: testDir}}),
	}
	defer connection.CloseFS() //nolint:errcheck
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-f", "/"},
		},
	}
	newTestTransfer := func() *transfer {
		file, err := os.Open(testFile)
		require.NoError(t, err)
		baseTransfer := common.NewBaseTransfer(file, connection.BaseConnection, nil, file.Name(), file.Name(),
			"/testfile", common.TransferDownload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
		return newTransfer(baseTransfer, nil, nil, nil)
	}
	mode := getFileModeAsString(stat.Mode(), false)
	// the file grows after the stat, only the announced size is sent
	err = os.WriteFile(testFile, []byte("test\x00E\nC0644 0 extra\n"), os.ModePerm)
	assert.NoError(t, err)
	channel := &scpTestChannel{in: bytes.NewBuffer([]byte{0, 0})}
	connection.channel = channel
	transfer := newTestTransfer()
	err = scpCommand.sendDownloadFileData(fs, filepath.Join(testDir, "a\nE\nb"), stat, transfer)
	assert.NoError(t, err)
	assert.NoError(t, transfer.Close())
	assert.Equal(t, fmt.Sprintf("C%s 4 a\\^JE\\^Jb\ntest\x00", mode), channel.out.String())
	// the file shrinks after the stat
	err = os.WriteFile(testFile, []byte("te"), os.ModePerm)
	assert.NoError(t, err)
	channel = &scpTestChannel{in: bytes.NewBuffer([]byte{0, 0})}
	connection.channel = channel
	transfer = newTestTransfer()
	err = scpCommand.sendDownloadFileData(fs, testFile, stat, transfer)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
	transfer.TransferError(err)
	assert.Error(t, transfer.Close())
	assert.True(t, strings.HasPrefix(channel.out.String(), fmt.Sprintf("C%s 4 testfile\nte\x02", mode)),
		channel.out.String())
	// empty file
	err = os.WriteFile(testFile, nil, os.ModePerm)
	assert.NoError(t, err)
	emptyStat, err := os.Stat(testFile)
	assert.NoError(t, err)
	channel = &scpTestChannel{in: bytes.NewBuffer([]byte{0, 0})}
	connection.channel = channel
	transfer = newTestTransfer()
	err = scpCommand.sendDownloadFileData(fs, testFile, emptyStat, transfer)
	assert.NoError(t, err)
	assert.NoError(t, transfer.Close())
	assert.Equal(t, fmt.Sprintf("C%s 0 testfile\n\x00", mode), channel.out.String())
	// directory name
	channel = &scpTestChannel{in: bytes.NewBuffer([]byte{0})}
	connection.channel = channel
	err = scpCommand.sendDownloadProtocolMessages("/d\nE\nE\nD0700 0 .ssh", dirStat)
	assert.NoError(t, err)
	assert.Equal(t, fmt.Sprintf("D%s 0 d\\^JE\\^JE\\^JD0700 0 .ssh\n", getFileModeAsString(dirStat.Mode(), true)),
		channel.out.String())
}

func TestSCPUploadFiledata(t *testing.T) {
	testfile := "testfile"
	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	readErr := fmt.Errorf("test read error")
	writeErr := fmt.Errorf("test write error")
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   writeErr,
	}
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", user),
		channel:        &mockSSHChannel,
	}
	scpCommand := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
			args:       []string{"-r", "-t", "/tmp"},
		},
	}
	file, err := os.Create(testfile)
	assert.NoError(t, err)

	baseTransfer := common.NewBaseTransfer(file, scpCommand.connection.BaseConnection, nil, file.Name(), file.Name(),
		"/"+testfile, common.TransferDownload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)

	err = scpCommand.getUploadFileData(2, transfer)
	assert.Error(t, err, "upload must fail, we send a fake write error message")

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    readErr,
		WriteError:   nil,
	}
	scpCommand.connection.channel = &mockSSHChannel
	file, err = os.Create(testfile)
	assert.NoError(t, err)
	transfer.File = file
	transfer.isFinished = false
	transfer.Connection.AddTransfer(transfer)
	err = scpCommand.getUploadFileData(2, transfer)
	assert.Error(t, err, "upload must fail, we send a fake read error message")

	respBuffer := []byte("12")
	respBuffer = append(respBuffer, 0x02)
	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(respBuffer),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}
	scpCommand.connection.channel = &mockSSHChannel
	file, err = os.Create(testfile)
	assert.NoError(t, err)
	baseTransfer.File = file
	transfer = newTransfer(baseTransfer, nil, nil, nil)
	transfer.Connection.AddTransfer(transfer)
	err = scpCommand.getUploadFileData(2, transfer)
	assert.Error(t, err, "upload must fail, we have not enough data to read")

	// the file is already closed so we have an error on trasfer closing
	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}

	transfer.Connection.AddTransfer(transfer)
	err = scpCommand.getUploadFileData(0, transfer)
	if assert.Error(t, err) {
		assert.EqualError(t, err, common.ErrTransferClosed.Error())
	}
	transfer.Connection.RemoveTransfer(transfer)

	mockSSHChannel = MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
		ReadError:    nil,
		WriteError:   nil,
	}

	transfer.Connection.AddTransfer(transfer)
	err = scpCommand.getUploadFileData(2, transfer)
	assert.Error(t, err)
	assert.NotErrorIs(t, err, os.ErrClosed)
	transfer.Connection.RemoveTransfer(transfer)

	err = os.Remove(testfile)
	assert.NoError(t, err)

	assert.Equal(t, int32(0), common.Connections.GetTotalTransfers())
}

func TestUploadError(t *testing.T) {
	common.Config.UploadMode = common.UploadModeAtomic

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSCP, "", "", user),
	}

	testfile := filepath.Join(os.TempDir(), "testfile")
	fileTempName := filepath.Join(os.TempDir(), "temptestfile")
	file, err := os.Create(fileTempName)
	assert.NoError(t, err)
	baseTransfer := common.NewBaseTransfer(file, connection.BaseConnection, nil, testfile, file.Name(),
		testfile, common.TransferUpload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)

	errFake := errors.New("fake error")
	transfer.TransferError(errFake)
	err = transfer.Close()
	if assert.Error(t, err) {
		assert.EqualError(t, err, common.ErrGenericFailure.Error())
	}
	if assert.Error(t, transfer.ErrTransfer) {
		assert.EqualError(t, transfer.ErrTransfer, errFake.Error())
	}
	assert.Equal(t, int64(0), transfer.BytesReceived.Load())

	assert.NoFileExists(t, testfile)
	assert.NoFileExists(t, fileTempName)

	common.Config.UploadMode = common.UploadModeAtomicWithResume
}

func TestUploadCloseError(t *testing.T) {
	common.Config.UploadMode = common.UploadModeAtomic
	defer func() {
		common.Config.UploadMode = common.UploadModeAtomicWithResume
	}()

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", user),
	}

	testfile := filepath.Join(os.TempDir(), "testfile_close_error")
	fileTempName := filepath.Join(os.TempDir(), "temptestfile_close_error")
	file, err := os.Create(fileTempName)
	require.NoError(t, err)
	baseTransfer := common.NewBaseTransfer(file, connection.BaseConnection, nil, testfile, file.Name(),
		"/testfile_close_error", common.TransferUpload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)
	_, err = transfer.WriteAt([]byte("data"), 0)
	assert.NoError(t, err)
	// the second close, done by the transfer, fails
	require.NoError(t, file.Close())

	err = transfer.Close()
	assert.Error(t, err)
	assert.ErrorIs(t, transfer.ErrTransfer, os.ErrClosed)
	assert.NoFileExists(t, testfile)
	assert.NoFileExists(t, fileTempName)

	// a failed close does not fail a download
	err = os.WriteFile(testfile, []byte("data"), 0666)
	require.NoError(t, err)
	file, err = os.Open(testfile)
	require.NoError(t, err)
	baseTransfer = common.NewBaseTransfer(file, connection.BaseConnection, nil, testfile, testfile,
		"/testfile_close_error", common.TransferDownload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer = newTransfer(baseTransfer, nil, nil, nil)
	require.NoError(t, file.Close())

	err = transfer.Close()
	assert.Error(t, err)
	assert.NoError(t, transfer.ErrTransfer)
	assert.NoError(t, os.Remove(testfile))
}

func TestTransferFailingReader(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
			HomeDir:  os.TempDir(),
		},
		FsConfig: vfs.Filesystem{
			Provider: sdk.CryptedFilesystemProvider,
			CryptConfig: vfs.CryptFsConfig{
				Passphrase: kms.NewPlainSecret("crypt secret"),
			},
		},
	}
	user.Permissions = make(map[string][]string)
	user.Permissions["/"] = []string{dataprovider.PermAny}

	fs := newMockOsFs(nil, nil, true, "", os.TempDir())
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", user),
	}

	request := sftp.NewRequest("Open", "afile.txt")
	request.Flags = 27 // read,write,create,truncate

	transfer, err := connection.handleFilewrite(request)
	require.NoError(t, err)
	buf := make([]byte, 32)
	_, err = transfer.ReadAt(buf, 0)
	assert.ErrorIs(t, err, sftp.ErrSSHFxOpUnsupported)
	if c, ok := transfer.(io.Closer); ok {
		err = c.Close()
		assert.NoError(t, err)
	}

	fsPath := filepath.Join(os.TempDir(), "afile.txt")

	r, _, err := pipeat.Pipe()
	assert.NoError(t, err)
	baseTransfer := common.NewBaseTransfer(nil, connection.BaseConnection, nil, fsPath, fsPath, filepath.Base(fsPath),
		common.TransferUpload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	errRead := errors.New("read is not allowed")
	tr := newTransfer(baseTransfer, nil, vfs.NewPipeReader(r), errRead)
	_, err = tr.ReadAt(buf, 0)
	assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)

	err = tr.Close()
	assert.NoError(t, err)

	tr = newTransfer(baseTransfer, nil, nil, errRead)
	_, err = tr.ReadAt(buf, 0)
	assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)

	err = tr.Close()
	assert.NoError(t, err)

	tr = newTransfer(baseTransfer, nil, nil, nil)
	_, err = tr.ReadAt(buf, 0)
	assert.ErrorIs(t, err, sftp.ErrSSHFxOpUnsupported)

	err = tr.Close()
	assert.NoError(t, err)
	// a pipe writer, used with write buffering, cannot be read
	r, w, err := pipeat.Pipe()
	assert.NoError(t, err)
	pipeWriter := vfs.NewPipeWriter(w)
	baseTransfer = common.NewBaseTransfer(nil, connection.BaseConnection, nil, fsPath, fsPath, filepath.Base(fsPath),
		common.TransferUpload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	tr = newTransfer(baseTransfer, pipeWriter, nil, nil)
	_, err = tr.ReadAt(buf, 0)
	assert.ErrorIs(t, err, sftp.ErrSSHFxOpUnsupported)
	err = r.Close()
	assert.NoError(t, err)
	go func() {
		pipeWriter.Done(nil)
	}()
	err = tr.Close()
	assert.NoError(t, err)

	err = os.Remove(fsPath)
	assert.NoError(t, err)
	assert.Len(t, connection.GetTransfers(), 0)
}

func TestConfigsFromProvider(t *testing.T) {
	err := dataprovider.UpdateConfigs(nil, "", "", "")
	assert.NoError(t, err)
	c := Configuration{}
	err = c.loadFromProvider()
	assert.NoError(t, err)
	assert.Len(t, c.HostKeyAlgorithms, 0)
	assert.Len(t, c.KexAlgorithms, 0)
	assert.Len(t, c.Ciphers, 0)
	assert.Len(t, c.MACs, 0)
	assert.Len(t, c.PublicKeyAlgorithms, 0)
	configs := dataprovider.Configs{
		SFTPD: &dataprovider.SFTPDConfigs{
			HostKeyAlgos:   []string{ssh.KeyAlgoRSA},
			KexAlgorithms:  []string{ssh.InsecureKeyExchangeDHGEXSHA1},
			Ciphers:        []string{ssh.InsecureCipherAES128CBC},
			MACs:           []string{ssh.HMACSHA512ETM},
			PublicKeyAlgos: []string{ssh.KeyAlgoRSA},
		},
	}
	err = dataprovider.UpdateConfigs(&configs, "", "", "")
	assert.NoError(t, err)
	err = c.loadFromProvider()
	assert.NoError(t, err)
	expectedHostKeyAlgos := append(preferredHostKeyAlgos, configs.SFTPD.HostKeyAlgos...)
	expectedKEXs := append(preferredKexAlgos, configs.SFTPD.KexAlgorithms...)
	expectedCiphers := append(preferredCiphers, configs.SFTPD.Ciphers...)
	expectedMACs := append(preferredMACs, configs.SFTPD.MACs...)
	expectedPublicKeyAlgos := append(preferredPublicKeyAlgos, configs.SFTPD.PublicKeyAlgos...)
	assert.Equal(t, expectedHostKeyAlgos, c.HostKeyAlgorithms)
	assert.Equal(t, expectedKEXs, c.KexAlgorithms)
	assert.Equal(t, expectedCiphers, c.Ciphers)
	assert.Equal(t, expectedMACs, c.MACs)
	assert.Equal(t, expectedPublicKeyAlgos, c.PublicKeyAlgorithms)

	err = dataprovider.UpdateConfigs(nil, "", "", "")
	assert.NoError(t, err)
}

func TestRemovedKeyAlgorithms(t *testing.T) {
	c := Configuration{
		HostKeyAlgorithms:   []string{"ssh-dss", ssh.KeyAlgoED25519, "ssh-dss-cert-v01@openssh.com"},
		PublicKeyAlgorithms: []string{ssh.KeyAlgoED25519, "ssh-dss"},
	}
	serverConfig := &ssh.ServerConfig{}
	require.NoError(t, c.configureKeyAlgos(serverConfig))
	assert.Equal(t, []string{ssh.KeyAlgoED25519}, c.HostKeyAlgorithms)
	assert.Equal(t, []string{ssh.KeyAlgoED25519}, serverConfig.PublicKeyAuthAlgorithms)
	// with only removed algorithms the defaults apply
	c = Configuration{
		HostKeyAlgorithms:   []string{"ssh-dss"},
		PublicKeyAlgorithms: []string{"ssh-dss"},
	}
	require.NoError(t, c.configureKeyAlgos(serverConfig))
	assert.Equal(t, preferredHostKeyAlgos, c.HostKeyAlgorithms)
	assert.Equal(t, preferredPublicKeyAlgos, serverConfig.PublicKeyAuthAlgorithms)
}

func TestMLDSAHostKey(t *testing.T) {
	require.Contains(t, preferredHostKeyAlgos, ssh.KeyAlgoMLDSA65)
	require.Contains(t, preferredPublicKeyAlgos, ssh.KeyAlgoMLDSA65)
	// ML-DSA-65 private key in PKCS#8 format
	const mldsaPrivateKey = `-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIIuovNqC/VLZiTG097pBt+m1KH4ZMYeRot4G
sMmhivsy
-----END PRIVATE KEY-----`
	configDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "id_mldsa65"), []byte(mldsaPrivateKey), 0600))
	hostKeys := serviceStatus.HostKeys
	t.Cleanup(func() {
		// restore the fingerprints of the running server, used to detect SFTP self connections
		serviceStatus.HostKeys = hostKeys
		var fp []string
		for _, k := range hostKeys {
			fp = append(fp, k.Fingerprint)
		}
		vfs.SetSFTPFingerprints(fp)
	})
	c := Configuration{HostKeys: []string{"id_mldsa65"}}
	serverConfig := &ssh.ServerConfig{NoClientAuth: true}
	require.NoError(t, c.configureKeyAlgos(serverConfig))
	require.NoError(t, c.checkAndLoadHostKeys(configDir, serverConfig))
	require.Len(t, serviceStatus.HostKeys, 1)
	assert.Equal(t, []string{ssh.KeyAlgoMLDSA65}, serviceStatus.HostKeys[0].Algorithms)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		serverConn, err := listener.Accept()
		if err != nil {
			return
		}
		conn, chans, reqs, err := ssh.NewServerConn(serverConn, serverConfig)
		if err == nil {
			go ssh.DiscardRequests(reqs)
			go func() {
				for newCh := range chans {
					_ = newCh.Reject(ssh.Prohibited, "")
				}
			}()
			_ = conn.Wait()
		}
		serverConn.Close()
	}()
	var hostKeyType string
	conn, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		HostKeyAlgorithms: []string{ssh.KeyAlgoMLDSA65},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			hostKeyType = key.Type()
			return nil
		},
		Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	conn.Close()
	assert.Equal(t, ssh.KeyAlgoMLDSA65, hostKeyType)
}

func TestSupportedSecurityOptions(t *testing.T) {
	c := Configuration{
		KexAlgorithms: supportedKexAlgos,
		MACs:          supportedMACs,
		Ciphers:       supportedCiphers,
	}
	var defaultKexs []string
	for _, k := range supportedKexAlgos {
		defaultKexs = append(defaultKexs, k)
		if k == ssh.KeyExchangeCurve25519 {
			defaultKexs = append(defaultKexs, keyExchangeCurve25519SHA256LibSSH)
		}
	}
	serverConfig := &ssh.ServerConfig{}
	err := c.configureSecurityOptions(serverConfig)
	assert.NoError(t, err)
	assert.Equal(t, supportedCiphers, serverConfig.Ciphers)
	assert.Equal(t, supportedMACs, serverConfig.MACs)
	assert.Equal(t, defaultKexs, serverConfig.KeyExchanges)
	c.KexAlgorithms = append(c.KexAlgorithms, "not a kex")
	err = c.configureSecurityOptions(serverConfig)
	assert.Error(t, err)
	c.KexAlgorithms = append(supportedKexAlgos, "diffie-hellman-group18-sha512")
	c.MACs = []string{
		" hmac-sha2-256-etm@openssh.com ", " hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-512 ",
		"hmac-sha1 ", " hmac-sha1-96",
	}
	err = c.configureSecurityOptions(serverConfig)
	assert.NoError(t, err)
	assert.Equal(t, supportedCiphers, serverConfig.Ciphers)
	assert.Equal(t, supportedMACs, serverConfig.MACs)
	assert.Equal(t, defaultKexs, serverConfig.KeyExchanges)
}

func TestLoadHostKeys(t *testing.T) {
	serverConfig := &ssh.ServerConfig{}
	c := Configuration{}
	c.HostKeys = []string{".", "missing file"}
	err := c.checkAndLoadHostKeys(configDir, serverConfig)
	assert.Error(t, err)
	testfile := filepath.Join(os.TempDir(), "invalidkey")
	err = os.WriteFile(testfile, []byte("some bytes"), os.ModePerm)
	assert.NoError(t, err)
	c.HostKeys = []string{testfile}
	err = c.checkAndLoadHostKeys(configDir, serverConfig)
	assert.Error(t, err)
	err = os.Remove(testfile)
	assert.NoError(t, err)
	keysDir := filepath.Join(os.TempDir(), "keys")
	err = os.MkdirAll(keysDir, os.ModePerm)
	assert.NoError(t, err)
	rsaKeyName := filepath.Join(keysDir, defaultPrivateRSAKeyName)
	ecdsaKeyName := filepath.Join(keysDir, defaultPrivateECDSAKeyName)
	ed25519KeyName := filepath.Join(keysDir, defaultPrivateEd25519KeyName)
	nonDefaultKeyName := filepath.Join(keysDir, "akey")
	c.HostKeys = []string{nonDefaultKeyName, rsaKeyName, ecdsaKeyName, ed25519KeyName}
	err = c.checkAndLoadHostKeys(configDir, serverConfig)
	assert.Error(t, err)
	c.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA256}
	c.HostKeys = []string{ecdsaKeyName}
	err = c.checkAndLoadHostKeys(configDir, serverConfig)
	assert.Error(t, err)
	c.HostKeyAlgorithms = preferredHostKeyAlgos
	err = c.checkAndLoadHostKeys(configDir, serverConfig)
	assert.NoError(t, err)
	assert.FileExists(t, rsaKeyName)
	assert.FileExists(t, ecdsaKeyName)
	assert.FileExists(t, ed25519KeyName)
	assert.NoFileExists(t, nonDefaultKeyName)
	err = os.Remove(rsaKeyName)
	assert.NoError(t, err)
	err = os.Remove(ecdsaKeyName)
	assert.NoError(t, err)
	err = os.Remove(ed25519KeyName)
	assert.NoError(t, err)
	if runtime.GOOS != osWindows {
		err = os.Chmod(keysDir, 0551)
		assert.NoError(t, err)
		c.HostKeys = nil
		err = c.checkAndLoadHostKeys(keysDir, serverConfig)
		assert.Error(t, err)
		c.HostKeys = []string{rsaKeyName, ecdsaKeyName}
		err = c.checkAndLoadHostKeys(configDir, serverConfig)
		assert.Error(t, err)
		c.HostKeys = []string{ecdsaKeyName, rsaKeyName}
		err = c.checkAndLoadHostKeys(configDir, serverConfig)
		assert.Error(t, err)
		c.HostKeys = []string{ed25519KeyName}
		err = c.checkAndLoadHostKeys(configDir, serverConfig)
		assert.Error(t, err)
		err = os.Chmod(keysDir, 0755)
		assert.NoError(t, err)
	}
	err = os.RemoveAll(keysDir)
	assert.NoError(t, err)
}

func TestCertCheckerInitErrors(t *testing.T) {
	c := Configuration{}
	c.TrustedUserCAKeys = []string{".", "missing file"}
	err := c.initializeCertChecker("")
	assert.Error(t, err)
	testfile := filepath.Join(os.TempDir(), "invalidkey")
	err = os.WriteFile(testfile, []byte("some bytes"), os.ModePerm)
	assert.NoError(t, err)
	c.TrustedUserCAKeys = []string{testfile}
	err = c.initializeCertChecker("")
	assert.Error(t, err)
	err = os.Remove(testfile)
	assert.NoError(t, err)
}

func TestRecoverer(t *testing.T) {
	c := Configuration{}
	c.AcceptInboundConnection(nil, nil)
	connID := "connectionID"
	connection := &Connection{
		BaseConnection: common.NewBaseConnection(connID, common.ProtocolSFTP, "", "", dataprovider.User{}),
	}
	c.handleSftpConnection(nil, connection)
	sshCmd := sshCommand{
		command:    "cd",
		connection: connection,
	}
	err := sshCmd.handle()
	assert.EqualError(t, err, common.ErrGenericFailure.Error())
	scpCmd := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: connection,
		},
	}
	err = scpCmd.handle()
	assert.EqualError(t, err, common.ErrGenericFailure.Error())
	assert.Len(t, common.Connections.GetStats(""), 0)
	assert.Equal(t, int32(0), common.Connections.GetTotalTransfers())
}

func TestListernerAcceptErrors(t *testing.T) {
	errFake := errors.New("a fake error")
	listener := newFakeListener(errFake)
	c := Configuration{}
	err := c.serve(listener, nil)
	require.EqualError(t, err, errFake.Error())
	err = listener.Close()
	require.NoError(t, err)

	errNetFake := &fakeNetError{error: errFake}
	listener = newFakeListener(errNetFake)
	err = c.serve(listener, nil)
	require.EqualError(t, err, errFake.Error())
	err = listener.Close()
	require.NoError(t, err)
}

type fakeNetError struct {
	error
	count int
}

func (e *fakeNetError) Timeout() bool {
	return false
}

func (e *fakeNetError) Temporary() bool {
	e.count++
	return e.count < 10
}

func (e *fakeNetError) Error() string {
	return e.error.Error()
}

type fakeListener struct {
	server net.Conn
	client net.Conn
	err    error
}

func (l *fakeListener) Accept() (net.Conn, error) {
	return l.client, l.err
}

func (l *fakeListener) Close() error {
	errClient := l.client.Close()
	errServer := l.server.Close()
	if errServer != nil {
		return errServer
	}
	return errClient
}

func (l *fakeListener) Addr() net.Addr {
	return l.server.LocalAddr()
}

func newFakeListener(err error) net.Listener {
	server, client := net.Pipe()

	return &fakeListener{
		server: server,
		client: client,
		err:    err,
	}
}

func TestLoadRevokedUserCertsFile(t *testing.T) {
	r := revokedCertificates{
		certs: map[string]bool{},
	}
	err := r.load()
	assert.NoError(t, err)
	r.filePath = filepath.Join(os.TempDir(), "sub", "testrevoked")
	err = os.MkdirAll(filepath.Dir(r.filePath), os.ModePerm)
	assert.NoError(t, err)
	err = os.WriteFile(r.filePath, []byte(`no json`), 0644)
	assert.NoError(t, err)
	err = r.load()
	assert.Error(t, err)
	r.filePath = filepath.Dir(r.filePath)
	err = r.load()
	assert.Error(t, err)
	err = os.RemoveAll(r.filePath)
	assert.NoError(t, err)
}

func TestMaxUserSessions(t *testing.T) {
	connection := &Connection{
		BaseConnection: common.NewBaseConnection(xid.New().String(), common.ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    "user_max_sessions",
				HomeDir:     filepath.Clean(os.TempDir()),
				MaxSessions: 1,
			},
		}),
	}
	err := common.Connections.Add(connection)
	assert.NoError(t, err)

	c := Configuration{}
	c.handleSftpConnection(nil, connection)

	buf := make([]byte, 65535)
	stdErrBuf := make([]byte, 65535)
	mockSSHChannel := MockChannel{
		Buffer:       bytes.NewBuffer(buf),
		StdErrBuffer: bytes.NewBuffer(stdErrBuf),
	}

	conn := &Connection{
		BaseConnection: common.NewBaseConnection(xid.New().String(), common.ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    "user_max_sessions",
				HomeDir:     filepath.Clean(os.TempDir()),
				MaxSessions: 1,
			},
		}),
		channel: &mockSSHChannel,
	}

	sshCmd := sshCommand{
		command:    "cd",
		connection: conn,
	}
	err = sshCmd.handle()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "too many open sessions")
	}
	scpCmd := scpCommand{
		sshCommand: sshCommand{
			command:    "scp",
			connection: conn,
		},
	}
	err = scpCmd.handle()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "too many open sessions")
	}

	common.Connections.Remove(connection.GetID())
	assert.Len(t, common.Connections.GetStats(""), 0)
	assert.Equal(t, int32(0), common.Connections.GetTotalTransfers())
}

func TestCanReadSymlink(t *testing.T) {
	connection := &Connection{
		BaseConnection: common.NewBaseConnection(xid.New().String(), common.ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: "user_can_read_symlink",
				HomeDir:  filepath.Clean(os.TempDir()),
				Permissions: map[string][]string{
					"/":    {dataprovider.PermAny},
					"/sub": {dataprovider.PermUpload},
				},
			},
			Filters: dataprovider.UserFilters{
				BaseUserFilters: sdk.BaseUserFilters{
					FilePatterns: []sdk.PatternsFilter{
						{
							Path:           "/denied",
							DeniedPatterns: []string{"*.txt"},
							DenyPolicy:     sdk.DenyPolicyHide,
						},
					},
				},
			},
		}),
	}
	err := connection.canReadLink("/sub/link")
	assert.ErrorIs(t, err, sftp.ErrSSHFxPermissionDenied)

	err = connection.canReadLink("/denied/file.txt")
	assert.ErrorIs(t, err, sftp.ErrSSHFxNoSuchFile)
}

func TestAuthenticationErrors(t *testing.T) {
	sftpAuthError := newAuthenticationError(nil, "", "")
	loginMethod := dataprovider.SSHLoginMethodPassword
	username := "test user"
	err := newAuthenticationError(fmt.Errorf("cannot validate credentials: %w", util.NewRecordNotFoundError("not found")),
		loginMethod, username)
	assert.ErrorIs(t, err, sftpAuthError)
	assert.ErrorIs(t, err, util.ErrNotFound)
	var sftpAuthErr *authenticationError
	if assert.ErrorAs(t, err, &sftpAuthErr) {
		assert.Equal(t, loginMethod, sftpAuthErr.getLoginMethod())
		assert.Equal(t, username, sftpAuthErr.getUsername())
	}
	err = newAuthenticationError(fmt.Errorf("cannot validate credentials: %w", fs.ErrPermission), loginMethod, username)
	assert.ErrorIs(t, err, sftpAuthError)
	assert.NotErrorIs(t, err, util.ErrNotFound)
	err = newAuthenticationError(fmt.Errorf("cert has wrong type %d", ssh.HostCert), loginMethod, username)
	assert.ErrorIs(t, err, sftpAuthError)
	assert.NotErrorIs(t, err, util.ErrNotFound)
	err = newAuthenticationError(errors.New("ssh: certificate signed by unrecognized authority"), loginMethod, username)
	assert.ErrorIs(t, err, sftpAuthError)
	assert.NotErrorIs(t, err, util.ErrNotFound)
	err = newAuthenticationError(nil, loginMethod, username)
	assert.ErrorIs(t, err, sftpAuthError)
	assert.NotErrorIs(t, err, util.ErrNotFound)
}

type mockCommandExecutor struct {
	Output []byte
	Err    error
}

func (f mockCommandExecutor) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f.Output, f.Err
}

type mockConnMetadata struct {
	ssh.ConnMetadata
}

func (mockConnMetadata) User() string {
	return "user"
}

func (mockConnMetadata) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2022}
}

func TestVerifyWithOPKSSH(t *testing.T) {
	sshCert := []byte(`ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAg4+hKHVPKv183MU/Q7XD/mzDBFSc2YY3eraltxLMGJo0AAAADAQABAAABAQCe6jMoy1xCQgiZkZJ7gi6NLj4uRqz2OaUGK/OJYZTfBqK+SlS9iymAluHu9K+cc4+0qxx0gn7dRTJWINSgzvca6ayYe995EKgD1hE5krh9BH0bRrXB+hGqyslcZOgLNO+v8jYojClQbRtET2tS+xb4k33GCuL5wgla2790ZgOQgs7huQUjG0S8c1W+EYt6fI4cWE/DeEBnv9sqryS8rOb0PbM6WUd7XBadwySFWYQUX0ei56GNt12Z4gADEGlFQV/OnV0PvnTcAMGUl0rfToPgJ4jgogWKoTVWuZ9wyA/x+2LRLRvgm2a969ig937/AH0i0Wq+FzqfK7EXQ99Yf5K/AAAAAAAAAAAAAAACAAAAFGhvc3QuZXhhbXBsZS5jb20ta2V5AAAAFAAAABBob3N0LmV4YW1wbGUuY29tAAAAAGXEzYAAAAAAd8sP4wAAAAAAAAAAAAAAAAAAARcAAAAHc3NoLXJzYQAAAAMBAAEAAAEBAL4PXUPSERufZWCW/hhEnylk3IeMgaa+2HcNY5Cur77a8fYy6OYZAPF+vhJUT0akwGUpTeXAZumAgHECDrJlw1J+jo9ZVT0AKDo0wU77IzNzYxob7+dpB02NJ7DLAXmPauQ07Zc5pWJFVKtmuh7YH9pjYtNXSMOXye7k06PBGzX+ztIt7nPWvD9fR2mZeTSoljeBCGZHwdlnV2ESQlQbBoEI93RPxqxJh/UCDatQPhpDbyverr2ZvB9Y45rqsx6ZVmu5RXl3MfBU1U21W/4ia2di3PybyD4rSmVoam0efcqxo6cBKSHe26OFoTuS9zgdH0iCWL37vqOFmJ7eH91M3nMAAAEUAAAADHJzYS1zaGEyLTI1NgAAAQA/ByIegNZYJRRl413S/8LxGvTZnbxsPwaluoJ/54niGZV9P28THz7d9jXfSHPjalhH93jNPfTYXvI4opnDC37ua1Nu8KKfk40IWXnnDdZLWraUxEidIzhmfVtz8kGdGoFQ8H0EzubL7zKNOTlfSfOoDlmQVOuxT/+eh2mEp4ri0/+8J1mLfLBr8tREX0/iaNjK+RKdcyTMicKursAYMCDdu8vlaphxea+ocyHM9izSX/l33t44V13ueTqIOh2Zbl2UE2k+jk+0dc1CmV0SEoiWiIyt8TRM4yQry1vPlQLsrf28sYM/QMwnhCVhyZO3vs5F25aQWrB9d51VEzBW9/fd host.example.com`)
	key, _, _, _, err := ssh.ParseAuthorizedKey(sshCert)
	require.NoError(t, err)
	cert, ok := key.(*ssh.Certificate)
	require.True(t, ok)
	c := Configuration{}
	c.executor = mockCommandExecutor{
		Err: errors.New("test error"),
	}
	err = c.verifyWithOPKSSH("user", cert)
	assert.Error(t, err)

	c.executor = mockCommandExecutor{}
	err = c.verifyWithOPKSSH("", cert)
	assert.Error(t, err)

	c.executor = mockCommandExecutor{
		Output: ssh.MarshalAuthorizedKey(cert),
	}
	err = c.verifyWithOPKSSH("", cert)
	assert.Error(t, err)

	c.executor = mockCommandExecutor{
		Output: ssh.MarshalAuthorizedKey(cert.SignatureKey),
	}
	err = c.verifyWithOPKSSH("", cert)
	assert.NoError(t, err)
	c.OPKSSHPath = "opkssh"
	fp := ssh.FingerprintSHA256(cert.Key)
	revokedCertManager.mu.Lock()
	revokedCertManager.certs[fp] = true
	revokedCertManager.mu.Unlock()
	defer func() {
		revokedCertManager.mu.Lock()
		delete(revokedCertManager.certs, fp)
		revokedCertManager.mu.Unlock()
	}()
	_, err = c.validatePublicKeyCredentials(mockConnMetadata{}, cert)
	assert.ErrorContains(t, err, "is revoked")
}

func TestOsFsRootEscapeMatrix(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip(`This test is POSIX-specific`)
	}
	base := t.TempDir()
	realhome := filepath.Join(base, "realhome")
	if err := os.MkdirAll(filepath.Join(base, "outside", "exdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "realhome_evil"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realhome, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	// rootDir is a symlink to the real home
	if err := os.Symlink(realhome, filepath.Join(base, "homelink")); err != nil {
		t.Fatal(err)
	}

	links := map[string]string{
		"a/sub":         "..",                                // in-home: a/sub -> realhome
		"dirlink_out":   "../outside",                        // existing dir symlink -> outside
		"dirlink_in":    "a",                                 // existing dir symlink -> in-home
		"danglingdir":   "../outside/nope",                   // dangling intermediate -> outside
		"evil_rel":      "../outside/x",                      // dangling leaf, relative, escaping
		"evil_abs":      filepath.Join(base, "outside", "x"), // dangling leaf, absolute, escaping
		"evil_existing": "../outside",                        // existing leaf -> outside dir
		"evil_sibling":  "../realhome_evil",                  // existing leaf -> prefix-sibling
		"chain1":        "chain2",                            // in-home chain
		"chain2":        "a",
		"ok_leaf":       "a/missingfile", // in-home dangling
	}
	for link, target := range links {
		if err := os.Symlink(target, filepath.Join(realhome, link)); err != nil {
			t.Fatalf("symlink %s -> %s: %v", link, target, err)
		}
	}

	fs := vfs.NewOsFs("conn", filepath.Join(base, "homelink"), "", nil).(*vfs.OsFs)

	// sanity: confirm the negative cases genuinely escape.
	if tgt, _ := filepath.EvalSymlinks(filepath.Join(realhome, "evil_existing")); tgt == "" || strings.HasPrefix(tgt, realhome+string(os.PathSeparator)) {
		t.Fatalf("test setup error: evil_existing does not escape the home, resolved %q", tgt)
	}

	// ResolvePath is lexical so each escaping path resolves without error but
	// every operation on it must be blocked, while in-home paths stay usable.
	mustReject := []string{
		"/evil_rel",                  // dangling leaf rel
		"/evil_abs",                  // dangling leaf abs
		"/evil_existing",             // existing leaf -> outside
		"/evil_existing/sub",         // through existing escaping leaf
		"/evil_sibling/file",         // prefix-sibling boundary
		"/dirlink_out/exdir/newfile", // existing dir reached via escaping symlink
		"/dirlink_out/newfile",       // escaping intermediate symlink (existing)
		"/danglingdir/newfile",       // dangling intermediate
		"/a/sub/evil_rel",            // nested in-home symlink + escaping dangling leaf
		"/a/sub/evil_existing",       // nested in-home symlink + escaping existing leaf
	}
	for _, p := range mustReject {
		r, err := fs.ResolvePath(p)
		if err != nil {
			t.Errorf("ResolvePath(%q) returned %v, want nil (confinement is enforced at operation time)", p, err)
			continue
		}
		if _, statErr := fs.Stat(r); !fs.IsPermission(statErr) {
			t.Errorf("ESCAPE: %q must be blocked at operation time, got %v", p, statErr)
		}
	}

	mustAllow := []string{
		"/ok_leaf",            // in-home dangling leaf
		"/dirlink_in/newfile", // in-home dir symlink
		"/dirlink_in",         // the in-home symlink itself
		"/chain1/newfile",     // in-home chain
		"/a/newfile",          // new file in existing dir
		"/newfile",            // new file in home root
		"/a/sub/newfile",      // new file reached via in-home symlink
		"/a/b/c/deepnew",      // several new nested dirs
	}
	for _, p := range mustAllow {
		r, err := fs.ResolvePath(p)
		if err != nil {
			t.Errorf("false denial: in-home path %q ResolvePath error: %v", p, err)
			continue
		}
		// an in-home path is never a confinement error: it either exists or not
		if _, statErr := fs.Stat(r); fs.IsPermission(statErr) {
			t.Errorf("false denial: in-home path %q blocked: %v", p, statErr)
		}
	}

	// end-to-end proof: drive the real create flow for an escaping dangling leaf and
	// confirm nothing is written outside the home
	probe := filepath.Join(base, "outside", "x")
	if rp, err := fs.ResolvePath("/evil_rel"); err == nil {
		if f, _, _, oerr := fs.Create(rp, 0, 0); oerr == nil {
			f.Close()
		}
	}
	if _, err := os.Stat(probe); !os.IsNotExist(err) {
		t.Errorf("ESCAPE: a file was created outside the home at %q", probe)
	}
}

func TestOsFsResolvePathDotDotThroughSymlink(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip(`This test is POSIX-specific`)
	}
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(filepath.Join(home, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(home, "sub", "q")); err != nil {
		t.Fatal(err)
	}
	pTarget := filepath.Join(home, "sub", "q") + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "escape"
	if err := os.Symlink(pTarget, filepath.Join(home, "p")); err != nil {
		t.Fatal(err)
	}

	fs := vfs.NewOsFs("conn", home, "", nil).(*vfs.OsFs)
	// ResolvePath is lexical; the escape is blocked when the path is used.
	r, err := fs.ResolvePath("/p")
	if err != nil {
		t.Fatalf("ResolvePath(/p) returned %v, want nil", err)
	}
	if f, _, _, oerr := fs.Create(r, 0, 0); oerr == nil {
		if f != nil {
			f.Close()
		}
		t.Errorf("ESCAPE: /p resolves outside the home but the create was allowed (resolved=%q)", r)
	}
	if _, serr := os.Stat(filepath.Join(base, "escape")); !os.IsNotExist(serr) {
		t.Errorf("ESCAPE: a file was created outside the home")
	}
}

func TestOsFsReadlinkSymlinkedHome(t *testing.T) {
	base := t.TempDir()
	realhome := filepath.Join(base, "realhome")
	if err := os.MkdirAll(filepath.Join(realhome, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realhome, filepath.Join(base, "homelink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/target", filepath.Join(realhome, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../escape", filepath.Join(realhome, "esc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(realhome, "sub", "q")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/q/../escape", filepath.Join(realhome, "esc2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(realhome, "sub", "target"), filepath.Join(realhome, "abs_in")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(realhome, "abs_out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b", filepath.Join(realhome, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("c", filepath.Join(realhome, "b")); err != nil {
		t.Fatal(err)
	}
	fs := vfs.NewOsFs("c", filepath.Join(base, "homelink"), "", nil).(*vfs.OsFs)
	// close the root so the TempDir cleanup works on Windows too
	defer fs.Close()

	inRoot := map[string]string{
		"link": "/sub/target",
		"a":    "/b", // one-level (not /c)
	}
	for link, want := range inRoot {
		if got, err := fs.Readlink(filepath.Join(base, "homelink", link)); err != nil || got != want {
			t.Errorf("Readlink(%s) = %q, %v; want %q", link, got, err, want)
		}
	}
	// targets that escape the root are rejected, matching what an access through
	// the link would do: "esc2" escapes through an intermediate symlink and must
	// not be collapsed away lexically, an absolute target is reinterpreted by
	// os.Root and rejected too
	for _, link := range []string{"esc", "esc2", "abs_in", "abs_out"} {
		if _, err := fs.Readlink(filepath.Join(base, "homelink", link)); err == nil {
			t.Errorf("Readlink(%s) did not reject an escaping target", link)
		}
	}
}

func TestOsFsRelativeToRootUNCNoLoop(t *testing.T) {
	fs := vfs.NewOsFs("c", `\\host\share`, "", nil).(*vfs.OsFs)
	if got := fs.GetRelativePath(`\\host\share\`); got != "/" {
		t.Errorf("GetRelativePath(UNC root) = %q, want /", got)
	}
}

func TestOsFsResolvePathSymlinkLoops(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	fs := vfs.NewOsFs("conn", home, "", nil).(*vfs.OsFs)
	// close the root so the TempDir cleanup works on Windows too
	defer fs.Close()

	mustSymlink := func(target, link string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}

	mustSymlink("loop_b", "loop_a") // mutual loop, caught by EvalSymlinks (ELOOP)
	mustSymlink("loop_a", "loop_b")
	mustSymlink("self", "self") // self loop, caught by EvalSymlinks
	// self-reference through a missing component: the resolver detects the
	// nonexistent component and returns instead of looping
	mustSymlink("missing/../dangling_self", "dangling_self")

	for _, p := range []string{"/loop_a", "/loop_b", "/self", "/dangling_self"} {
		_, err := fs.ResolvePath(p)
		t.Logf("loop case %q terminated, err=%v", p, err)
	}
}

func TestCheckAuthErrorAccountConfig(t *testing.T) {
	oldConfig := common.Config
	cfg := common.Config
	cfg.DefenderConfig.Enabled = true
	cfg.DefenderConfig.Driver = common.DefenderDriverMemory
	cfg.DefenderConfig.Threshold = 100
	cfg.DefenderConfig.ScoreInvalid = 2
	cfg.DefenderConfig.ScoreValid = 2
	err := common.Initialize(cfg, 0)
	require.NoError(t, err)

	t.Cleanup(func() {
		err := common.Initialize(oldConfig, 0)
		assert.NoError(t, err)
	})

	newAuthError := func(err error, username string) error {
		return &authenticationError{
			err:         err,
			loginMethod: dataprovider.SSHLoginMethodPublicKey,
			username:    username,
		}
	}
	ip := "172.16.44.9"
	checkAuthError(ip, &ssh.ServerAuthError{
		Errors: []error{newAuthError(dataprovider.ErrPlaceholderUnset, "misconfigured")},
	})
	hosts, err := common.GetDefenderHosts()
	assert.NoError(t, err)
	assert.Empty(t, hosts)

	checkAuthError(ip, &ssh.ServerAuthError{
		Errors: []error{
			newAuthError(dataprovider.ErrPlaceholderUnset, "misconfigured"),
			newAuthError(dataprovider.ErrInvalidCredentials, "guessed"),
		},
	})
	hosts, err = common.GetDefenderHosts()
	assert.NoError(t, err)
	assert.Len(t, hosts, 1, "the guess following the misconfiguration is scored")
	common.DeleteDefenderHost(ip)
}

func TestReserveOpenDir(t *testing.T) {
	oldValue := common.Config.MaxPerHostConnections
	t.Cleanup(func() { common.Config.MaxPerHostConnections = oldValue })
	const maxOpenDirs = 4
	common.Config.MaxPerHostConnections = maxOpenDirs

	newConn := func(remoteAddr string) *Connection {
		return &Connection{
			BaseConnection: common.NewBaseConnection(xid.New().String(), common.ProtocolSFTP, "", remoteAddr,
				dataprovider.User{}),
		}
	}
	// the connections of one IP share the limit
	c1 := newConn("192.0.2.1:1234")
	c2 := newConn("192.0.2.1:5678")
	releases := make([]func(), 0, maxOpenDirs)
	for i := range maxOpenDirs {
		c := c1
		if i%2 == 1 {
			c = c2
		}
		release, err := c.reserveOpenDir()
		require.NoError(t, err)
		releases = append(releases, release)
	}
	_, err := c1.reserveOpenDir()
	assert.ErrorIs(t, err, errTooManyOpenDirs)
	_, err = c2.reserveOpenDir()
	assert.ErrorIs(t, err, errTooManyOpenDirs)
	// another IP has its own limit
	release, err := newConn("192.0.2.2:1234").reserveOpenDir()
	require.NoError(t, err)
	release()
	// releasing twice frees one slot
	releases[0]()
	releases[0]()
	release, err = c2.reserveOpenDir()
	require.NoError(t, err)
	_, err = c1.reserveOpenDir()
	assert.ErrorIs(t, err, errTooManyOpenDirs)
	release()
	for _, release := range releases[1:] {
		release()
	}
	// 0 means unlimited
	common.Config.MaxPerHostConnections = 0
	for range maxOpenDirs + 1 {
		release, err := c1.reserveOpenDir()
		require.NoError(t, err)
		defer release()
	}
}

func TestSessionSlot(t *testing.T) {
	var open atomic.Int32
	// a channel without handler
	open.Add(1)
	s := newSessionSlot(&open)
	s.release()
	assert.Zero(t, open.Load())
	// the last of the channel and the handler frees the slot, in either order
	open.Add(1)
	s = newSessionSlot(&open)
	s.acquire()
	s.release()
	assert.Equal(t, int32(1), open.Load())
	s.release()
	assert.Zero(t, open.Load())
}

func TestTransferAbortSignal(t *testing.T) {
	testfile := "testfile_abort"
	file, err := os.Create(testfile)
	assert.NoError(t, err)
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	baseTransfer := common.NewBaseTransfer(file, conn, nil, file.Name(), file.Name(), testfile,
		common.TransferUpload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer := newTransfer(baseTransfer, nil, nil, nil)
	n, err := transfer.WriteAt([]byte("test"), 0)
	assert.NoError(t, err)
	assert.Equal(t, 4, n)
	transfer.SignalClose(common.ErrQuotaExceeded)
	_, err = transfer.WriteAt([]byte("test"), 4)
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
	}
	assert.ErrorIs(t, transfer.ErrTransfer, common.ErrQuotaExceeded)
	n, err = transfer.WriteAt([]byte("test"), 8)
	assert.Equal(t, 0, n)
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
	}
	info, err := file.Stat()
	if assert.NoError(t, err) {
		assert.Equal(t, int64(8), info.Size())
	}
	_, err = transfer.ReadAt(make([]byte, 4), 0)
	assert.Error(t, err)
	err = transfer.Close()
	assert.Error(t, err)

	// the quota error removed the partial upload, recreate the file for the download
	err = os.WriteFile(testfile, []byte("test data"), 0666)
	assert.NoError(t, err)
	file, err = os.Open(testfile)
	require.NoError(t, err)
	baseTransfer = common.NewBaseTransfer(file, conn, nil, file.Name(), file.Name(), testfile,
		common.TransferDownload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{})
	transfer = newTransfer(baseTransfer, nil, nil, nil)
	n, err = transfer.ReadAt(make([]byte, 4), 0)
	assert.NoError(t, err)
	assert.Equal(t, 4, n)
	transfer.SignalClose(common.ErrReadQuotaExceeded)
	_, err = transfer.ReadAt(make([]byte, 4), 0)
	assert.Error(t, err)
	assert.ErrorIs(t, transfer.ErrTransfer, common.ErrReadQuotaExceeded)
	err = transfer.Close()
	assert.Error(t, err)

	err = os.Remove(testfile)
	assert.NoError(t, err)
}

type noDiskSizeFs struct {
	vfs.Fs
}

func (fs *noDiskSizeFs) GetAvailableDiskSize(_ string) (*sftp.StatVFS, error) {
	return nil, vfs.ErrStorageSizeUnavailable
}

func TestStatVFSNegativeUsedQuota(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
			HomeDir:  os.TempDir(),
		},
	}
	connection := &Connection{
		BaseConnection: common.NewBaseConnection("", common.ProtocolSFTP, "", "", user),
	}
	fs := &noDiskSizeFs{Fs: vfs.NewOsFs("", os.TempDir(), "", nil)}
	for _, quotaResult := range []vfs.QuotaCheckResult{
		{HasSpace: true, UsedSize: -8 * 1024 * 1024 * 1024 * 1024, UsedFiles: -1000000},
		{HasSpace: true, QuotaSize: 1000, UsedSize: -1000, QuotaFiles: 10, UsedFiles: -10},
		{HasSpace: true, QuotaSize: 1000, UsedSize: 2000, QuotaFiles: 10, UsedFiles: 20},
	} {
		stat, err := connection.getStatVFSFromQuotaResult(fs, "/", quotaResult)
		require.NoError(t, err)
		assert.Greater(t, stat.Bsize, uint64(0))
		assert.LessOrEqual(t, stat.Bfree, stat.Blocks)
		assert.LessOrEqual(t, stat.Ffree, stat.Files)
	}
}

func TestTransferReadQuotaAtEOF(t *testing.T) {
	testfile := "testfile_read_eof"
	err := os.WriteFile(testfile, []byte("test data"), 0666)
	assert.NoError(t, err)
	file, err := os.Open(testfile)
	require.NoError(t, err)
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	baseTransfer := common.NewBaseTransfer(file, conn, nil, file.Name(), file.Name(), testfile,
		common.TransferDownload, 0, 0, 0, 0, false, fs, dataprovider.TransferQuota{AllowedDLSize: 4})
	transfer := newTransfer(baseTransfer, nil, nil, nil)
	// the read reaches the end of the file and returns the data together with io.EOF
	_, err = transfer.ReadAt(make([]byte, 32), 0)
	if assert.Error(t, err) {
		assert.ErrorIs(t, err, sftp.ErrSSHFxFailure)
		assert.ErrorIs(t, err, common.ErrReadQuotaExceeded)
	}
	assert.ErrorIs(t, transfer.ErrTransfer, common.ErrReadQuotaExceeded)
	err = transfer.Close()
	assert.Error(t, err)

	err = os.Remove(testfile)
	assert.NoError(t, err)
}

func TestUploadWriteAfterError(t *testing.T) {
	testfile := filepath.Join(os.TempDir(), "testfile_after_error")
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
			HomeDir:  os.TempDir(),
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	data := []byte("1234567890")
	transferQuota := dataprovider.TransferQuota{}
	newResume := func() *transfer {
		err := os.WriteFile(testfile, data, 0666)
		require.NoError(t, err)
		file, err := os.OpenFile(testfile, os.O_WRONLY, 0666)
		require.NoError(t, err)
		baseTransfer := common.NewBaseTransfer(file, conn, nil, testfile, testfile, "/testfile_after_error",
			common.TransferUpload, 10, 10, 0, 0, false, fs, transferQuota)
		return newTransfer(baseTransfer, nil, nil, nil)
	}
	// the writes in flight when the transfer is aborted fill the holes
	tr := newResume()
	tr.SignalClose(common.ErrTransferAborted)
	n, err := tr.WriteAt(data, 30)
	assert.Error(t, err)
	assert.Equal(t, 10, n)
	n, err = tr.WriteAt(data, 20)
	assert.Error(t, err)
	assert.Equal(t, 10, n)
	n, err = tr.WriteAt(data, 10)
	assert.Error(t, err)
	assert.Equal(t, 10, n)
	n, err = tr.WriteAt(data, 20)
	assert.Error(t, err)
	assert.Equal(t, 0, n)
	n, err = tr.WriteAt(data, 40)
	assert.Error(t, err)
	assert.Equal(t, 0, n)
	assert.Error(t, tr.Close())
	content, err := os.ReadFile(testfile)
	assert.NoError(t, err)
	assert.Equal(t, bytes.Repeat(data, 4), content)
	// without holes nothing is accepted after the error
	tr = newResume()
	tr.SignalClose(common.ErrTransferAborted)
	n, err = tr.WriteAt(data, 10)
	assert.Error(t, err)
	assert.Equal(t, 10, n)
	n, err = tr.WriteAt(data, 10)
	assert.Error(t, err)
	assert.Equal(t, 0, n)
	n, err = tr.WriteAt(data, 0)
	assert.Error(t, err)
	assert.Equal(t, 0, n)
	assert.Error(t, tr.Close())
	content, err = os.ReadFile(testfile)
	assert.NoError(t, err)
	assert.Equal(t, bytes.Repeat(data, 2), content)
	// a hole left at the close, the added content is removed
	tr = newResume()
	tr.SignalClose(common.ErrTransferAborted)
	n, err = tr.WriteAt(data, 20)
	assert.Error(t, err)
	assert.Equal(t, 10, n)
	n, err = tr.WriteAt(data, 30)
	assert.Error(t, err)
	assert.Equal(t, 0, n)
	assert.Error(t, tr.Close())
	content, err = os.ReadFile(testfile)
	assert.NoError(t, err)
	assert.Equal(t, data, content)
	// the holes cannot be filled if the transfer is aborted because the user is over quota
	tr = newResume()
	tr.SignalClose(conn.GetQuotaExceededError())
	n, err = tr.WriteAt(data, 20)
	assert.ErrorIs(t, err, common.ErrQuotaExceeded)
	assert.Equal(t, 10, n)
	n, err = tr.WriteAt(data, 10)
	assert.ErrorIs(t, err, common.ErrQuotaExceeded)
	assert.Equal(t, 0, n)
	assert.Error(t, tr.Close())
	content, err = os.ReadFile(testfile)
	assert.NoError(t, err)
	assert.Equal(t, data, content)
	// or if its limits are exceeded, also if it was aborted for another reason
	transferQuota = dataprovider.TransferQuota{AllowedULSize: 15}
	for _, aborted := range []bool{false, true} {
		tr = newResume()
		n, err = tr.WriteAt(data, 30)
		assert.NoError(t, err)
		assert.Equal(t, 10, n)
		if aborted {
			tr.SignalClose(common.ErrTransferAborted)
		}
		n, err = tr.WriteAt(data, 20)
		assert.Error(t, err)
		assert.Equal(t, 10, n)
		n, err = tr.WriteAt(data, 10)
		assert.Error(t, err)
		assert.Equal(t, 0, n)
		assert.Error(t, tr.Close())
		content, err = os.ReadFile(testfile)
		assert.NoError(t, err)
		assert.Equal(t, data, content)
	}
	assert.NoError(t, os.Remove(testfile))
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestUploadReadAfterError(t *testing.T) {
	testfile := filepath.Join(os.TempDir(), "testfile_read_after_error")
	data := []byte("1234567890")
	err := os.WriteFile(testfile, data, 0666)
	require.NoError(t, err)
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testuser",
			HomeDir:  os.TempDir(),
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := common.NewBaseConnection("", common.ProtocolSFTP, "", "", user)
	file, err := os.OpenFile(testfile, os.O_RDWR, 0666)
	require.NoError(t, err)
	baseTransfer := common.NewBaseTransfer(file, conn, nil, testfile, testfile, "/testfile_read_after_error",
		common.TransferUpload, 10, 10, 0, 0, false, fs, dataprovider.TransferQuota{})
	tr := newTransfer(baseTransfer, nil, nil, nil)
	buf := make([]byte, len(data))
	n, err := tr.ReadAt(buf, 0)
	assert.NoError(t, err)
	assert.Equal(t, len(data), n)
	tr.TransferError(errors.New("write error"))
	n, err = tr.ReadAt(buf, 0)
	assert.Error(t, err)
	assert.Equal(t, 0, n)
	assert.Error(t, tr.Close())
	err = os.Remove(testfile)
	assert.NoError(t, err)
}
