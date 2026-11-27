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
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

func TestTransferUpdateQuota(t *testing.T) {
	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{})
	transfer := BaseTransfer{
		Connection:   conn,
		transferType: TransferUpload,
		Fs:           vfs.NewOsFs("", os.TempDir(), "", nil),
	}
	transfer.BytesReceived.Store(123)
	errFake := errors.New("fake error")
	transfer.TransferError(errFake)
	err := transfer.Close()
	if assert.Error(t, err) {
		assert.EqualError(t, err, errFake.Error())
	}
	mappedPath := filepath.Join(os.TempDir(), "vdir")
	vdirPath := "/vdir"
	conn.User.VirtualFolders = append(conn.User.VirtualFolders, vfs.VirtualFolder{
		BaseVirtualFolder: vfs.BaseVirtualFolder{
			MappedPath: mappedPath,
		},
		VirtualPath: vdirPath,
		QuotaFiles:  -1,
		QuotaSize:   -1,
	})
	transfer.ErrTransfer = nil
	transfer.BytesReceived.Store(1)
	transfer.requestPath = "/vdir/file"
	assert.True(t, transfer.updateQuota(1, 0, transfer.isUploadDiscarded()))
	err = transfer.Close()
	assert.NoError(t, err)

	transfer.ErrTransfer = errFake
	transfer.Fs = newMockOsFs(true, "", "", "S3Fs fake")
	assert.False(t, transfer.updateQuota(1, 0, transfer.isUploadDiscarded()))
}

func TestTransferThrottling(t *testing.T) {
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:          "test",
			UploadBandwidth:   50,
			DownloadBandwidth: 40,
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	testFileSize := int64(131072)
	wantedUploadElapsed := 1000 * (testFileSize / 1024) / u.UploadBandwidth
	wantedDownloadElapsed := 1000 * (testFileSize / 1024) / u.DownloadBandwidth
	// some tolerance
	wantedUploadElapsed -= wantedDownloadElapsed / 10
	wantedDownloadElapsed -= wantedDownloadElapsed / 10
	conn := NewBaseConnection("id", ProtocolSCP, "", "", u)
	transfer := NewBaseTransfer(nil, conn, nil, "", "", "", TransferUpload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	transfer.BytesReceived.Store(testFileSize)
	transfer.Connection.UpdateLastActivity()
	startTime := transfer.Connection.GetLastActivity()
	transfer.HandleThrottle()
	elapsed := time.Since(startTime).Nanoseconds() / 1000000
	assert.GreaterOrEqual(t, elapsed, wantedUploadElapsed, "upload bandwidth throttling not respected")
	err := transfer.Close()
	assert.NoError(t, err)

	transfer = NewBaseTransfer(nil, conn, nil, "", "", "", TransferDownload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	transfer.BytesSent.Store(testFileSize)
	transfer.Connection.UpdateLastActivity()
	startTime = transfer.Connection.GetLastActivity()

	transfer.HandleThrottle()
	elapsed = time.Since(startTime).Nanoseconds() / 1000000
	assert.GreaterOrEqual(t, elapsed, wantedDownloadElapsed, "download bandwidth throttling not respected")
	err = transfer.Close()
	assert.NoError(t, err)
}

func TestRealPath(t *testing.T) {
	testFile := filepath.Join(os.TempDir(), "afile.txt")
	fs := vfs.NewOsFs("123", os.TempDir(), "", nil)
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "user",
			HomeDir:  os.TempDir(),
		},
	}
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermAny}
	file, err := os.Create(testFile)
	require.NoError(t, err)
	conn := NewBaseConnection(fs.ConnectionID(), ProtocolSFTP, "", "", u)
	transfer := NewBaseTransfer(file, conn, nil, testFile, testFile, "/transfer_test_file",
		TransferUpload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	rPath := transfer.GetRealFsPath(testFile)
	assert.Equal(t, testFile, rPath)
	rPath = conn.getRealFsPath(testFile)
	assert.Equal(t, testFile, rPath)
	err = transfer.Close()
	assert.NoError(t, err)
	err = file.Close()
	assert.NoError(t, err)
	transfer.File = nil
	rPath = transfer.GetRealFsPath(testFile)
	assert.Equal(t, testFile, rPath)
	rPath = transfer.GetRealFsPath("")
	assert.Empty(t, rPath)
	err = os.Remove(testFile)
	assert.NoError(t, err)
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestTruncate(t *testing.T) {
	testFile := filepath.Join(os.TempDir(), "transfer_test_file")
	fs := vfs.NewOsFs("123", os.TempDir(), "", nil)
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "user",
			HomeDir:  os.TempDir(),
		},
	}
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermAny}
	file, err := os.Create(testFile)
	if !assert.NoError(t, err) {
		assert.FailNow(t, "unable to open test file")
	}
	_, err = file.Write([]byte("hello"))
	assert.NoError(t, err)
	conn := NewBaseConnection(fs.ConnectionID(), ProtocolSFTP, "", "", u)
	transfer := NewBaseTransfer(file, conn, nil, testFile, testFile, "/transfer_test_file", TransferUpload, 0, 5,
		100, 0, false, fs, dataprovider.TransferQuota{})
	transfer.TrackWrite(0, 5)

	err = conn.SetStat("/transfer_test_file", &StatAttributes{
		Size:  2,
		Flags: StatAttrSize,
	})
	assert.NoError(t, err)
	assert.Equal(t, int64(103), transfer.MaxWriteSize)
	assert.Equal(t, int64(0), transfer.writeExtent.Load())
	err = transfer.Close()
	assert.NoError(t, err)
	err = file.Close()
	assert.NoError(t, err)
	fi, err := os.Stat(testFile)
	if assert.NoError(t, err) {
		assert.Equal(t, int64(2), fi.Size())
	}

	transfer = NewBaseTransfer(file, conn, nil, testFile, testFile, "/transfer_test_file", TransferUpload, 0, 0,
		100, 0, true, fs, dataprovider.TransferQuota{})
	transfer.TrackWrite(0, 7)
	// file.Stat will fail on a closed file
	err = conn.SetStat("/transfer_test_file", &StatAttributes{
		Size:  2,
		Flags: StatAttrSize,
	})
	assert.Error(t, err)
	assert.Equal(t, int64(7), transfer.writeExtent.Load())
	err = transfer.Close()
	assert.NoError(t, err)

	transfer = NewBaseTransfer(nil, conn, nil, testFile, testFile, "", TransferUpload, 0, 0, 0, 0, true,
		fs, dataprovider.TransferQuota{})
	_, err = transfer.Truncate("mismatch", 0)
	assert.EqualError(t, err, errTransferMismatch.Error())
	_, err = transfer.Truncate(testFile, 0)
	assert.NoError(t, err)
	_, err = transfer.Truncate(testFile, 1)
	assert.EqualError(t, err, vfs.ErrVfsUnsupported.Error())

	err = transfer.Close()
	assert.NoError(t, err)

	err = os.Remove(testFile)
	assert.NoError(t, err)

	assert.Len(t, conn.GetTransfers(), 0)
}

func TestTransferErrors(t *testing.T) {
	isCancelled := false
	cancelFn := func() {
		isCancelled = true
	}
	testFile := filepath.Join(os.TempDir(), "transfer_test_file")
	fs := vfs.NewOsFs("id", os.TempDir(), "", nil)
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "test",
			HomeDir:  os.TempDir(),
		},
	}
	err := os.WriteFile(testFile, []byte("test data"), os.ModePerm)
	assert.NoError(t, err)
	file, err := os.Open(testFile)
	if !assert.NoError(t, err) {
		assert.FailNow(t, "unable to open test file")
	}
	conn := NewBaseConnection("id", ProtocolSFTP, "", "", u)
	transfer := NewBaseTransfer(file, conn, nil, testFile, testFile, "/transfer_test_file", TransferUpload,
		0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	pathError := &os.PathError{
		Op:   "test",
		Path: testFile,
		Err:  os.ErrInvalid,
	}
	err = transfer.ConvertError(pathError)
	assert.EqualError(t, err, fmt.Sprintf("%s %s: %s", pathError.Op, "/transfer_test_file", pathError.Err.Error()))
	err = transfer.ConvertError(os.ErrNotExist)
	assert.ErrorIs(t, err, sftp.ErrSSHFxNoSuchFile)
	err = transfer.ConvertError(os.ErrPermission)
	assert.ErrorIs(t, err, sftp.ErrSSHFxPermissionDenied)
	assert.Nil(t, transfer.cancelFn)
	assert.Equal(t, testFile, transfer.GetFsPath())
	transfer.SetMetadata(map[string]string{"key": "val"})
	transfer.SetCancelFn(cancelFn)
	errFake := errors.New("err fake")
	transfer.BytesReceived.Store(9)
	assert.NoError(t, transfer.GetTransferError())
	transfer.TransferError(ErrQuotaExceeded)
	assert.True(t, isCancelled)
	transfer.TransferError(errFake)
	assert.Error(t, transfer.ErrTransfer, ErrQuotaExceeded.Error())
	assert.ErrorIs(t, transfer.GetTransferError(), ErrQuotaExceeded)
	// the file is closed from the embedding struct before to call close
	err = file.Close()
	assert.NoError(t, err)
	err = transfer.Close()
	if assert.Error(t, err) {
		assert.Error(t, err, ErrQuotaExceeded.Error())
	}
	assert.NoFileExists(t, testFile)

	err = os.WriteFile(testFile, []byte("test data"), os.ModePerm)
	assert.NoError(t, err)
	file, err = os.Open(testFile)
	if !assert.NoError(t, err) {
		assert.FailNow(t, "unable to open test file")
	}
	fsPath := filepath.Join(os.TempDir(), "test_file")
	transfer = NewBaseTransfer(file, conn, nil, fsPath, file.Name(), "/test_file", TransferUpload, 0, 0, 0, 0, true,
		fs, dataprovider.TransferQuota{})
	transfer.BytesReceived.Store(9)
	transfer.TransferError(errFake)
	assert.Error(t, transfer.ErrTransfer, errFake.Error())
	// a quota error replaces a previous error
	transfer.TransferError(ErrQuotaExceeded)
	assert.ErrorIs(t, transfer.GetTransferError(), ErrQuotaExceeded)
	transfer.TransferError(errFake)
	assert.ErrorIs(t, transfer.GetTransferError(), ErrQuotaExceeded)
	// the file is closed from the embedding struct before to call close
	err = file.Close()
	assert.NoError(t, err)
	err = transfer.Close()
	if assert.Error(t, err) {
		assert.Error(t, err, errFake.Error())
	}
	assert.NoFileExists(t, testFile)

	err = os.WriteFile(testFile, []byte("test data"), os.ModePerm)
	assert.NoError(t, err)
	file, err = os.Open(testFile)
	if !assert.NoError(t, err) {
		assert.FailNow(t, "unable to open test file")
	}
	transfer = NewBaseTransfer(file, conn, nil, fsPath, file.Name(), "/test_file", TransferUpload, 0, 0, 0, 0, true,
		fs, dataprovider.TransferQuota{})
	transfer.BytesReceived.Store(9)
	// the file is closed from the embedding struct before to call close
	err = file.Close()
	assert.NoError(t, err)
	err = transfer.Close()
	assert.NoError(t, err)
	assert.NoFileExists(t, testFile)
	assert.FileExists(t, fsPath)
	err = os.Remove(fsPath)
	assert.NoError(t, err)

	assert.Len(t, conn.GetTransfers(), 0)
}

func TestRemovePartialCryptoFile(t *testing.T) {
	testFile := filepath.Join(os.TempDir(), "transfer_test_file")
	fs, err := vfs.NewCryptFs("id", os.TempDir(), "", vfs.CryptFsConfig{Passphrase: kms.NewPlainSecret("secret")})
	require.NoError(t, err)
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:   "test",
			HomeDir:    os.TempDir(),
			QuotaFiles: 1000000,
		},
	}
	conn := NewBaseConnection(fs.ConnectionID(), ProtocolSFTP, "", "", u)
	transfer := NewBaseTransfer(nil, conn, nil, testFile, testFile, "/transfer_test_file", TransferUpload,
		0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	transfer.ErrTransfer = errors.New("test error")
	transfer.removePartialCryptFile()
	assert.False(t, transfer.fileRemoved)
	err = os.WriteFile(testFile, []byte("test data"), os.ModePerm)
	assert.NoError(t, err)
	transfer.TrackWrite(0, 9)
	assert.Equal(t, vfs.GetStoredSize(fs, 9), transfer.getUploadFileSize())
	transfer.removePartialCryptFile()
	assert.True(t, transfer.fileRemoved)
	assert.Equal(t, int64(0), transfer.getUploadFileSize())
	assert.NoFileExists(t, testFile)
	err = transfer.Close()
	assert.Error(t, err)
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestFTPMode(t *testing.T) {
	conn := NewBaseConnection("", ProtocolFTP, "", "", dataprovider.User{})
	transfer := BaseTransfer{
		Connection:   conn,
		transferType: TransferUpload,
		Fs:           vfs.NewOsFs("", os.TempDir(), "", nil),
	}
	transfer.BytesReceived.Store(123)
	assert.Empty(t, transfer.ftpMode)
	transfer.SetFtpMode("active")
	assert.Equal(t, "active", transfer.ftpMode)
}

func TestTransferQuota(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			TotalDataTransfer:    3,
			UploadDataTransfer:   2,
			DownloadDataTransfer: 1,
		},
	}
	ul, dl, total := user.GetDataTransferLimits()
	assert.Equal(t, int64(2*1048576), ul)
	assert.Equal(t, int64(1*1048576), dl)
	assert.Equal(t, int64(3*1048576), total)
	user.TotalDataTransfer = -1
	user.UploadDataTransfer = -1
	user.DownloadDataTransfer = -1
	ul, dl, total = user.GetDataTransferLimits()
	assert.Equal(t, int64(0), ul)
	assert.Equal(t, int64(0), dl)
	assert.Equal(t, int64(0), total)
	transferQuota := dataprovider.TransferQuota{}
	assert.True(t, transferQuota.HasDownloadSpace())
	assert.True(t, transferQuota.HasUploadSpace())
	transferQuota.TotalSize = -1
	transferQuota.ULSize = -1
	transferQuota.DLSize = -1
	assert.True(t, transferQuota.HasDownloadSpace())
	assert.True(t, transferQuota.HasUploadSpace())
	transferQuota.TotalSize = 100
	transferQuota.AllowedTotalSize = 10
	assert.True(t, transferQuota.HasDownloadSpace())
	assert.True(t, transferQuota.HasUploadSpace())
	transferQuota.AllowedTotalSize = 0
	assert.False(t, transferQuota.HasDownloadSpace())
	assert.False(t, transferQuota.HasUploadSpace())
	transferQuota.TotalSize = 0
	transferQuota.DLSize = 100
	transferQuota.ULSize = 50
	transferQuota.AllowedTotalSize = 0
	assert.False(t, transferQuota.HasDownloadSpace())
	assert.False(t, transferQuota.HasUploadSpace())
	transferQuota.AllowedDLSize = 1
	transferQuota.AllowedULSize = 1
	assert.True(t, transferQuota.HasDownloadSpace())
	assert.True(t, transferQuota.HasUploadSpace())
	transferQuota.AllowedDLSize = -10
	transferQuota.AllowedULSize = -1
	assert.False(t, transferQuota.HasDownloadSpace())
	assert.False(t, transferQuota.HasUploadSpace())

	conn := NewBaseConnection("", ProtocolSFTP, "", "", user)
	transfer := NewBaseTransfer(nil, conn, nil, "file.txt", "file.txt", "/transfer_test_file", TransferUpload,
		0, 0, 0, 0, true, vfs.NewOsFs("", os.TempDir(), "", nil), dataprovider.TransferQuota{})
	err := transfer.CheckRead()
	assert.NoError(t, err)
	err = transfer.CheckWrite()
	assert.NoError(t, err)

	transfer.transferQuota = dataprovider.TransferQuota{
		AllowedTotalSize: 10,
	}
	transfer.BytesReceived.Store(5)
	transfer.BytesSent.Store(4)
	err = transfer.CheckRead()
	assert.NoError(t, err)
	err = transfer.CheckWrite()
	assert.NoError(t, err)

	transfer.BytesSent.Store(6)
	err = transfer.CheckRead()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), ErrReadQuotaExceeded.Error())
	}
	err = transfer.CheckWrite()
	assert.True(t, conn.IsQuotaExceededError(err))

	transferQuota = dataprovider.TransferQuota{
		AllowedTotalSize: 0,
		AllowedULSize:    10,
		AllowedDLSize:    5,
	}
	transfer.transferQuota = transferQuota
	assert.Equal(t, transferQuota, transfer.GetTransferQuota())
	err = transfer.CheckRead()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), ErrReadQuotaExceeded.Error())
	}
	err = transfer.CheckWrite()
	assert.NoError(t, err)

	transfer.BytesReceived.Store(11)
	err = transfer.CheckRead()
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), ErrReadQuotaExceeded.Error())
	}
	err = transfer.CheckWrite()
	assert.True(t, conn.IsQuotaExceededError(err))

	err = transfer.Close()
	assert.NoError(t, err)
	assert.Len(t, conn.GetTransfers(), 0)
	assert.Equal(t, int32(0), Connections.GetTotalTransfers())
}

func TestCheckWriteOffset(t *testing.T) {
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{})
	// no size limit
	transfer := NewBaseTransfer(nil, conn, nil, "file.txt", "file.txt", "/file.txt", TransferUpload,
		0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	assert.NoError(t, transfer.CheckWriteOffset(maxHoleSize, 1))
	assert.ErrorIs(t, transfer.CheckWriteOffset(1<<40, 1), conn.GetOpUnsupportedError())
	conn.RemoveTransfer(transfer)
	// new file, 100 bytes allowed
	transfer = NewBaseTransfer(nil, conn, nil, "file.txt", "file.txt", "/file.txt", TransferUpload,
		0, 0, 100, 0, true, fs, dataprovider.TransferQuota{})
	assert.NoError(t, transfer.CheckWriteOffset(0, 100))
	assert.NoError(t, transfer.CheckWriteOffset(90, 10))
	assert.NoError(t, transfer.CheckWriteOffset(100, 0))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(0, 101)))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(91, 10)))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(101, 0)))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(1<<40, 1)))
	conn.RemoveTransfer(transfer)
	// resume of a 1000 bytes file, the file can grow of 100 bytes
	transfer = NewBaseTransfer(nil, conn, nil, "file.txt", "file.txt", "/file.txt", TransferUpload,
		1000, 1000, 100, 0, false, fs, dataprovider.TransferQuota{})
	assert.NoError(t, transfer.CheckWriteOffset(1000, 100))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(1000, 101)))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(1101, 0)))
	conn.RemoveTransfer(transfer)
	// overwrite of a 1000 bytes file without truncate support, the limit
	// includes the size of the replaced file
	transfer = NewBaseTransfer(nil, conn, nil, "file.txt", "file.txt", "/file.txt", TransferUpload,
		0, 1000, 1100, 1000, false, fs, dataprovider.TransferQuota{})
	assert.NoError(t, transfer.CheckWriteOffset(1000, 100))
	assert.True(t, conn.IsQuotaExceededError(transfer.CheckWriteOffset(1000, 101)))
	conn.RemoveTransfer(transfer)
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestUploadAtomicRenameError(t *testing.T) {
	homeDir := filepath.Join(os.TempDir(), "home")
	require.NoError(t, os.MkdirAll(homeDir, os.ModePerm))
	defer os.RemoveAll(homeDir)

	conn := NewBaseConnection("", ProtocolSFTP, "", "", dataprovider.User{})
	fs := vfs.NewOsFs("", homeDir, "", nil)
	// the atomic upload temp file lives inside the home dir but does not exist, so the
	// rename performed on Close fails and must be recorded as the transfer error
	fsPath := filepath.Join(homeDir, "file.txt")
	effectiveFsPath := filepath.Join(homeDir, ".sftpgo-upload.missing")
	transfer := NewBaseTransfer(nil, conn, nil, fsPath, effectiveFsPath, "/file.txt", TransferUpload,
		0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	require.True(t, transfer.isAtomicUpload())
	transfer.BytesReceived.Store(123)

	err := transfer.Close()
	assert.Error(t, err)
	// the failed atomic rename is recorded as the transfer error
	assert.Equal(t, transfer.ErrTransfer, err)
	assert.True(t, fs.IsNotExist(transfer.ErrTransfer))
	// the temp file is always inside the home dir now, so the quota counters stay
	assert.Greater(t, transfer.BytesReceived.Load(), int64(0))
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestTransferAbortSignalGates(t *testing.T) {
	testFile := filepath.Join(os.TempDir(), "transfer_abort_gate")
	fs := vfs.NewOsFs("id", os.TempDir(), "", nil)
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "test",
			HomeDir:  os.TempDir(),
		},
	}
	conn := NewBaseConnection("id", ProtocolSFTP, "", "", u)
	upload := NewBaseTransfer(nil, conn, nil, testFile, testFile, "/transfer_abort_gate", TransferUpload,
		0, 0, 1<<30, 0, true, fs, dataprovider.TransferQuota{})
	upload.BytesReceived.Store(40000)
	assert.NoError(t, upload.CheckWrite())
	errAbort := errors.New("checker abort")
	upload.SignalClose(errAbort)
	assert.True(t, upload.abortTransfer.Load())
	assert.ErrorIs(t, upload.CheckWrite(), errAbort)
	assert.ErrorIs(t, upload.CheckRead(), errAbort)
	conn.RemoveTransfer(upload)

	download := NewBaseTransfer(nil, conn, nil, testFile, testFile, "/transfer_abort_gate", TransferDownload,
		0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	download.BytesSent.Store(40000)
	assert.NoError(t, download.CheckRead())
	download.SignalClose(nil)
	assert.True(t, download.abortTransfer.Load())
	// a signal without an explicit error maps to the protocol quota error
	assert.True(t, conn.IsQuotaExceededError(download.CheckRead()))
	assert.True(t, conn.IsQuotaExceededError(download.CheckWrite()))
	conn.RemoveTransfer(download)
}

func TestMaxHoleSize(t *testing.T) {
	testFile := filepath.Join(os.TempDir(), "hole_test_file")
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "user",
			HomeDir:  os.TempDir(),
		},
	}
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermAny}
	fs := vfs.NewOsFs("123", os.TempDir(), "", nil)
	conn := NewBaseConnection(fs.ConnectionID(), ProtocolSFTP, "", "", u)
	newTransfer := func() (*BaseTransfer, *os.File) {
		file, err := os.Create(testFile)
		require.NoError(t, err)
		return NewBaseTransfer(file, conn, nil, testFile, testFile, "/hole_test_file", TransferUpload, 0, 0, 0, 0,
			true, fs, dataprovider.TransferQuota{}), file
	}
	write := func(transfer *BaseTransfer, file *os.File, off int64, size int) {
		n, err := file.WriteAt(make([]byte, size), off)
		require.NoError(t, err)
		transfer.TrackWrite(off, n)
	}
	// writes far beyond the written data are refused while uploading
	transfer, file := newTransfer()
	assert.NoError(t, transfer.CheckWriteOffset(maxHoleSize, 10))
	assert.ErrorIs(t, transfer.CheckWriteOffset(maxHoleSize+1, 10), conn.GetOpUnsupportedError())
	assert.ErrorIs(t, transfer.CheckWriteOffset(math.MaxInt64-1, 1), conn.GetOpUnsupportedError())
	write(transfer, file, 0, 100)
	assert.NoError(t, transfer.CheckWriteOffset(maxHoleSize+100, 10))
	// holes filled before the close are allowed
	write(transfer, file, 200, 100)
	write(transfer, file, 100, 100)
	assert.NoError(t, file.Close())
	assert.NoError(t, transfer.Close())
	assert.FileExists(t, testFile)
	// a hole left at the close, the file is removed
	transfer, file = newTransfer()
	write(transfer, file, 1000, 10)
	assert.NoError(t, file.Close())
	assert.ErrorIs(t, transfer.Close(), conn.GetOpUnsupportedError())
	assert.NoFileExists(t, testFile)
	// a truncate to a larger size, the file is removed
	transfer, file = newTransfer()
	write(transfer, file, 0, 10)
	_, err := transfer.Truncate(testFile, maxHoleSize+11)
	assert.ErrorIs(t, err, conn.GetOpUnsupportedError())
	_, err = transfer.Truncate(testFile, maxHoleSize+10)
	assert.NoError(t, err)
	_, err = transfer.Truncate(testFile, 1000)
	assert.NoError(t, err)
	assert.NoError(t, file.Close())
	assert.ErrorIs(t, transfer.Close(), conn.GetOpUnsupportedError())
	assert.NoFileExists(t, testFile)
	// a truncate by path to a larger size is refused
	err = os.WriteFile(testFile, make([]byte, 100), 0666)
	require.NoError(t, err)
	err = conn.SetStat("/hole_test_file", &StatAttributes{
		Size:  101,
		Flags: StatAttrSize,
	})
	assert.Error(t, err)
	err = conn.SetStat("/hole_test_file", &StatAttributes{
		Size:  50,
		Flags: StatAttrSize,
	})
	assert.NoError(t, err)
	fi, err := os.Stat(testFile)
	if assert.NoError(t, err) {
		assert.Equal(t, int64(50), fi.Size())
	}
	assert.NoError(t, os.Remove(testFile))
	assert.Len(t, conn.GetTransfers(), 0)
}

func TestUnpaidHolesDiscardedUpload(t *testing.T) {
	username := "discarded_upload_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:  username,
			Password:  "testpwd",
			HomeDir:   filepath.Join(os.TempDir(), username),
			Status:    1,
			QuotaSize: 1000,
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
	testFile := filepath.Join(user.HomeDir, "file")
	fs := newMockOsFs(false, "123", user.HomeDir, "S3Fs")
	conn := NewBaseConnection(fs.ConnectionID(), ProtocolSFTP, "", "", user)
	checkQuota := func(files int, size int64) {
		usedFiles, usedSize, _, _, err := dataprovider.GetUsedQuota(username)
		assert.NoError(t, err)
		assert.Equal(t, files, usedFiles)
		assert.Equal(t, size, usedSize)
	}
	newOverwrite := func() *BaseTransfer {
		err := os.WriteFile(testFile, []byte("original"), 0666)
		require.NoError(t, err)
		err = dataprovider.UpdateUserQuota(&user, 1, 8, true)
		require.NoError(t, err)
		transfer := NewBaseTransfer(nil, conn, nil, testFile, testFile, "/file", TransferUpload, 0, 8, 0, 8,
			false, fs, dataprovider.TransferQuota{})
		transfer.TrackWrite(20, 10)
		return transfer
	}
	// aborted upload, nothing was uploaded and the original object is kept
	transfer := newOverwrite()
	transfer.TransferError(errors.New("aborted"))
	assert.Error(t, transfer.Close())
	data, err := os.ReadFile(testFile)
	assert.NoError(t, err)
	assert.Equal(t, []byte("original"), data)
	checkQuota(1, 8)
	// completed upload with holes, the object is removed
	transfer = newOverwrite()
	assert.ErrorIs(t, transfer.Close(), conn.GetOpUnsupportedError())
	assert.NoFileExists(t, testFile)
	checkQuota(0, 0)
	// completed upload with holes, the removal fails and the size is charged
	transfer = newOverwrite()
	require.NoError(t, os.Remove(testFile))
	assert.Error(t, transfer.Close())
	checkQuota(1, 30)

	assert.Len(t, conn.GetTransfers(), 0)
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
	assert.NoError(t, os.RemoveAll(user.HomeDir))
}
