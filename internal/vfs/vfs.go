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

// Package vfs provides local and remote filesystems support
package vfs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/eikenb/pipeat"
	"github.com/pkg/sftp"
	"github.com/sftpgo/sdk"
	passwordvalidator "github.com/wagslane/go-password-validator"

	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/logger"
	"github.com/drakkan/sftpgo/v2/internal/util"
)

const (
	maxSecretLength   = 255
	dirMimeType       = "inode/directory"
	s3fsName          = "S3Fs"
	gcsfsName         = "GCSFs"
	azBlobFsName      = "AzureBlobFs"
	lastModifiedField = "sftpgo_last_modified"
	preResumeTimeout  = 90 * time.Second
	// ListerBatchSize defines the default limit for DirLister implementations
	ListerBatchSize = 1000
)

// Additional checks for files
const (
	CheckParentDir     = 1
	CheckResume        = 2
	CheckUpdateModTime = 4
)

var (
	validAzAccessTier = []string{"", "Archive", "Hot", "Cool"}
	// ErrStorageSizeUnavailable is returned if the storage backend does not support getting the size
	ErrStorageSizeUnavailable = errors.New("unable to get available size for this storage backend")
	// ErrVfsUnsupported defines the error for an unsupported VFS operation
	ErrVfsUnsupported = errors.New("not supported")
	// ErrCrossRename is returned by a backend when a rename cannot be performed as a
	// single operation because source and target live in different confinement roots.
	ErrCrossRename           = errors.New("cross-root rename")
	errInvalidDirListerLimit = errors.New("dir lister: invalid limit, must be > 0")
	sftpFingerprints         []string
	allowSelfConnections     int
	renameMode               int
	readMetadata             int
	resumeMaxSize            int64
	secretMinEntropy         float64
	uploadMode               int
)

var (
	createPipeFn = func(dirPath string, _ int64) (pipeReaderAt, pipeWriterAt, error) {
		return pipeat.PipeInDir(dirPath)
	}
)

// SetAllowSelfConnections sets the desired behaviour for self connections
func SetAllowSelfConnections(value int) {
	allowSelfConnections = value
}

// SetSFTPFingerprints sets the SFTP host key fingerprints
func SetSFTPFingerprints(fp []string) {
	sftpFingerprints = fp
}

// SetRenameMode sets the rename mode
func SetRenameMode(val int) {
	renameMode = val
}

// SetReadMetadataMode sets the read metadata mode
func SetReadMetadataMode(val int) {
	readMetadata = val
}

// SetResumeMaxSize sets the max size allowed for resuming uploads for backends
// with immutable objects
func SetResumeMaxSize(val int64) {
	resumeMaxSize = val
}

// SetSecretMinEntropy sets the minimum entropy, in bits, required for plain-text
// data-encryption secrets (CryptFs passphrase, S3 SSE-C key). A value <= 0
// disables the check. The check runs only when the secret is submitted in plain
// text, so already stored secrets keep working when the threshold is raised.
func SetSecretMinEntropy(val float64) {
	secretMinEntropy = val
}

func validateSecretEntropy(secret string) error {
	if len(secret) > maxSecretLength {
		return util.NewI18nError(
			util.NewValidationError(fmt.Sprintf("the encryption secret cannot be longer than %d characters", maxSecretLength)),
			util.I18nErrorSecretTooLong,
		)
	}
	if secretMinEntropy <= 0 {
		return nil
	}
	if err := passwordvalidator.Validate(secret, secretMinEntropy); err != nil {
		return util.NewI18nError(
			util.NewValidationError("the configured encryption secret is too weak: use high-entropy "+
				"random key material produced by a secure random generator"),
			util.I18nErrorSecretEntropy,
		)
	}
	return nil
}

// SetUploadMode sets the upload mode
func SetUploadMode(val int) {
	uploadMode = val
}

// Fs defines the interface for filesystem backends
type Fs interface {
	Name() string
	ConnectionID() string
	Stat(name string) (os.FileInfo, error)
	Lstat(name string) (os.FileInfo, error)
	Open(name string, offset int64) (File, PipeReader, func(), error)
	Create(name string, flag, checks int) (File, PipeWriter, func(), error)
	Rename(source, target string, checks int) (int, int64, error)
	Remove(name string, isDir bool) error
	Mkdir(name string) error
	Chown(name string, uid int, gid int) error
	Chmod(name string, mode os.FileMode) error
	Chtimes(name string, atime, mtime time.Time, isUploading bool) error
	Truncate(name string, size int64) error
	ReadDir(dirname string) (DirLister, error)
	Readlink(name string) (string, error)
	IsUploadResumeSupported() bool
	IsConditionalUploadResumeSupported(size int64) bool
	IsAtomicUploadSupported() bool
	CheckRootPath(username string, uid int, gid int) bool
	ResolvePath(virtualPath string) (string, error)
	IsNotExist(err error) bool
	IsPermission(err error) bool
	IsNotSupported(err error) bool
	ScanRootDirContents() (int, int64, error)
	GetDirSize(dirname string) (int, int64, error)
	GetAtomicUploadPath(name string) string
	GetRelativePath(name string) string
	Walk(root string, walkFn filepath.WalkFunc) error
	Join(elem ...string) string
	HasVirtualFolders() bool
	GetMimeType(name string) (string, error)
	GetAvailableDiskSize(dirName string) (*sftp.StatVFS, error)
	Close() error
}

// FsRealPather is a Fs that implements the RealPath method.
type FsRealPather interface {
	Fs
	RealPath(p string) (string, error)
}

// EntryCheckFn validates a child entry immediately before a recursive rename
// carries it to the destination.
type EntryCheckFn func(source, target string, info os.FileInfo) error

// FsCheckedRenamer is a Fs that can rename a directory by recursing into its
// entries.
type FsCheckedRenamer interface {
	Fs
	// CanCheckRenamedEntries reports whether this filesystem renames a directory by
	// recursing into its entries.
	CanCheckRenamedEntries() bool
	// RenameChecked renames source to target, calling onEntry for every entry
	// inside source immediately before that entry is moved.
	RenameChecked(source, target string, checks int, onEntry EntryCheckFn) (int, int64, error)
}

// CheckedRenamer returns the filesystem as an FsCheckedRenamer when it renames a
// directory by recursing into its entries, and nil when the rename is a single
// operation that carries the whole tree.
func CheckedRenamer(fs Fs) FsCheckedRenamer {
	renamer, ok := fs.(FsCheckedRenamer)
	if !ok || !renamer.CanCheckRenamedEntries() {
		return nil
	}
	return renamer
}

// FsFileCopier is a Fs that implements the CopyFile method.
type FsFileCopier interface {
	Fs
	CopyFile(source, target string, srcInfo os.FileInfo) (int, int64, error)
}

// File defines an interface representing a SFTPGo file
type File interface {
	io.Reader
	io.Writer
	io.Closer
	io.ReaderAt
	io.WriterAt
	io.Seeker
	Stat() (os.FileInfo, error)
	Name() string
	Truncate(size int64) error
}

// PipeWriter defines an interface representing a SFTPGo pipe writer
type PipeWriter interface {
	io.Writer
	io.WriterAt
	io.Closer
	Done(err error)
	GetWrittenBytes() int64
}

// PipeReader defines an interface representing a SFTPGo pipe reader
type PipeReader interface {
	io.Reader
	io.ReaderAt
	io.Closer
	setMetadata(value map[string]string)
	setMetadataFromPointerVal(value map[string]*string)
	Metadata() map[string]string
}

type pipeReaderAt interface {
	Read(p []byte) (int, error)
	ReadAt(p []byte, offset int64) (int, error)
	GetReadedBytes() int64
	Close() error
	CloseWithError(err error) error
}

type pipeWriterAt interface {
	Write(p []byte) (int, error)
	WriteAt(p []byte, offset int64) (int, error)
	GetWrittenBytes() int64
	Close() error
	CloseWithError(err error) error
}

// DirLister defines an interface for a directory lister
type DirLister interface {
	Next(limit int) ([]os.FileInfo, error)
	Close() error
}

// Metadater defines an interface to implement to return metadata for a file
type Metadater interface {
	Metadata() map[string]string
}

func walkDirEntries(fs Fs, name string, info os.FileInfo, walkFn filepath.WalkFunc, recursion int) error {
	if !info.IsDir() {
		return walkFn(name, info, nil)
	}
	if recursion > util.MaxRecursion {
		return util.ErrRecursionTooDeep
	}
	recursion++

	lister, err := fs.ReadDir(name)
	if errFn := walkFn(name, info, err); err != nil || errFn != nil {
		if err == nil {
			lister.Close()
		}
		return errFn
	}
	defer lister.Close()

	for {
		entries, err := lister.Next(ListerBatchSize)
		finished := errors.Is(err, io.EOF)
		if err != nil && !finished {
			return err
		}
		for _, entry := range entries {
			if !addressesEntry(entry.Name()) {
				continue
			}
			if err := walkDirEntries(fs, path.Join(name, entry.Name()), entry, walkFn, recursion); err != nil {
				return err
			}
		}
		if finished {
			return nil
		}
	}
}

func addressesEntry(name string) bool {
	name = path.Base(name)
	return name != "." && name != ".." && name != "/"
}

type baseDirLister struct {
	cache []os.FileInfo
}

func (l *baseDirLister) Next(limit int) ([]os.FileInfo, error) {
	if limit <= 0 {
		return nil, errInvalidDirListerLimit
	}
	if len(l.cache) >= limit {
		return l.returnFromCache(limit), nil
	}
	return l.returnFromCache(limit), io.EOF
}

func (l *baseDirLister) returnFromCache(limit int) []os.FileInfo {
	if len(l.cache) >= limit {
		result := l.cache[:limit]
		l.cache = l.cache[limit:]
		return result
	}
	result := l.cache
	l.cache = nil
	return result
}

func (l *baseDirLister) Close() error {
	l.cache = nil
	return nil
}

// QuotaCheckResult defines the result for a quota check
type QuotaCheckResult struct {
	HasSpace     bool
	AllowedSize  int64
	AllowedFiles int
	UsedSize     int64
	UsedFiles    int
	QuotaSize    int64
	QuotaFiles   int
}

// GetRemainingSize returns the remaining allowed size
func (q *QuotaCheckResult) GetRemainingSize() int64 {
	if q.QuotaSize > 0 {
		return q.QuotaSize - q.UsedSize
	}
	return 0
}

// GetRemainingFiles returns the remaining allowed files
func (q *QuotaCheckResult) GetRemainingFiles() int {
	if q.QuotaFiles > 0 {
		return q.QuotaFiles - q.UsedFiles
	}
	return 0
}

// S3FsConfig defines the configuration for S3 based filesystem
type S3FsConfig struct {
	sdk.BaseS3FsConfig
	AccessSecret   *kms.Secret `json:"access_secret,omitempty"`
	SSECustomerKey *kms.Secret `json:"sse_customer_key,omitempty"`
}

// HideConfidentialData hides confidential data
func (c *S3FsConfig) HideConfidentialData() {
	if c.AccessSecret != nil {
		c.AccessSecret.Hide()
	}
	if c.SSECustomerKey != nil {
		c.SSECustomerKey.Hide()
	}
}

func (c *S3FsConfig) isEqual(other S3FsConfig) bool {
	if c.Bucket != other.Bucket {
		return false
	}
	if c.KeyPrefix != other.KeyPrefix {
		return false
	}
	if c.Region != other.Region {
		return false
	}
	if c.AccessKey != other.AccessKey {
		return false
	}
	if c.RoleARN != other.RoleARN {
		return false
	}
	if c.Endpoint != other.Endpoint {
		return false
	}
	if c.StorageClass != other.StorageClass {
		return false
	}
	if c.ACL != other.ACL {
		return false
	}
	if !c.areMultipartFieldsEqual(other) {
		return false
	}
	if c.ForcePathStyle != other.ForcePathStyle {
		return false
	}
	if c.SkipTLSVerify != other.SkipTLSVerify {
		return false
	}
	return c.isSecretEqual(other)
}

func (c *S3FsConfig) areMultipartFieldsEqual(other S3FsConfig) bool {
	if c.UploadPartSize != other.UploadPartSize {
		return false
	}
	if c.UploadConcurrency != other.UploadConcurrency {
		return false
	}
	if c.DownloadConcurrency != other.DownloadConcurrency {
		return false
	}
	if c.DownloadPartSize != other.DownloadPartSize {
		return false
	}
	if c.DownloadPartMaxTime != other.DownloadPartMaxTime {
		return false
	}
	if c.UploadPartMaxTime != other.UploadPartMaxTime {
		return false
	}
	return true
}

func (c *S3FsConfig) isSecretEqual(other S3FsConfig) bool {
	if c.SSECustomerKey == nil {
		c.SSECustomerKey = kms.NewEmptySecret()
	}
	if other.SSECustomerKey == nil {
		other.SSECustomerKey = kms.NewEmptySecret()
	}
	if !c.SSECustomerKey.IsEqual(other.SSECustomerKey) {
		return false
	}
	if c.AccessSecret == nil {
		c.AccessSecret = kms.NewEmptySecret()
	}
	if other.AccessSecret == nil {
		other.AccessSecret = kms.NewEmptySecret()
	}
	return c.AccessSecret.IsEqual(other.AccessSecret)
}

func (c *S3FsConfig) checkCredentials() error {
	if c.AccessKey == "" && !c.AccessSecret.IsEmpty() {
		return util.NewI18nError(
			errors.New("access_key cannot be empty with access_secret not empty"),
			util.I18nErrorAccessKeyRequired,
		)
	}
	if c.AccessSecret.IsEmpty() && c.AccessKey != "" {
		return util.NewI18nError(
			errors.New("access_secret cannot be empty with access_key not empty"),
			util.I18nErrorAccessSecretRequired,
		)
	}
	if c.AccessSecret.IsEncrypted() && !c.AccessSecret.IsValid() {
		return errors.New("invalid encrypted access_secret")
	}
	if !c.AccessSecret.IsEmpty() && !c.AccessSecret.IsValidInput() {
		return errors.New("invalid access_secret")
	}
	if c.SSECustomerKey.IsEncrypted() && !c.SSECustomerKey.IsValid() {
		return errors.New("invalid encrypted sse_customer_key")
	}
	if !c.SSECustomerKey.IsEmpty() && !c.SSECustomerKey.IsValidInput() {
		return errors.New("invalid sse_customer_key")
	}
	return nil
}

// ValidateAndEncryptCredentials validates the configuration and encrypts access secret if it is in plain text
func (c *S3FsConfig) ValidateAndEncryptCredentials(additionalData string) error {
	if err := c.validate(); err != nil {
		errValidation := util.NewValidationError(fmt.Sprintf("could not validate s3config: %v", err))
		if errI18n, ok := errors.AsType[*util.I18nError](err); ok {
			return util.NewI18nError(errValidation, errI18n.Message)
		}
		return util.NewI18nError(errValidation, util.I18nErrorFsValidation)
	}
	if c.AccessSecret.IsPlain() {
		c.AccessSecret.SetAdditionalData(additionalData)
		err := c.AccessSecret.Encrypt()
		if err != nil {
			return util.NewI18nError(
				util.NewValidationError(fmt.Sprintf("could not encrypt s3 access secret: %v", err)),
				util.I18nErrorFsValidation,
			)
		}
	}
	if c.SSECustomerKey.IsPlain() {
		if err := validateSecretEntropy(c.SSECustomerKey.GetPayload()); err != nil {
			return err
		}
		c.SSECustomerKey.SetAdditionalData(additionalData)
		err := c.SSECustomerKey.Encrypt()
		if err != nil {
			return util.NewI18nError(
				util.NewValidationError(fmt.Sprintf("could not encrypt s3 SSE customer key: %v", err)),
				util.I18nErrorFsValidation,
			)
		}
	}
	return nil
}

func (c *S3FsConfig) checkPartSizeAndConcurrency() error {
	if c.UploadPartSize != 0 && (c.UploadPartSize < 5 || c.UploadPartSize > 2000) {
		return util.NewI18nError(
			errors.New("upload_part_size cannot be != 0, lower than 5 (MB) or greater than 2000 (MB)"),
			util.I18nErrorULPartSizeInvalid,
		)
	}
	if c.UploadConcurrency < 0 || c.UploadConcurrency > 64 {
		return util.NewI18nError(
			fmt.Errorf("invalid upload concurrency: %v", c.UploadConcurrency),
			util.I18nErrorULConcurrencyInvalid,
		)
	}
	if c.DownloadPartSize != 0 && (c.DownloadPartSize < 5 || c.DownloadPartSize > 2000) {
		return util.NewI18nError(
			errors.New("download_part_size cannot be != 0, lower than 5 (MB) or greater than 2000 (MB)"),
			util.I18nErrorDLPartSizeInvalid,
		)
	}
	if c.DownloadConcurrency < 0 || c.DownloadConcurrency > 64 {
		return util.NewI18nError(
			fmt.Errorf("invalid download concurrency: %v", c.DownloadConcurrency),
			util.I18nErrorDLConcurrencyInvalid,
		)
	}
	return nil
}

func (c *S3FsConfig) isSameResource(other S3FsConfig) bool {
	if c.Bucket != other.Bucket {
		return false
	}
	if c.Endpoint != other.Endpoint {
		return false
	}
	return c.Region == other.Region
}

func normalizeKeyPrefix(keyPrefix string) (string, error) {
	if keyPrefix == "" {
		return "", nil
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+keyPrefix), "/")
	if cleaned == "" {
		return "", util.NewI18nError(
			errors.New("invalid key_prefix, it cannot point to the storage root"),
			util.I18nErrorKeyPrefixInvalid,
		)
	}
	return cleaned + "/", nil
}

// validate returns an error if the configuration is not valid
func (c *S3FsConfig) validate() error {
	if c.AccessSecret == nil {
		c.AccessSecret = kms.NewEmptySecret()
	}
	if c.SSECustomerKey == nil {
		c.SSECustomerKey = kms.NewEmptySecret()
	}
	if c.Bucket == "" {
		return util.NewI18nError(errors.New("bucket cannot be empty"), util.I18nErrorBucketRequired)
	}
	// the region may be embedded within the endpoint for some S3 compatible
	// object storage, for example B2
	if c.Endpoint == "" && c.Region == "" {
		return util.NewI18nError(errors.New("region cannot be empty"), util.I18nErrorRegionRequired)
	}
	if err := c.checkCredentials(); err != nil {
		return err
	}
	keyPrefix, err := normalizeKeyPrefix(c.KeyPrefix)
	if err != nil {
		return err
	}
	c.KeyPrefix = keyPrefix
	c.StorageClass = strings.TrimSpace(c.StorageClass)
	c.ACL = strings.TrimSpace(c.ACL)
	return c.checkPartSizeAndConcurrency()
}

// GCSFsConfig defines the configuration for Google Cloud Storage based filesystem
type GCSFsConfig struct {
	sdk.BaseGCSFsConfig
	Credentials *kms.Secret `json:"credentials,omitempty"`
}

// HideConfidentialData hides confidential data
func (c *GCSFsConfig) HideConfidentialData() {
	if c.Credentials != nil {
		c.Credentials.Hide()
	}
}

// ValidateAndEncryptCredentials validates the configuration and encrypts credentials if they are in plain text
func (c *GCSFsConfig) ValidateAndEncryptCredentials(additionalData string) error {
	if err := c.validate(); err != nil {
		errValidation := util.NewValidationError(fmt.Sprintf("could not validate GCS config: %v", err))
		if errI18n, ok := errors.AsType[*util.I18nError](err); ok {
			return util.NewI18nError(errValidation, errI18n.Message)
		}
		return util.NewI18nError(errValidation, util.I18nErrorFsValidation)
	}
	if c.Credentials.IsPlain() {
		c.Credentials.SetAdditionalData(additionalData)
		err := c.Credentials.Encrypt()
		if err != nil {
			return util.NewI18nError(
				util.NewValidationError(fmt.Sprintf("could not encrypt GCS credentials: %v", err)),
				util.I18nErrorFsValidation,
			)
		}
	}
	return nil
}

func (c *GCSFsConfig) isEqual(other GCSFsConfig) bool {
	if c.Bucket != other.Bucket {
		return false
	}
	if c.KeyPrefix != other.KeyPrefix {
		return false
	}
	if c.AutomaticCredentials != other.AutomaticCredentials {
		return false
	}
	if c.StorageClass != other.StorageClass {
		return false
	}
	if c.ACL != other.ACL {
		return false
	}
	if c.UploadPartSize != other.UploadPartSize {
		return false
	}
	if c.UploadPartMaxTime != other.UploadPartMaxTime {
		return false
	}
	if c.Credentials == nil {
		c.Credentials = kms.NewEmptySecret()
	}
	if other.Credentials == nil {
		other.Credentials = kms.NewEmptySecret()
	}
	return c.Credentials.IsEqual(other.Credentials)
}

func (c *GCSFsConfig) isSameResource(other GCSFsConfig) bool {
	return c.Bucket == other.Bucket
}

// validate returns an error if the configuration is not valid
func (c *GCSFsConfig) validate() error {
	if c.Credentials == nil || c.AutomaticCredentials == 1 {
		c.Credentials = kms.NewEmptySecret()
	}
	if c.Bucket == "" {
		return util.NewI18nError(errors.New("bucket cannot be empty"), util.I18nErrorBucketRequired)
	}
	keyPrefix, err := normalizeKeyPrefix(c.KeyPrefix)
	if err != nil {
		return err
	}
	c.KeyPrefix = keyPrefix
	if c.Credentials.IsEncrypted() && !c.Credentials.IsValid() {
		return errors.New("invalid encrypted credentials")
	}
	if c.AutomaticCredentials == 0 && !c.Credentials.IsValidInput() {
		return util.NewI18nError(errors.New("invalid credentials"), util.I18nErrorFsCredentialsRequired)
	}
	c.StorageClass = strings.TrimSpace(c.StorageClass)
	c.ACL = strings.TrimSpace(c.ACL)
	if c.UploadPartSize < 0 || c.UploadPartSize > 2000 {
		c.UploadPartSize = 0
	}
	if c.UploadPartMaxTime < 0 {
		c.UploadPartMaxTime = 0
	}
	return nil
}

// AzBlobFsConfig defines the configuration for Azure Blob Storage based filesystem
type AzBlobFsConfig struct {
	sdk.BaseAzBlobFsConfig
	// Storage Account Key leave blank to use SAS URL.
	// The access key is stored encrypted based on the kms configuration
	AccountKey *kms.Secret `json:"account_key,omitempty"`
	// Shared access signature URL, leave blank if using account/key
	SASURL *kms.Secret `json:"sas_url,omitempty"`
}

// HideConfidentialData hides confidential data
func (c *AzBlobFsConfig) HideConfidentialData() {
	if c.AccountKey != nil {
		c.AccountKey.Hide()
	}
	if c.SASURL != nil {
		c.SASURL.Hide()
	}
}

func (c *AzBlobFsConfig) isEqual(other AzBlobFsConfig) bool {
	if c.Container != other.Container {
		return false
	}
	if c.AccountName != other.AccountName {
		return false
	}
	if c.Endpoint != other.Endpoint {
		return false
	}
	if c.SASURL.IsEmpty() {
		c.SASURL = kms.NewEmptySecret()
	}
	if other.SASURL.IsEmpty() {
		other.SASURL = kms.NewEmptySecret()
	}
	if !c.SASURL.IsEqual(other.SASURL) {
		return false
	}
	if c.KeyPrefix != other.KeyPrefix {
		return false
	}
	if c.UploadPartSize != other.UploadPartSize {
		return false
	}
	if c.UploadConcurrency != other.UploadConcurrency {
		return false
	}
	if c.DownloadPartSize != other.DownloadPartSize {
		return false
	}
	if c.DownloadConcurrency != other.DownloadConcurrency {
		return false
	}
	if c.UseEmulator != other.UseEmulator {
		return false
	}
	if c.AccessTier != other.AccessTier {
		return false
	}
	return c.isSecretEqual(other)
}

func (c *AzBlobFsConfig) isSecretEqual(other AzBlobFsConfig) bool {
	if c.AccountKey == nil {
		c.AccountKey = kms.NewEmptySecret()
	}
	if other.AccountKey == nil {
		other.AccountKey = kms.NewEmptySecret()
	}
	return c.AccountKey.IsEqual(other.AccountKey)
}

// ValidateAndEncryptCredentials validates the configuration and  encrypts access secret if it is in plain text
func (c *AzBlobFsConfig) ValidateAndEncryptCredentials(additionalData string) error {
	if err := c.validate(); err != nil {
		errValidation := util.NewValidationError(fmt.Sprintf("could not validate Azure Blob config: %v", err))
		if errI18n, ok := errors.AsType[*util.I18nError](err); ok {
			return util.NewI18nError(errValidation, errI18n.Message)
		}
		return util.NewI18nError(errValidation, util.I18nErrorFsValidation)
	}
	if c.AccountKey.IsPlain() {
		c.AccountKey.SetAdditionalData(additionalData)
		if err := c.AccountKey.Encrypt(); err != nil {
			return util.NewI18nError(
				util.NewValidationError(fmt.Sprintf("could not encrypt Azure blob account key: %v", err)),
				util.I18nErrorFsValidation,
			)
		}
	}
	if c.SASURL.IsPlain() {
		c.SASURL.SetAdditionalData(additionalData)
		if err := c.SASURL.Encrypt(); err != nil {
			return util.NewI18nError(
				util.NewValidationError(fmt.Sprintf("could not encrypt Azure blob SAS URL: %v", err)),
				util.I18nErrorFsValidation,
			)
		}
	}
	return nil
}

func (c *AzBlobFsConfig) checkCredentials() error {
	if c.SASURL.IsPlain() {
		_, err := url.Parse(c.SASURL.GetPayload())
		if err != nil {
			return util.NewI18nError(err, util.I18nErrorSASURLInvalid)
		}
		return nil
	}
	if c.SASURL.IsEncrypted() && !c.SASURL.IsValid() {
		return errors.New("invalid encrypted sas_url")
	}
	if !c.SASURL.IsEmpty() {
		return nil
	}
	if c.AccountName == "" {
		return util.NewI18nError(errors.New("account name is required"), util.I18nErrorAccountNameRequired)
	}
	if c.AccountKey.IsEncrypted() && !c.AccountKey.IsValid() {
		return errors.New("invalid encrypted account_key")
	}
	return nil
}

func (c *AzBlobFsConfig) checkPartSizeAndConcurrency() error {
	if c.UploadPartSize < 0 || c.UploadPartSize > 2000 {
		return util.NewI18nError(
			fmt.Errorf("invalid upload part size: %v", c.UploadPartSize),
			util.I18nErrorULPartSizeInvalid,
		)
	}
	if c.UploadConcurrency < 0 || c.UploadConcurrency > 64 {
		return util.NewI18nError(
			fmt.Errorf("invalid upload concurrency: %v", c.UploadConcurrency),
			util.I18nErrorULConcurrencyInvalid,
		)
	}
	if c.DownloadPartSize < 0 || c.DownloadPartSize > 2000 {
		return util.NewI18nError(
			fmt.Errorf("invalid download part size: %v", c.DownloadPartSize),
			util.I18nErrorDLPartSizeInvalid,
		)
	}
	if c.DownloadConcurrency < 0 || c.DownloadConcurrency > 64 {
		return util.NewI18nError(
			fmt.Errorf("invalid upload concurrency: %v", c.DownloadConcurrency),
			util.I18nErrorDLConcurrencyInvalid,
		)
	}
	return nil
}

func (c *AzBlobFsConfig) tryDecrypt() error {
	if err := c.AccountKey.TryDecrypt(); err != nil {
		return fmt.Errorf("unable to decrypt account key: %w", err)
	}
	if err := c.SASURL.TryDecrypt(); err != nil {
		return fmt.Errorf("unable to decrypt SAS URL: %w", err)
	}
	return nil
}

func (c *AzBlobFsConfig) isSameResource(other AzBlobFsConfig) bool {
	if c.AccountName != other.AccountName {
		return false
	}
	if c.Container != other.Container {
		return false
	}
	if c.Endpoint != other.Endpoint {
		return false
	}
	if c.SASURL == nil {
		c.SASURL = kms.NewEmptySecret()
	}
	if other.SASURL == nil {
		other.SASURL = kms.NewEmptySecret()
	}
	return c.SASURL.GetPayload() == other.SASURL.GetPayload()
}

// validate returns an error if the configuration is not valid
func (c *AzBlobFsConfig) validate() error {
	if c.AccountKey == nil {
		c.AccountKey = kms.NewEmptySecret()
	}
	if c.SASURL == nil {
		c.SASURL = kms.NewEmptySecret()
	}
	// container could be embedded within SAS URL we check this at runtime
	if c.SASURL.IsEmpty() && c.Container == "" {
		return util.NewI18nError(errors.New("container cannot be empty"), util.I18nErrorContainerRequired)
	}
	if err := c.checkCredentials(); err != nil {
		return err
	}
	keyPrefix, err := normalizeKeyPrefix(c.KeyPrefix)
	if err != nil {
		return err
	}
	c.KeyPrefix = keyPrefix
	if err := c.checkPartSizeAndConcurrency(); err != nil {
		return err
	}
	if !slices.Contains(validAzAccessTier, c.AccessTier) {
		return fmt.Errorf("invalid access tier %q, valid values: \"''%v\"", c.AccessTier, strings.Join(validAzAccessTier, ", "))
	}
	return nil
}

// CryptFsConfig defines the configuration to store local files as encrypted
type CryptFsConfig struct {
	sdk.OSFsConfig
	Passphrase *kms.Secret `json:"passphrase,omitempty"`
}

// HideConfidentialData hides confidential data
func (c *CryptFsConfig) HideConfidentialData() {
	if c.Passphrase != nil {
		c.Passphrase.Hide()
	}
}

func (c *CryptFsConfig) isEqual(other CryptFsConfig) bool {
	if c.Passphrase == nil {
		c.Passphrase = kms.NewEmptySecret()
	}
	if other.Passphrase == nil {
		other.Passphrase = kms.NewEmptySecret()
	}
	return c.Passphrase.IsEqual(other.Passphrase)
}

// ValidateAndEncryptCredentials validates the configuration and encrypts the passphrase if it is in plain text
func (c *CryptFsConfig) ValidateAndEncryptCredentials(additionalData string) error {
	if err := c.validate(); err != nil {
		errValidation := util.NewValidationError(fmt.Sprintf("could not validate crypt fs config: %v", err))
		if errI18n, ok := errors.AsType[*util.I18nError](err); ok {
			return util.NewI18nError(errValidation, errI18n.Message)
		}
		return util.NewI18nError(errValidation, util.I18nErrorFsValidation)
	}
	if c.Passphrase.IsPlain() {
		if err := validateSecretEntropy(c.Passphrase.GetPayload()); err != nil {
			return err
		}
		c.Passphrase.SetAdditionalData(additionalData)
		if err := c.Passphrase.Encrypt(); err != nil {
			return util.NewI18nError(
				util.NewValidationError(fmt.Sprintf("could not encrypt Crypt fs passphrase: %v", err)),
				util.I18nErrorFsValidation,
			)
		}
	}
	return nil
}

func (c *CryptFsConfig) isSameResource(other CryptFsConfig) bool {
	return c.Passphrase.GetPayload() == other.Passphrase.GetPayload()
}

// validate returns an error if the configuration is not valid
func (c *CryptFsConfig) validate() error {
	if c.Passphrase == nil || c.Passphrase.IsEmpty() {
		return util.NewI18nError(errors.New("invalid passphrase"), util.I18nErrorPassphraseRequired)
	}
	if !c.Passphrase.IsValidInput() {
		return util.NewI18nError(errors.New("passphrase cannot be empty or invalid"), util.I18nErrorPassphraseRequired)
	}
	if c.Passphrase.IsEncrypted() && !c.Passphrase.IsValid() {
		return errors.New("invalid encrypted passphrase")
	}
	return nil
}

// pipeWriter defines a wrapper for a pipeWriterAt.
type pipeWriter struct {
	pipeWriterAt
	err  error
	done chan bool
}

// NewPipeWriter initializes a new PipeWriter
func NewPipeWriter(w pipeWriterAt) PipeWriter {
	return &pipeWriter{
		pipeWriterAt: w,
		err:          nil,
		done:         make(chan bool),
	}
}

// Close waits for the upload to end, closes the pipeWriterAt and returns an error if any.
func (p *pipeWriter) Close() error {
	p.pipeWriterAt.Close() // the returned error is always null
	<-p.done
	return p.err
}

// Done unlocks other goroutines waiting on Close().
// It must be called when the upload ends
func (p *pipeWriter) Done(err error) {
	p.err = err
	p.done <- true
}

func newPipeWriterAtOffset(w pipeWriterAt, offset int64) PipeWriter {
	return &pipeWriterAtOffset{
		pipeWriter: &pipeWriter{
			pipeWriterAt: w,
			err:          nil,
			done:         make(chan bool),
		},
		offset:      offset,
		writeOffset: offset,
	}
}

type pipeWriterAtOffset struct {
	*pipeWriter
	offset      int64
	writeOffset int64
}

func (p *pipeWriterAtOffset) WriteAt(buf []byte, off int64) (int, error) {
	if off < p.offset {
		return 0, fmt.Errorf("invalid offset %d, minimum accepted %d", off, p.offset)
	}
	return p.pipeWriter.WriteAt(buf, off-p.offset)
}

func (p *pipeWriterAtOffset) Write(buf []byte) (int, error) {
	n, err := p.WriteAt(buf, p.writeOffset)
	p.writeOffset += int64(n)
	return n, err
}

// NewPipeReader initializes a new PipeReader
func NewPipeReader(r pipeReaderAt) PipeReader {
	return &pipeReader{
		pipeReaderAt: r,
	}
}

// pipeReader defines a wrapper for pipeat.PipeReaderAt.
type pipeReader struct {
	pipeReaderAt
	mu       sync.RWMutex
	metadata map[string]string
}

func (p *pipeReader) setMetadata(value map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.metadata = value
}

func (p *pipeReader) setMetadataFromPointerVal(value map[string]*string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(value) == 0 {
		p.metadata = nil
		return
	}

	p.metadata = map[string]string{}
	for k, v := range value {
		val := util.GetStringFromPointer(v)
		if val != "" {
			p.metadata[k] = val
		}
	}
}

// Metadata implements the Metadater interface
func (p *pipeReader) Metadata() map[string]string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if len(p.metadata) == 0 {
		return nil
	}
	result := make(map[string]string)
	maps.Copy(result, p.metadata)
	return result
}

func isEqualityCheckModeValid(mode int) bool {
	return mode >= 0 || mode <= 1
}

// isDirectory checks if a path exists and is a directory
func isDirectory(fs Fs, path string) (bool, error) {
	fileInfo, err := fs.Stat(path)
	if err != nil {
		return false, err
	}
	return fileInfo.IsDir(), err
}

// IsLocalOsFs returns true if fs is a local filesystem implementation
func IsLocalOsFs(fs Fs) bool {
	return fs.Name() == osFsName
}

// IsCryptOsFs returns true if fs is an encrypted local filesystem implementation
func IsCryptOsFs(fs Fs) bool {
	return fs.Name() == cryptFsName
}

// GetStoredSize returns the size used on the storage to store a file of the
// specified size
func GetStoredSize(fs Fs, size int64) int64 {
	if IsCryptOsFs(fs) {
		return cryptFsStoredSize(size)
	}
	return size
}

// IsSFTPFs returns true if fs is an SFTP filesystem
func IsSFTPFs(fs Fs) bool {
	return strings.HasPrefix(fs.Name(), sftpFsName)
}

// IsHTTPFs returns true if fs is an HTTP filesystem
func IsHTTPFs(fs Fs) bool {
	return strings.HasPrefix(fs.Name(), httpFsName)
}

// IsBufferedLocalOrSFTPFs returns true if this is a buffered SFTP or local filesystem
func IsBufferedLocalOrSFTPFs(fs Fs) bool {
	if osFs, ok := fs.(*OsFs); ok {
		return osFs.writeBufferSize > 0
	}
	if !IsSFTPFs(fs) {
		return false
	}
	return !fs.IsUploadResumeSupported()
}

// FsOpenReturnsFile returns true if fs.Open returns a *os.File handle
func FsOpenReturnsFile(fs Fs) bool {
	if osFs, ok := fs.(*OsFs); ok {
		return osFs.readBufferSize == 0
	}
	if sftpFs, ok := fs.(*SFTPFs); ok {
		return sftpFs.config.BufferSize == 0
	}
	return false
}

// IsLocalOrSFTPFs returns true if fs is local or SFTP
func IsLocalOrSFTPFs(fs Fs) bool {
	return IsLocalOsFs(fs) || IsSFTPFs(fs)
}

// HasTruncateSupport returns true if the fs supports truncate files
func HasTruncateSupport(fs Fs) bool {
	return IsLocalOsFs(fs) || IsSFTPFs(fs) || IsHTTPFs(fs)
}

// IsRenameAtomic returns true if renaming a directory is supposed to be atomic
func IsRenameAtomic(fs Fs) bool {
	return CheckedRenamer(fs) == nil
}

// HasImplicitAtomicUploads returns true if the fs don't persists partial files on error
func HasImplicitAtomicUploads(fs Fs) bool {
	if strings.HasPrefix(fs.Name(), s3fsName) {
		return uploadMode&4 == 0
	}
	if strings.HasPrefix(fs.Name(), gcsfsName) {
		return uploadMode&8 == 0
	}
	if strings.HasPrefix(fs.Name(), azBlobFsName) {
		return uploadMode&16 == 0
	}
	return false
}

// newNotDirError wraps os.ErrNotExist, as ENOTDIR does on local filesystems.
func newNotDirError(name string) error {
	return fmt.Errorf("%q is not a directory: %w", name, os.ErrNotExist)
}

func statParentDir(fs Fs, name string) error {
	dir := path.Dir(strings.TrimSuffix(name, "/"))
	info, err := fs.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return newNotDirError(dir)
	}
	return nil
}

type pathKind int

const (
	pathMissing pathKind = iota
	pathDir
	pathFile
)

type pathClassifier interface {
	classifyPath(name string) (pathKind, error)
}

func classifyPath(fs Fs, name string) (pathKind, error) {
	if c, ok := fs.(pathClassifier); ok {
		return c.classifyPath(name)
	}
	info, err := fs.Stat(name)
	if err != nil {
		if fs.IsNotExist(err) {
			return pathMissing, nil
		}
		return pathMissing, err
	}
	if info.IsDir() {
		return pathDir, nil
	}
	return pathFile, nil
}

// CheckNearestExistingIsDir returns an error if the nearest existing path among dir and its ancestors is a file.
func CheckNearestExistingIsDir(fs Fs, dir string) error {
	dir = path.Clean(dir)
	for {
		kind, err := classifyPath(fs, dir)
		if err != nil {
			return err
		}
		switch kind {
		case pathFile:
			return newNotDirError(dir)
		case pathDir:
			return nil
		}
		if dir == "." || dir == "/" {
			return nil
		}
		dir = path.Dir(dir)
	}
}

// HasOpenRWSupport returns true if the fs can open a file
// for reading and writing at the same time
func HasOpenRWSupport(fs Fs) bool {
	if IsLocalOsFs(fs) {
		return true
	}
	if IsSFTPFs(fs) && fs.IsUploadResumeSupported() {
		return true
	}
	return false
}

// IsLocalOrCryptoFs returns true if fs is local or local encrypted
func IsLocalOrCryptoFs(fs Fs) bool {
	return IsLocalOsFs(fs) || IsCryptOsFs(fs)
}

// SetPathPermissions calls fs.Chown.
// It does nothing for local filesystem on windows
func SetPathPermissions(fs Fs, path string, uid int, gid int) {
	if uid == -1 && gid == -1 {
		return
	}
	if IsLocalOrCryptoFs(fs) {
		if runtime.GOOS == "windows" {
			return
		}
	}
	if err := fs.Chown(path, uid, gid); err != nil {
		fsLog(fs, logger.LevelWarn, "error chowning path %v: %v", path, err)
	}
}

func checkMkdirTarget(fs Fs, name string) (bool, error) {
	info, err := fs.Stat(name)
	if err == nil {
		if info.IsDir() {
			return true, nil
		}
		return true, os.ErrExist
	}
	if fs.IsNotExist(err) {
		return false, nil
	}
	return true, err
}

// IsUploadResumeSupported returns true if resuming uploads is supported
func IsUploadResumeSupported(fs Fs, size int64) bool {
	if fs.IsUploadResumeSupported() {
		return true
	}
	return fs.IsConditionalUploadResumeSupported(size)
}

func getLastModified(metadata map[string]string) int64 {
	if val, ok := metadata[lastModifiedField]; ok && val != "" {
		lastModified, err := strconv.ParseInt(val, 10, 64)
		if err == nil {
			return lastModified
		}
	}
	return 0
}

func getAzureLastModified(metadata map[string]*string) int64 {
	for k, v := range metadata {
		if strings.EqualFold(k, lastModifiedField) {
			if val := util.GetStringFromPointer(v); val != "" {
				lastModified, err := strconv.ParseInt(val, 10, 64)
				if err == nil {
					return lastModified
				}
			}
			return 0
		}
	}
	return 0
}

func validateOSFsConfig(config *sdk.OSFsConfig) error {
	if config.ReadBufferSize < 0 || config.ReadBufferSize > 10 {
		return fmt.Errorf("invalid read buffer size must be between 0 and 10 MB")
	}
	if config.WriteBufferSize < 0 || config.WriteBufferSize > 10 {
		return fmt.Errorf("invalid write buffer size must be between 0 and 10 MB")
	}
	return nil
}

func doCopy(dst io.Writer, src io.Reader, buf []byte) (written int64, err error) {
	if buf == nil {
		buf = make([]byte, 32768)
	}
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = errors.New("invalid write")
				}
			}
			written += int64(nw)
			if ew != nil {
				err = ew
				break
			}
			if nr != nw {
				err = io.ErrShortWrite
				break
			}
		}
		if er != nil {
			if er != io.EOF {
				err = er
			}
			break
		}
	}
	return written, err
}

func getMountPath(mountPath string) string {
	if mountPath == "/" {
		return ""
	}
	return mountPath
}

func getLocalTempDir() string {
	return filepath.Clean(os.TempDir())
}

// isRootEscapeError reports whether err is the os.Root boundary violation
// ("path escapes from parent"). The os package does not export the sentinel
// (errPathEscapes), so it is matched by message.
func isRootEscapeError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "path escapes from parent")
}

func doRecursiveRename(fs Fs, source, target string,
	renameFn func(string, string, os.FileInfo, EntryCheckFn, int, bool) (int, int64, error),
	onEntry EntryCheckFn, recursion int, updateModTime bool,
) (int, int64, error) {
	var numFiles int
	var filesSize int64

	if recursion > util.MaxRecursion {
		return numFiles, filesSize, util.ErrRecursionTooDeep
	}
	recursion++

	lister, err := fs.ReadDir(source)
	if err != nil {
		return numFiles, filesSize, err
	}
	defer lister.Close()

	for {
		entries, err := lister.Next(ListerBatchSize)
		finished := errors.Is(err, io.EOF)
		if err != nil && !finished {
			return numFiles, filesSize, err
		}
		for _, info := range entries {
			if !addressesEntry(info.Name()) {
				continue
			}
			sourceEntry := fs.Join(source, info.Name())
			targetEntry := fs.Join(target, info.Name())
			if onEntry != nil {
				if err := onEntry(sourceEntry, targetEntry, info); err != nil {
					return numFiles, filesSize, err
				}
			}
			files, size, err := renameFn(sourceEntry, targetEntry, info, onEntry, recursion, updateModTime)
			numFiles += files
			filesSize += size
			if err != nil {
				if fs.IsNotExist(err) {
					fsLog(fs, logger.LevelInfo, "skipping rename for %q: %v", sourceEntry, err)
					continue
				}
				return numFiles, filesSize, err
			}
		}
		if finished {
			return numFiles, filesSize, nil
		}
	}
}

// RenameAcrossRoots moves source on fsSrc to target on fsDst. It is the
// fallback for ErrCrossRename. Each regular file is moved by copying it to the
// destination and then removing it from the source, mirroring the cloud rename;
// the move is not atomic. A symbolic link, or any other non-regular entry, is
// never carried across: renaming one on its own fails with ErrVfsUnsupported, and
// one found inside a moved tree is left at the source, which then keeps the source
// directory in place with what could not be moved.
func RenameAcrossRoots(fsSrc, fsDst Fs, source, target string, srcInfo os.FileInfo, checks, uid, gid int) (int, int64, error) {
	roots := moveRoots{source: source, target: target}
	numFiles, filesSize, _, err := moveAcrossRoots(fsSrc, fsDst, roots, source, target, srcInfo, checks, uid, gid, 0)
	if err != nil {
		moveErr, ok := errors.AsType[*MoveError](err)
		if !ok {
			moveErr = &MoveError{Err: err}
		}
		moveErr.MovedFiles = numFiles
		moveErr.MovedSize = filesSize
		return 0, 0, moveErr
	}
	return numFiles, filesSize, nil
}

// MoveError is returned by RenameAcrossRoots and reports what was done
// before the error
type MoveError struct {
	Err error
	// files moved to the target and removed from the source
	MovedFiles int
	MovedSize  int64
	// files copied to the target and not removed from the source
	CopiedFiles int
	CopiedSize  int64
}

func (e *MoveError) Error() string {
	return e.Err.Error()
}

func (e *MoveError) Unwrap() error {
	return e.Err
}

// moveRoots holds the paths a move across roots was requested for.
type moveRoots struct {
	source string
	target string
}

func moveAcrossRoots(fsSrc, fsDst Fs, roots moveRoots, source, target string, info os.FileInfo, checks, uid, gid,
	recursion int,
) (int, int64, bool, error) {
	var numFiles int
	var filesSize int64
	var keptAtSource bool
	if info.IsDir() {
		if recursion > util.MaxRecursion {
			return numFiles, filesSize, keptAtSource, util.ErrRecursionTooDeep
		}
		recursion++
		if err := fsDst.Mkdir(target); err != nil {
			return numFiles, filesSize, keptAtSource, err
		}
		SetPathPermissions(fsDst, target, uid, gid)
		if recursion > 1 {
			if err := checkMoveIntoItself(fsSrc, fsDst, roots, source); err != nil {
				return numFiles, filesSize, true, err
			}
		}
		lister, err := fsSrc.ReadDir(source)
		if err != nil {
			return numFiles, filesSize, keptAtSource, err
		}
		defer lister.Close()
		for {
			entries, err := lister.Next(ListerBatchSize)
			finished := errors.Is(err, io.EOF)
			if err != nil && !finished {
				return numFiles, filesSize, keptAtSource, err
			}
			for _, entry := range entries {
				if !addressesEntry(entry.Name()) {
					continue
				}
				files, size, kept, err := moveAcrossRoots(fsSrc, fsDst, roots, fsSrc.Join(source, entry.Name()),
					fsDst.Join(target, entry.Name()), entry, checks, uid, gid, recursion)
				numFiles += files
				filesSize += size
				keptAtSource = keptAtSource || kept
				if err != nil {
					return numFiles, filesSize, keptAtSource, err
				}
			}
			if finished {
				// the mode is restored only now: Mkdir created the destination with the
				// default permissions so a restrictive source mode could not block the
				// writes above. A failure leaves those default permissions, setuid, setgid
				// and sticky are dropped as for files.
				_ = fsDst.Chmod(target, info.Mode().Perm())
				// the contents are moved, remove the now-empty source directory
				lister.Close()
				if keptAtSource {
					// the source directory still holds what could not be moved
					return numFiles, filesSize, true, nil
				}
				return numFiles, filesSize, false, fsSrc.Remove(source, info.IsDir())
			}
		}
	}
	if !info.Mode().IsRegular() {
		if recursion == 0 {
			fsLog(fsSrc, logger.LevelWarn, "cannot move %q (mode %s) across roots: non-regular entries are not supported",
				source, info.Mode().String())
			return numFiles, filesSize, false, ErrVfsUnsupported
		}
		fsLog(fsSrc, logger.LevelWarn, "%q (mode %s) is left at the source: non-regular entries are not moved across roots",
			source, info.Mode().String())
		return numFiles, filesSize, true, nil
	}
	if err := copyFileAcrossRoots(fsSrc, fsDst, source, target, recursion == 0); err != nil {
		return numFiles, filesSize, false, err
	}
	SetPathPermissions(fsDst, target, uid, gid)
	_ = fsDst.Chmod(target, info.Mode().Perm())
	if checks&CheckUpdateModTime == 0 {
		// directory mtimes are not restored, they would have to be set after their
		// contents to survive the child writes
		if mtime := info.ModTime(); !mtime.IsZero() {
			_ = fsDst.Chtimes(target, mtime, mtime, false)
		}
	}
	// account the on-disk size actually written under the destination root, not
	// info.Size(): quota is tracked as the stored size (uploads use fs.Stat, quota
	// scans use GetDirSize) but info may carry a converted size. In particular
	// CryptFs.ReadDir reports the decrypted size.
	size := info.Size()
	if fi, statErr := fsDst.Stat(target); statErr == nil {
		size = fi.Size()
	}
	if err := fsSrc.Remove(source, info.IsDir()); err != nil {
		return numFiles, filesSize, false, &MoveError{Err: err, CopiedFiles: 1, CopiedSize: size}
	}
	return numFiles + 1, filesSize + size, false, nil
}

func copyFileAcrossRoots(fsSrc, fsDst Fs, source, target string, replaceTarget bool) error {
	if replaceTarget {
		if err := checkMoveOntoItself(fsSrc, fsDst, source, target); err != nil {
			return err
		}
	}
	f, r, cancelR, err := fsSrc.Open(source, 0)
	if err != nil {
		return err
	}
	var reader io.Reader
	var readCloser io.Closer
	if r != nil {
		reader, readCloser = r, r
	} else {
		reader, readCloser = f, f
	}
	if replaceTarget {
		if fi, err := fsDst.Lstat(target); err == nil && !fi.IsDir() {
			if err := fsDst.Remove(target, false); err != nil {
				readCloser.Close()
				if cancelR != nil {
					cancelR()
				}
				return err
			}
		}
	}
	wf, w, cancelW, err := fsDst.Create(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0)
	if err != nil {
		readCloser.Close()
		if cancelR != nil {
			cancelR()
		}
		return err
	}
	var writer io.Writer
	var writeCloser io.Closer
	if w != nil {
		writer, writeCloser = w, w
	} else {
		writer, writeCloser = wf, wf
	}
	_, copyErr := doCopy(writer, reader, nil)
	if copyErr != nil {
		if cancelR != nil {
			cancelR()
		}
		if cancelW != nil {
			cancelW()
		}
		readCloser.Close()
		writeCloser.Close()
		// Create succeeded, so target is the partial copy we just wrote: drop it. If the
		// removal fails too, the partial file is left at the destination and the caller
		// reports the copy error.
		_ = fsDst.Remove(target, false)
		return copyErr
	}
	closeErr := writeCloser.Close()
	readCloser.Close()
	if cancelR != nil {
		cancelR()
	}
	if cancelW != nil {
		cancelW()
	}
	if closeErr != nil {
		_ = fsDst.Remove(target, false)
		return closeErr
	}
	return nil
}

func checkMoveOntoItself(fsSrc, fsDst Fs, source, target string) error {
	same, err := SameEntry(fsSrc, source, fsDst, target)
	if err != nil {
		if errors.Is(err, ErrVfsUnsupported) || fsDst.IsNotExist(err) {
			return nil
		}
		return err
	}
	if same {
		return fmt.Errorf("cannot move %q onto %q, they are the same file: %w", source, target, ErrVfsUnsupported)
	}
	return nil
}

func checkMoveIntoItself(fsSrc, fsDst Fs, roots moveRoots, source string) error {
	rel, err := filepath.Rel(roots.source, source)
	if err != nil || rel == "." {
		return nil
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	if fi, err := fsSrc.Stat(fsSrc.Join(source, first)); err != nil || !fi.IsDir() {
		return nil
	}
	same, err := SameFile(fsSrc, source, fsDst, roots.target)
	if err != nil {
		if errors.Is(err, ErrVfsUnsupported) || fsSrc.IsNotExist(err) {
			return nil
		}
		return err
	}
	if same {
		return fmt.Errorf("cannot move %q into %q, the target is inside the source: %w", roots.source,
			roots.target, ErrVfsUnsupported)
	}
	return nil
}

// copied from rclone
func readFill(r io.Reader, buf []byte) (n int, err error) {
	var nn int
	for n < len(buf) && err == nil {
		nn, err = r.Read(buf[n:])
		n += nn
	}
	return n, err
}

func writeAtFull(w io.WriterAt, buf []byte, offset int64, count int) error {
	written := 0
	for written < count {
		n, err := w.WriteAt(buf[written:count], offset+int64(written))
		written += n
		if err != nil {
			return err
		}
	}
	return nil
}

type bytesReaderWrapper struct {
	*bytes.Reader
}

func (b *bytesReaderWrapper) Close() error {
	return nil
}

type bufferAllocator struct {
	sync.Mutex
	available  [][]byte
	bufferSize int
	finalized  bool
}

func newBufferAllocator(size int) *bufferAllocator {
	return &bufferAllocator{
		bufferSize: size,
		finalized:  false,
	}
}

func (b *bufferAllocator) getBuffer() []byte {
	b.Lock()
	defer b.Unlock()

	if len(b.available) > 0 {
		var result []byte

		truncLength := len(b.available) - 1
		result = b.available[truncLength]

		b.available[truncLength] = nil
		b.available = b.available[:truncLength]

		return result
	}

	return make([]byte, b.bufferSize)
}

func (b *bufferAllocator) releaseBuffer(buf []byte) {
	b.Lock()
	defer b.Unlock()

	if b.finalized || len(buf) != b.bufferSize {
		return
	}

	b.available = append(b.available, buf)
}

func (b *bufferAllocator) free() {
	b.Lock()
	defer b.Unlock()

	b.available = nil
	b.finalized = true
}

func fsLog(fs Fs, level logger.LogLevel, format string, v ...any) {
	logger.Log(level, fs.Name(), fs.ConnectionID(), format, v...)
}
