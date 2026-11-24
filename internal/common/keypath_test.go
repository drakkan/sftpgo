// Copyright (C) 2026 Nicola Murino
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

package common_test

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/httpdtest"
)

func TestOverlappingWildcardPermissions(t *testing.T) {
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "wildcards",
			HomeDir:  t.TempDir(),
			Permissions: map[string][]string{
				"/":                    {dataprovider.PermAny},
				"/customers/*":         {dataprovider.PermAny},
				"/customers/*-archive": {dataprovider.PermListItems, dataprovider.PermDownload},
				"/data/b?":             {dataprovider.PermListItems},
				"/data/?c":             {dataprovider.PermDownload},
				"/data/exact":          {dataprovider.PermUpload},
				"/data/e[a-z]act":      {dataprovider.PermDelete},
			},
		},
	}
	for range 100 {
		assert.Equal(t, []string{dataprovider.PermListItems, dataprovider.PermDownload},
			u.GetPermissionsForPath("/customers/acme-archive"))
		assert.Equal(t, []string{dataprovider.PermAny}, u.GetPermissionsForPath("/customers/acme"))
		assert.Equal(t, []string{dataprovider.PermDownload}, u.GetPermissionsForPath("/data/bc"))
		assert.Equal(t, []string{dataprovider.PermUpload}, u.GetPermissionsForPath("/data/exact"))
	}
}

func TestKeyPathSettingsSpellings(t *testing.T) {
	if runtime.GOOS != osWindows && runtime.GOOS != "darwin" {
		t.Skip("this test is only available on Windows and macOS")
	}
	u := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "spellings",
			HomeDir:  t.TempDir(),
			Permissions: map[string][]string{
				"/":            {dataprovider.PermAny},
				"/Contracts":   {dataprovider.PermListItems},
				"/Contracts/x": {dataprovider.PermListItems},
				"/Data/b?":     {dataprovider.PermUpload},
				"/data/?C":     {dataprovider.PermDelete},
			},
		},
	}
	u.Filters.FilePatterns = []sdk.PatternsFilter{
		{Path: "/contracts", DeniedPatterns: []string{"*.exe"}},
		{Path: "/contracts/étude", DeniedPatterns: []string{"*.exe"}},
	}
	for _, dir := range []string{"/Contracts", "/contracts", "/CONTRACTS"} {
		assert.Equal(t, []string{dataprovider.PermListItems}, u.GetPermissionsForPath(dir+"/f"), dir)
		ok, _ := u.IsFileAllowed(dir + "/a.exe")
		assert.False(t, ok, dir)
		ok, _ = u.IsFileAllowed(dir + "/a.txt")
		assert.True(t, ok, dir)
	}
	assert.True(t, u.RenameTargetUndecided("/CONTRACTS/ÉTUDE"))
	// on macOS an ASCII name next to a key outside ASCII needs the storage too
	assert.Equal(t, runtime.GOOS == "darwin", u.RenameTargetUndecided("/CONTRACTS/other"))
	for range 100 {
		assert.Equal(t, []string{dataprovider.PermUpload}, u.GetPermissionsForPath("/DATA/bc"))
	}
}

func TestKeyPathSettingsSpellingsProtocol(t *testing.T) {
	if runtime.GOOS != osWindows && runtime.GOOS != "darwin" {
		t.Skip("this test is only available on Windows and macOS")
	}
	readOnlyPerms := []string{dataprovider.PermListItems, dataprovider.PermDownload}
	u := getTestUser()
	u.Permissions["/Contracts"] = readOnlyPerms
	u.Permissions["/Docs"] = allPerms
	u.Permissions["/Box/x"] = readOnlyPerms
	u.Filters.FilePatterns = []sdk.PatternsFilter{
		{Path: "/contracts", DeniedPatterns: []string{"*.exe"}},
		{Path: "/docs", DeniedPatterns: []string{"*.exe"}},
		{Path: "/box/étude", DeniedPatterns: []string{"*.exe"}},
	}
	user, _, err := httpdtest.AddUser(u, http.StatusCreated)
	require.NoError(t, err)
	for _, dir := range []string{"Contracts", "Docs", "Box"} {
		require.NoError(t, os.MkdirAll(filepath.Join(user.GetHomeDir(), dir), os.ModePerm))
	}

	conn, client, err := getSftpClient(user)
	if assert.NoError(t, err) {
		defer conn.Close()
		defer client.Close()

		for _, p := range []string{"/Contracts/f1.txt", "/contracts/f1.txt", "/CONTRACTS/f1.txt"} {
			assert.Error(t, writeSFTPFile(p, 10, client), p)
		}
		_, err = client.ReadDir("/contracts")
		assert.NoError(t, err)
		for _, p := range []string{"/Docs/f1.exe", "/docs/f1.exe", "/DOCS/f1.exe"} {
			assert.Error(t, writeSFTPFile(p, 10, client), p)
		}
		assert.NoError(t, writeSFTPFile("/DOCS/f1.txt", 10, client))
		assert.NoError(t, client.Mkdir("/y"))
		assert.NoError(t, writeSFTPFile("/y/f1.exe", 10, client))
		assert.Error(t, client.Rename("/y", "/BOX/ÉTUDE"))
		assert.NoDirExists(t, filepath.Join(user.GetHomeDir(), "Box", "ÉTUDE"))
		err = client.Rename("/y", "/BOX/other")
		if runtime.GOOS == "darwin" {
			assert.Error(t, err)
		} else {
			assert.NoError(t, err)
		}
		closeSFTPClient(t, conn, client)
	}

	_, err = httpdtest.RemoveUser(user, http.StatusOK)
	assert.NoError(t, err)
	assert.NoError(t, os.RemoveAll(user.GetHomeDir()))
}
