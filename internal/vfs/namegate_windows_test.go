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

package vfs

import (
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestCheckRootRelativeNameNested(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	components := make([]string, 0, 50)
	for range 50 {
		components = append(components, "a~1")
	}
	nested := strings.Join(components, `\`)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, nested), os.ModePerm))
	require.NoError(t, os.WriteFile(filepath.Join(dir, nested, "f~1.txt"), []byte("data"), 0666))

	assert.NoError(t, checkRootRelativeName(root, nested))
	assert.NoError(t, checkRootRelativeName(root, nested+`\f~1.txt`))
	assert.NoError(t, checkRootRelativeName(root, nested+`\missing\b~1`))
	assert.NoError(t, checkRootRelativeName(root, `missing\`+nested))
	assert.NoError(t, checkRootRelativeName(root, `a~1\a~1\plain`))
	var invalidErr *invalidNameError
	assert.ErrorAs(t, checkRootRelativeName(root, nested+`\name.`), &invalidErr)
	assert.ErrorAs(t, checkRootRelativeName(root, `a~1\name \b~1`), &invalidErr)
}

func TestCheckRootRelativeNameShortName(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	longName := "a long directory name"
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "a~1", longName, "sub"), os.ModePerm))
	longPath, err := windows.UTF16PtrFromString(filepath.Join(dir, "a~1", longName))
	require.NoError(t, err)
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetShortPathName(longPath, &buf[0], uint32(len(buf)))
	require.NoError(t, err)
	shortName := filepath.Base(windows.UTF16ToString(buf[:n]))
	if shortName == longName {
		t.Skip("8.3 short names are not generated on this volume")
	}
	assert.NoError(t, checkRootRelativeName(root, `a~1\`+longName+`\sub`))
	err = checkRootRelativeName(root, `a~1\`+shortName+`\sub`)
	assert.ErrorIs(t, err, iofs.ErrNotExist)
	var pathErr *iofs.PathError
	if assert.ErrorAs(t, err, &pathErr) {
		assert.Equal(t, `a~1\`+shortName, pathErr.Path)
	}
}

func TestCheckRootRelativeNameLinks(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	require.NoError(t, os.MkdirAll(filepath.Join(dir, "target", "c~1"), os.ModePerm))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "d~1", "inner", "e~1"), os.ModePerm))
	// a link that leaves its parent directory but not the root
	if err := os.Symlink(filepath.Join("..", "target"), filepath.Join(dir, "d~1", "up")); err != nil {
		t.Skipf("unable to create symlinks: %v", err)
	}
	// a link within its parent directory
	require.NoError(t, os.Symlink("inner", filepath.Join(dir, "d~1", "down")))
	// a link outside the root
	require.NoError(t, os.Symlink(os.TempDir(), filepath.Join(dir, "d~1", "out")))

	assert.NoError(t, checkRootRelativeName(root, `d~1\up\c~1`))
	assert.NoError(t, checkRootRelativeName(root, `d~1\down\e~1`))
	assert.NoError(t, checkRootRelativeName(root, `d~1\up\missing\c~1`))
	assert.Error(t, checkRootRelativeName(root, `d~1\out\c~1`))
}
