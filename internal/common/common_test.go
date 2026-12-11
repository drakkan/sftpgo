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
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/pires/go-proxyproto"
	"github.com/pkg/sftp"
	"github.com/sftpgo/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/drakkan/sftpgo/v2/internal/dataprovider"
	"github.com/drakkan/sftpgo/v2/internal/kms"
	"github.com/drakkan/sftpgo/v2/internal/plugin"
	"github.com/drakkan/sftpgo/v2/internal/util"
	"github.com/drakkan/sftpgo/v2/internal/version"
	"github.com/drakkan/sftpgo/v2/internal/vfs"
)

const (
	logSenderTest    = "common_test"
	httpAddr         = "127.0.0.1:9999"
	osWindows        = "windows"
	userTestUsername = "common_test_username"
)

var (
	configDir = filepath.Join(".", "..", "..")
)

type fakeConnection struct {
	*BaseConnection
	command string
}

func (c *fakeConnection) AddUser(user dataprovider.User) error {
	_, err := user.GetFilesystem(c.GetID())
	if err != nil {
		return err
	}
	c.User = user
	return nil
}

func (c *fakeConnection) Disconnect() error {
	Connections.Remove(c.GetID())
	return nil
}

func TestTruncateClientVersion(t *testing.T) {
	assert.Equal(t, "SSH-2.0-OpenSSH_9.9", truncateClientVersion("SSH-2.0-OpenSSH_9.9"))
	version := strings.Repeat("a", maxClientVersionLength)
	assert.Equal(t, version, truncateClientVersion(version))
	assert.Equal(t, version, truncateClientVersion(version+"b"))
}

func (c *fakeConnection) GetClientVersion() string {
	return ""
}

func (c *fakeConnection) GetCommand() string {
	return c.command
}

func (c *fakeConnection) GetLocalAddress() string {
	return ""
}

func (c *fakeConnection) GetRemoteAddress() string {
	return ""
}

type customNetConn struct {
	net.Conn
	id       string
	isClosed bool
}

func (c *customNetConn) Close() error {
	Connections.RemoveSSHConnection(c.id)
	c.isClosed = true
	return c.Conn.Close()
}

func TestCloseConnectionClosesSSHConnection(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "ssh_close_user",
			Status:   1,
		},
	}
	addSSHConn := func(id string) *customNetConn {
		conn, _ := net.Pipe()
		netConn := &customNetConn{Conn: conn, id: id}
		Connections.AddSSHConnection(NewSSHConnection(id, netConn, &dataprovider.User{}, "", ""))
		return netConn
	}
	sshSFTP := addSSHConn("sshsftp")
	sshExec := addSSHConn("sshexec")
	sshOther := addSSHConn("sshother")

	sftpConn := &fakeConnection{BaseConnection: NewBaseConnection("sshsftp_1", ProtocolSFTP, "", "", user)}
	require.NoError(t, Connections.Add(sftpConn))
	// SSH commands are created with a placeholder protocol, their ID has no protocol prefix
	execConn := &fakeConnection{BaseConnection: NewBaseConnection("sshexec_2", "sshd_exec", "", "", user)}
	execConn.SetProtocol(ProtocolSCP)
	require.NoError(t, Connections.Add(execConn))
	// an ID with the same shape on another protocol is not an SSH channel
	ftpConn := &fakeConnection{BaseConnection: NewBaseConnection("sshother_1", ProtocolFTP, "", "", user)}
	require.NoError(t, Connections.Add(ftpConn))

	assert.True(t, Connections.Close(sftpConn.GetID(), ""))
	assert.True(t, sshSFTP.isClosed)
	assert.True(t, Connections.Close(execConn.GetID(), ""))
	assert.True(t, sshExec.isClosed)
	assert.True(t, Connections.Close(ftpConn.GetID(), ""))
	assert.False(t, sshOther.isClosed)

	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 1)
	Connections.RUnlock()
	require.NoError(t, sshOther.Close())
	assert.Len(t, Connections.GetStats(""), 0)
}

type closerFunc func() error

func (f closerFunc) Close() error {
	return f()
}

type blockingDisconnectConn struct {
	*fakeConnection
	transportClosed chan struct{}
}

func (c *blockingDisconnectConn) Disconnect() error {
	<-c.transportClosed
	return c.fakeConnection.Disconnect()
}

func TestCloseSessionBlockedChannel(t *testing.T) {
	transportClosed := make(chan struct{})
	sshConn := NewSSHConnection("sshblocked", closerFunc(func() error {
		Connections.RemoveSSHConnection("sshblocked")
		close(transportClosed)
		return nil
	}), &dataprovider.User{}, "", "")
	Connections.AddSSHConnection(sshConn)
	c := &blockingDisconnectConn{
		fakeConnection: &fakeConnection{BaseConnection: NewBaseConnection("sshblocked_1", ProtocolSFTP, "", "",
			dataprovider.User{BaseUser: sdk.BaseUser{Username: "blocked_user"}})},
		transportClosed: transportClosed,
	}
	require.NoError(t, Connections.Add(c))
	done := make(chan bool, 1)
	go func() { done <- Connections.Close(c.GetID(), "") }()
	select {
	case closed := <-done:
		assert.True(t, closed)
	case <-time.After(2 * time.Second):
		assert.Fail(t, "closing the session is blocked")
	}
	assert.Len(t, Connections.GetStats(""), 0)
}

func TestIdleChannelKeepsSSHConnection(t *testing.T) {
	configCopy := Config
	Config.IdleTimeout = 1
	Config.idleTimeoutAsDuration = time.Minute
	defer func() { Config = configCopy }()

	pipeConn, _ := net.Pipe()
	sshNetConn := &customNetConn{Conn: pipeConn, id: "sshtwochannels"}
	sshConn := NewSSHConnection(sshNetConn.id, sshNetConn, &dataprovider.User{}, "", "")
	sshConn.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
	Connections.AddSSHConnection(sshConn)
	user := dataprovider.User{BaseUser: sdk.BaseUser{Username: "two_channels_user", Status: 1}}
	idle := &fakeConnection{BaseConnection: NewBaseConnection("sshtwochannels_1", ProtocolSFTP, "", "", user)}
	idle.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
	active := &fakeConnection{BaseConnection: NewBaseConnection("sshtwochannels_2", ProtocolSFTP, "", "", user)}
	require.NoError(t, Connections.Add(idle))
	require.NoError(t, Connections.Add(active))

	Connections.checkIdles()
	stats := Connections.GetStats("")
	require.Len(t, stats, 1)
	assert.Equal(t, active.GetID(), stats[0].ConnectionID)
	assert.False(t, sshNetConn.isClosed)

	Connections.Remove(active.GetID())
	require.NoError(t, sshNetConn.Close())
}

func TestIdleSSHConnectionClosedBeforeChannels(t *testing.T) {
	configCopy := Config
	Config.IdleTimeout = 1
	Config.idleTimeoutAsDuration = time.Minute
	defer func() { Config = configCopy }()

	// the channels close only after the transport is closed, as when the
	// client stops reading
	transportClosed := make(chan struct{})
	sshConn := NewSSHConnection("sshstuck", closerFunc(func() error {
		Connections.RemoveSSHConnection("sshstuck")
		close(transportClosed)
		return nil
	}), &dataprovider.User{}, "", "")
	sshConn.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
	Connections.AddSSHConnection(sshConn)
	user := dataprovider.User{BaseUser: sdk.BaseUser{Username: "stuck_user", Status: 1}}
	for _, id := range []string{"sshstuck_1", "sshstuck_2"} {
		c := &blockingDisconnectConn{
			fakeConnection:  &fakeConnection{BaseConnection: NewBaseConnection(id, ProtocolSFTP, "", "", user)},
			transportClosed: transportClosed,
		}
		c.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
		require.NoError(t, Connections.Add(c))
	}
	done := make(chan struct{})
	go func() {
		Connections.checkIdles()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		assert.Fail(t, "the idle check is blocked")
	}
	assert.Len(t, Connections.GetStats(""), 0)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 0)
	Connections.RUnlock()
}

func TestCheckAccounts(t *testing.T) {
	addUser := func(name string) dataprovider.User {
		u := &dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    name,
				Password:    "pwd",
				HomeDir:     filepath.Join(os.TempDir(), name),
				Status:      1,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		require.NoError(t, dataprovider.AddUser(u, "", "", ""))
		stored, err := dataprovider.UserExists(name, "")
		require.NoError(t, err)
		return stored
	}
	valid := addUser("acc_valid")
	disabled := addUser("acc_disabled")
	expired := addUser("acc_expired")
	deleted := addUser("acc_deleted")
	recreated := addUser("acc_recreated")
	// the state changes after the login
	u := disabled
	u.Status = 0
	require.NoError(t, dataprovider.UpdateUser(&u, "", "", ""))
	u = expired
	u.ExpirationDate = util.GetTimeAsMsSinceEpoch(time.Now().Add(-time.Hour))
	require.NoError(t, dataprovider.UpdateUser(&u, "", "", ""))
	require.NoError(t, dataprovider.DeleteUser(deleted.Username, "", "", ""))
	require.NoError(t, dataprovider.DeleteUser(recreated.Username, "", "", ""))
	time.Sleep(5 * time.Millisecond)
	newRecreated := addUser(recreated.Username)
	require.NotEqual(t, recreated.CreatedAt, newRecreated.CreatedAt)

	addConn := func(id, protocol string, user dataprovider.User) {
		require.NoError(t, Connections.Add(&fakeConnection{BaseConnection: NewBaseConnection(id, protocol, "", "", user)}))
	}
	addConn("acc_1", ProtocolFTP, valid)
	addConn("acc_2", ProtocolWebDAV, valid)
	addConn("acc_3", ProtocolFTP, expired)
	addConn("acc_4", ProtocolHTTP, deleted)
	addConn("acc_5", ProtocolFTP, recreated)
	addConn("acc_6", ProtocolFTP, newRecreated)
	addConn("acc_7", ProtocolFTP, dataprovider.User{})

	pipeConn, _ := net.Pipe()
	sshNetConn := &customNetConn{Conn: pipeConn, id: "accssh"}
	Connections.AddSSHConnection(NewSSHConnection(sshNetConn.id, sshNetConn, &dataprovider.User{}, "", ""))
	addConn("accssh_1", ProtocolSFTP, disabled)
	addConn("accssh_2", ProtocolSFTP, disabled)
	require.Len(t, Connections.GetStats(""), 9)

	Connections.checkAccounts()
	var remaining []string
	for _, stat := range Connections.GetStats("") {
		remaining = append(remaining, stat.ConnectionID)
	}
	assert.ElementsMatch(t, []string{"FTP_acc_1", "DAV_acc_2", "FTP_acc_6", "FTP_acc_7"}, remaining)
	assert.True(t, sshNetConn.isClosed)

	for _, id := range remaining {
		Connections.Remove(id)
	}
	for _, name := range []string{valid.Username, disabled.Username, expired.Username, recreated.Username} {
		require.NoError(t, dataprovider.DeleteUser(name, "", "", ""))
	}
}

func TestIdleSSHConnections(t *testing.T) {
	user1 := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "idle_ssh_user1",
			Status:   1,
			Role:     "role1",
		},
	}
	user2 := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "idle_ssh_user2",
			Status:   1,
			Role:     "role2",
		},
	}
	addSSHConn := func(id string, user *dataprovider.User) *customNetConn {
		conn, _ := net.Pipe()
		netConn := &customNetConn{Conn: conn, id: id}
		Connections.AddSSHConnection(NewSSHConnection(id, netConn, user, "SSH-2.0-client", "127.0.0.1:2222"))
		return netConn
	}
	withChannel := addSSHConn("idlessh1", &user1)
	idle1 := addSSHConn("idlessh2", &user1)
	idle2 := addSSHConn("idlessh3", &user2)
	anonymous := addSSHConn("idlessh4", &dataprovider.User{})
	channel := &fakeConnection{BaseConnection: NewBaseConnection("idlessh1_1", ProtocolSFTP, "", "", user1)}
	require.NoError(t, Connections.Add(channel))

	getIDs := func(role string) []string {
		var ids []string
		for _, stat := range Connections.GetStats(role) {
			ids = append(ids, stat.ConnectionID)
		}
		return ids
	}
	assert.ElementsMatch(t, []string{channel.GetID(), "idlessh2", "idlessh3"}, getIDs(""))
	assert.ElementsMatch(t, []string{channel.GetID(), "idlessh2"}, getIDs(user1.Role))
	for _, stat := range Connections.GetStats(user2.Role) {
		assert.Equal(t, user2.Username, stat.Username)
		assert.Equal(t, ProtocolSSH, stat.Protocol)
		assert.Equal(t, "SSH-2.0-client", stat.ClientVersion)
		assert.Equal(t, "127.0.0.1:2222", stat.RemoteAddress)
		assert.Greater(t, stat.ConnectionTime, int64(0))
		assert.Greater(t, stat.LastActivity, int64(0))
		assert.Empty(t, stat.Transfers)
	}
	assert.False(t, Connections.Close("idlessh2", user2.Role))
	assert.False(t, idle1.isClosed)
	assert.True(t, Connections.Close("idlessh2", user1.Role))
	assert.True(t, idle1.isClosed)
	// a channel closed after the listing: its SSH connection is closed
	assert.False(t, Connections.Close("SFTP_idlessh3_2", user1.Role))
	assert.True(t, Connections.Close("SFTP_idlessh3_2", ""))
	assert.True(t, idle2.isClosed)
	assert.False(t, Connections.Close("SFTP_idlessh5_1", ""))
	assert.False(t, Connections.Close("FTP_1", ""))

	// an SSH connection listed without channels can open one before the close
	assert.True(t, Connections.Close("idlessh1", user1.Role))
	assert.True(t, withChannel.isClosed)
	assert.False(t, anonymous.isClosed)
	require.NoError(t, anonymous.Close())
	Connections.Remove(channel.GetID())
	assert.Len(t, Connections.GetStats(""), 0)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 0)
	Connections.RUnlock()
}

func TestCheckAccountsIdleSSHConnections(t *testing.T) {
	addUser := func(name string) dataprovider.User {
		u := &dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    name,
				Password:    "pwd",
				HomeDir:     filepath.Join(os.TempDir(), name),
				Status:      1,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		require.NoError(t, dataprovider.AddUser(u, "", "", ""))
		stored, err := dataprovider.UserExists(name, "")
		require.NoError(t, err)
		return stored
	}
	valid := addUser("accidle_valid")
	disabled := addUser("accidle_disabled")
	deleted := addUser("accidle_deleted")
	recreated := addUser("accidle_recreated")
	u := disabled
	u.Status = 0
	require.NoError(t, dataprovider.UpdateUser(&u, "", "", ""))
	require.NoError(t, dataprovider.DeleteUser(deleted.Username, "", "", ""))
	require.NoError(t, dataprovider.DeleteUser(recreated.Username, "", "", ""))
	time.Sleep(5 * time.Millisecond)
	newRecreated := addUser(recreated.Username)
	require.NotEqual(t, recreated.CreatedAt, newRecreated.CreatedAt)

	addSSHConn := func(id string, user dataprovider.User) *customNetConn {
		conn, _ := net.Pipe()
		netConn := &customNetConn{Conn: conn, id: id}
		Connections.AddSSHConnection(NewSSHConnection(id, netConn, &user, "", ""))
		return netConn
	}
	sshValid := addSSHConn("accidlessh1", valid)
	sshDisabled := addSSHConn("accidlessh2", disabled)
	sshDeleted := addSSHConn("accidlessh3", deleted)
	sshRecreated := addSSHConn("accidlessh4", recreated)
	sshNewRecreated := addSSHConn("accidlessh5", newRecreated)
	sshWithChannel := addSSHConn("accidlessh6", disabled)
	require.NoError(t, Connections.Add(&fakeConnection{
		BaseConnection: NewBaseConnection("accidlessh6_1", ProtocolSFTP, "", "", disabled),
	}))

	Connections.checkAccounts()
	assert.False(t, sshValid.isClosed)
	assert.True(t, sshDisabled.isClosed)
	assert.True(t, sshDeleted.isClosed)
	assert.True(t, sshRecreated.isClosed)
	assert.False(t, sshNewRecreated.isClosed)
	assert.True(t, sshWithChannel.isClosed)
	assert.ElementsMatch(t, []string{"accidlessh1", "accidlessh5"}, func() []string {
		var ids []string
		for _, stat := range Connections.GetStats("") {
			ids = append(ids, stat.ConnectionID)
		}
		return ids
	}())

	require.NoError(t, sshValid.Close())
	require.NoError(t, sshNewRecreated.Close())
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 0)
	Connections.RUnlock()
	for _, name := range []string{valid.Username, disabled.Username, recreated.Username} {
		require.NoError(t, dataprovider.DeleteUser(name, "", "", ""))
	}
}

func TestCheckAccountsClosesIdleSSHConnection(t *testing.T) {
	username := "user_idle_ssh_check"
	password := rand.Text()
	user := &dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    username,
			Password:    password,
			HomeDir:     filepath.Join(os.TempDir(), username),
			Status:      1,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	require.NoError(t, dataprovider.AddUser(user, "", "", ""))
	config := &ssh.ClientConfig{
		User:            username,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		Timeout:         5 * time.Second,
	}
	conn, err := ssh.Dial("tcp", "127.0.0.1:4022", config)
	require.NoError(t, err)
	defer conn.Close()
	sftpClient, err := sftp.NewClient(conn)
	require.NoError(t, err)
	_, err = sftpClient.ReadDir(".")
	assert.NoError(t, err)
	require.NoError(t, sftpClient.Close())
	assert.Eventually(t, func() bool {
		stats := Connections.GetStats("")
		return len(stats) == 1 && stats[0].Protocol == ProtocolSSH
	}, 2*time.Second, 50*time.Millisecond)

	stored, err := dataprovider.UserExists(username, "")
	require.NoError(t, err)
	stored.Status = 0
	require.NoError(t, dataprovider.UpdateUser(&stored, "", "", ""))
	Connections.checkAccounts()
	waitErr := make(chan error, 1)
	go func() { waitErr <- conn.Wait() }()
	select {
	case <-waitErr:
	case <-time.After(2 * time.Second):
		assert.Fail(t, "the SSH connection is still open")
	}
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 0 },
		2*time.Second, 50*time.Millisecond)

	require.NoError(t, dataprovider.DeleteUser(username, "", "", ""))
	require.NoError(t, os.RemoveAll(user.GetHomeDir()))
}

func TestGetUsersAccountStateBatches(t *testing.T) {
	var usernames []string
	for idx := range 250 {
		usernames = append(usernames, fmt.Sprintf("acc_missing_%d", idx))
	}
	for _, idx := range []int{0, 130, 249} {
		usernames[idx] = fmt.Sprintf("acc_batch_%d", idx)
		u := &dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    usernames[idx],
				Password:    "pwd",
				HomeDir:     filepath.Join(os.TempDir(), usernames[idx]),
				Status:      idx % 2,
				Permissions: map[string][]string{"/": {dataprovider.PermAny}},
			},
		}
		require.NoError(t, dataprovider.AddUser(u, "", "", ""))
	}
	users, err := dataprovider.GetUsersAccountState(usernames)
	require.NoError(t, err)
	require.Len(t, users, 3)
	for _, u := range users {
		var idx int
		_, err := fmt.Sscanf(u.Username, "acc_batch_%d", &idx)
		require.NoError(t, err)
		assert.Equal(t, idx%2, u.Status)
		assert.Greater(t, u.CreatedAt, int64(0))
		require.NoError(t, dataprovider.DeleteUser(u.Username, "", "", ""))
	}
}

func TestGetUsersAccountStateGroupExpiration(t *testing.T) {
	addGroup := func(name string, expiresIn int) dataprovider.Group {
		group := dataprovider.Group{
			BaseGroup: sdk.BaseGroup{
				Name: name,
			},
			UserSettings: dataprovider.GroupUserSettings{
				BaseGroupUserSettings: sdk.BaseGroupUserSettings{
					ExpiresIn: expiresIn,
				},
			},
		}
		require.NoError(t, dataprovider.AddGroup(&group, "", "", ""))
		return group
	}
	addUser := func(name string, expirationDate int64, groups ...sdk.GroupMapping) {
		u := &dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:       name,
				Password:       "pwd",
				HomeDir:        filepath.Join(os.TempDir(), name),
				Status:         1,
				ExpirationDate: expirationDate,
				Permissions:    map[string][]string{"/": {dataprovider.PermAny}},
			},
			Groups: groups,
		}
		require.NoError(t, dataprovider.AddUser(u, "", "", ""))
	}
	group1 := addGroup("acc_exp_group1", 2)
	group2 := addGroup("acc_exp_group2", 1)
	primary := sdk.GroupMapping{Name: group1.Name, Type: sdk.GroupTypePrimary}
	secondary := sdk.GroupMapping{Name: group2.Name, Type: sdk.GroupTypeSecondary}
	ownExpiration := util.GetTimeAsMsSinceEpoch(time.Now().Add(time.Hour))
	addUser("acc_exp_primary", 0, secondary, primary)
	addUser("acc_exp_own", ownExpiration, primary)
	addUser("acc_exp_secondary", 0, secondary)
	addUser("acc_exp_nogroup", 0)
	usernames := []string{"acc_exp_primary", "acc_exp_own", "acc_exp_secondary", "acc_exp_nogroup"}

	getAccountState := func() map[string]dataprovider.User {
		users, err := dataprovider.GetUsersAccountState(usernames)
		require.NoError(t, err)
		require.Len(t, users, len(usernames))
		result := make(map[string]dataprovider.User)
		for _, u := range users {
			// the expiration date must match the one checked for the logins
			user, err := dataprovider.GetUserWithGroupSettings(u.Username, "")
			require.NoError(t, err)
			assert.Equal(t, user.ExpirationDate, u.ExpirationDate, u.Username)
			assert.Equal(t, user.CreatedAt, u.CreatedAt, u.Username)
			result[u.Username] = u
		}
		return result
	}
	state := getAccountState()
	assert.Equal(t, state["acc_exp_primary"].CreatedAt+2*86400000, state["acc_exp_primary"].ExpirationDate)
	assert.Equal(t, ownExpiration, state["acc_exp_own"].ExpirationDate)
	assert.Equal(t, int64(0), state["acc_exp_secondary"].ExpirationDate)
	assert.Equal(t, int64(0), state["acc_exp_nogroup"].ExpirationDate)
	// a change to the group applies to the existing users
	group1.UserSettings.ExpiresIn = 1
	require.NoError(t, dataprovider.UpdateGroup(&group1, []string{"acc_exp_primary", "acc_exp_own"}, "", "", ""))
	state = getAccountState()
	assert.Equal(t, state["acc_exp_primary"].CreatedAt+86400000, state["acc_exp_primary"].ExpirationDate)
	assert.Equal(t, ownExpiration, state["acc_exp_own"].ExpirationDate)

	for _, username := range usernames {
		require.NoError(t, dataprovider.DeleteUser(username, "", "", ""))
	}
	require.NoError(t, dataprovider.DeleteGroup(group1.Name, "", "", ""))
	require.NoError(t, dataprovider.DeleteGroup(group2.Name, "", "", ""))
}

func TestConnections(t *testing.T) {
	c1 := &fakeConnection{
		BaseConnection: NewBaseConnection("id1", ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: userTestUsername,
			},
		}),
	}
	c2 := &fakeConnection{
		BaseConnection: NewBaseConnection("id2", ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: userTestUsername,
			},
		}),
	}
	c3 := &fakeConnection{
		BaseConnection: NewBaseConnection("id3", ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: userTestUsername,
			},
		}),
	}
	c4 := &fakeConnection{
		BaseConnection: NewBaseConnection("id4", ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: userTestUsername,
			},
		}),
	}
	assert.Equal(t, "SFTP_id1", c1.GetID())
	assert.Equal(t, "SFTP_id2", c2.GetID())
	assert.Equal(t, "SFTP_id3", c3.GetID())
	assert.Equal(t, "SFTP_id4", c4.GetID())
	err := Connections.Add(c1)
	assert.NoError(t, err)
	err = Connections.Add(c2)
	assert.NoError(t, err)
	err = Connections.Add(c3)
	assert.NoError(t, err)
	err = Connections.Add(c4)
	assert.NoError(t, err)

	Connections.RLock()
	assert.Len(t, Connections.connections, 4)
	assert.Len(t, Connections.mapping, 4)
	_, ok := Connections.mapping[c1.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.mapping[c1.GetID()])
	assert.Equal(t, 1, Connections.mapping[c2.GetID()])
	assert.Equal(t, 2, Connections.mapping[c3.GetID()])
	assert.Equal(t, 3, Connections.mapping[c4.GetID()])
	Connections.RUnlock()

	c2 = &fakeConnection{
		BaseConnection: NewBaseConnection("id2", ProtocolSFTP, "", "", dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: userTestUsername + "_mod",
			},
		}),
	}
	err = Connections.Swap(c2)
	assert.NoError(t, err)

	Connections.RLock()
	assert.Len(t, Connections.connections, 4)
	assert.Len(t, Connections.mapping, 4)
	_, ok = Connections.mapping[c1.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.mapping[c1.GetID()])
	assert.Equal(t, 1, Connections.mapping[c2.GetID()])
	assert.Equal(t, 2, Connections.mapping[c3.GetID()])
	assert.Equal(t, 3, Connections.mapping[c4.GetID()])
	assert.Equal(t, userTestUsername+"_mod", Connections.connections[1].GetUsername())
	Connections.RUnlock()

	Connections.Remove(c2.GetID())

	Connections.RLock()
	assert.Len(t, Connections.connections, 3)
	assert.Len(t, Connections.mapping, 3)
	_, ok = Connections.mapping[c1.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.mapping[c1.GetID()])
	assert.Equal(t, 1, Connections.mapping[c4.GetID()])
	assert.Equal(t, 2, Connections.mapping[c3.GetID()])
	Connections.RUnlock()

	Connections.Remove(c3.GetID())

	Connections.RLock()
	assert.Len(t, Connections.connections, 2)
	assert.Len(t, Connections.mapping, 2)
	_, ok = Connections.mapping[c1.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.mapping[c1.GetID()])
	assert.Equal(t, 1, Connections.mapping[c4.GetID()])
	Connections.RUnlock()

	Connections.Remove(c1.GetID())

	Connections.RLock()
	assert.Len(t, Connections.connections, 1)
	assert.Len(t, Connections.mapping, 1)
	_, ok = Connections.mapping[c4.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.mapping[c4.GetID()])
	Connections.RUnlock()

	Connections.Remove(c4.GetID())

	Connections.RLock()
	assert.Len(t, Connections.connections, 0)
	assert.Len(t, Connections.mapping, 0)
	Connections.RUnlock()
}

func TestIdleTimeoutInitialization(t *testing.T) {
	configCopy := Config
	defer func() {
		require.NoError(t, Initialize(configCopy, 0))
	}()

	for _, idleTimeout := range []int{0, -1} {
		err := Initialize(Configuration{IdleTimeout: idleTimeout}, 0)
		assert.NoError(t, err)
		assert.Equal(t, defaultIdleTimeout, Config.IdleTimeout)
		assert.Equal(t, time.Duration(defaultIdleTimeout)*time.Minute, Config.idleTimeoutAsDuration)
	}
	err := Initialize(Configuration{IdleTimeout: 1}, 0)
	assert.NoError(t, err)
	assert.Equal(t, 1, Config.IdleTimeout)
}

func TestEventManagerCommandsInitialization(t *testing.T) {
	configCopy := Config

	c := Configuration{
		EventManager: EventManagerConfig{
			EnabledCommands: []string{"ls"}, // not an absolute path
		},
	}
	err := Initialize(c, 0)
	assert.ErrorContains(t, err, "invalid command")

	var commands []string
	if runtime.GOOS == osWindows {
		commands = []string{"C:\\command"}
	} else {
		commands = []string{"/bin/ls"}
	}

	c.EventManager.EnabledCommands = commands
	err = Initialize(c, 0)
	assert.NoError(t, err)
	assert.Equal(t, commands, dataprovider.EnabledActionCommands)

	dataprovider.EnabledActionCommands = configCopy.EventManager.EnabledCommands
	Config = configCopy
}

func TestInitializationProxyErrors(t *testing.T) {
	configCopy := Config

	c := Configuration{
		ProxyProtocol: 1,
		ProxyAllowed:  []string{"1.1.1.1111"},
	}
	err := Initialize(c, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "invalid proxy allowed")
	}
	c.ProxyAllowed = nil
	c.ProxySkipped = []string{"invalid"}
	err = Initialize(c, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "invalid proxy skipped")
	}
	c.ProxyAllowed = []string{"1.1.1.1"}
	c.ProxySkipped = []string{"2.2.2.2", "10.8.0.0/24"}
	err = Initialize(c, 0)
	assert.NoError(t, err)
	assert.Len(t, Config.proxyAllowed, 1)
	assert.Len(t, Config.proxySkipped, 2)

	Config = configCopy
	assert.Equal(t, 0, Config.ProxyProtocol)
	assert.Len(t, Config.proxyAllowed, 0)
	assert.Len(t, Config.proxySkipped, 0)
}

func TestInitializationClosedProvider(t *testing.T) {
	configCopy := Config

	providerConf := dataprovider.GetProviderConfig()
	err := dataprovider.Close()
	assert.NoError(t, err)

	config := Configuration{
		AllowListStatus: 1,
	}
	err = Initialize(config, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "unable to initialize the allow list")
	}

	config.AllowListStatus = 0
	config.RateLimitersConfig = []RateLimiterConfig{
		{
			Average:   100,
			Period:    1000,
			Burst:     5,
			Type:      int(rateLimiterTypeGlobal),
			Protocols: rateLimiterProtocolValues,
		},
	}
	err = Initialize(config, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "unable to initialize ratelimiters list")
	}

	config.RateLimitersConfig = nil
	config.DefenderConfig = DefenderConfig{
		Enabled:          true,
		Driver:           DefenderDriverProvider,
		BanTime:          10,
		BanTimeIncrement: 50,
		Threshold:        10,
		ScoreInvalid:     2,
		ScoreValid:       1,
		ScoreNoAuth:      2,
		ObservationTime:  15,
		EntriesSoftLimit: 100,
		EntriesHardLimit: 150,
	}
	err = Initialize(config, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "defender initialization error")
	}
	config.DefenderConfig.Driver = DefenderDriverMemory
	err = Initialize(config, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "defender initialization error")
	}

	err = dataprovider.Initialize(providerConf, configDir, true)
	assert.NoError(t, err)

	Config = configCopy
}

func TestSSHConnections(t *testing.T) {
	conn1, conn2 := net.Pipe()
	now := time.Now()
	sshConn1 := NewSSHConnection("id1", conn1, &dataprovider.User{}, "", "")
	sshConn2 := NewSSHConnection("id2", conn2, &dataprovider.User{}, "", "")
	sshConn3 := NewSSHConnection("id3", conn2, &dataprovider.User{}, "", "")
	assert.Equal(t, "id1", sshConn1.GetID())
	assert.Equal(t, "id2", sshConn2.GetID())
	assert.Equal(t, "id3", sshConn3.GetID())
	sshConn1.UpdateLastActivity()
	assert.GreaterOrEqual(t, sshConn1.GetLastActivity().UnixNano(), now.UnixNano())
	Connections.AddSSHConnection(sshConn1)
	Connections.AddSSHConnection(sshConn2)
	Connections.AddSSHConnection(sshConn3)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 3)
	_, ok := Connections.sshMapping[sshConn1.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.sshMapping[sshConn1.GetID()])
	assert.Equal(t, 1, Connections.sshMapping[sshConn2.GetID()])
	assert.Equal(t, 2, Connections.sshMapping[sshConn3.GetID()])
	Connections.RUnlock()
	Connections.RemoveSSHConnection(sshConn1.id)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 2)
	assert.Equal(t, sshConn3.id, Connections.sshConnections[0].id)
	assert.Equal(t, sshConn2.id, Connections.sshConnections[1].id)
	_, ok = Connections.sshMapping[sshConn3.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.sshMapping[sshConn3.GetID()])
	assert.Equal(t, 1, Connections.sshMapping[sshConn2.GetID()])
	Connections.RUnlock()
	Connections.RemoveSSHConnection(sshConn1.id)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 2)
	assert.Equal(t, sshConn3.id, Connections.sshConnections[0].id)
	assert.Equal(t, sshConn2.id, Connections.sshConnections[1].id)
	_, ok = Connections.sshMapping[sshConn3.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.sshMapping[sshConn3.GetID()])
	assert.Equal(t, 1, Connections.sshMapping[sshConn2.GetID()])
	Connections.RUnlock()
	Connections.RemoveSSHConnection(sshConn2.id)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 1)
	assert.Equal(t, sshConn3.id, Connections.sshConnections[0].id)
	_, ok = Connections.sshMapping[sshConn3.GetID()]
	assert.True(t, ok)
	assert.Equal(t, 0, Connections.sshMapping[sshConn3.GetID()])
	Connections.RUnlock()
	Connections.RemoveSSHConnection(sshConn3.id)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 0)
	assert.Len(t, Connections.sshMapping, 0)
	Connections.RUnlock()
	assert.NoError(t, sshConn1.Close())
	assert.NoError(t, sshConn2.Close())
	assert.NoError(t, sshConn3.Close())
}

func TestDefenderIntegration(t *testing.T) {
	// by default defender is nil
	configCopy := Config

	wdPath, err := os.Getwd()
	require.NoError(t, err)
	pluginsConfig := []plugin.Config{
		{
			Type:     "ipfilter",
			Cmd:      filepath.Join(wdPath, "..", "..", "tests", "ipfilter", "ipfilter"),
			AutoMTLS: true,
		},
	}
	if runtime.GOOS == osWindows {
		pluginsConfig[0].Cmd += ".exe"
	}
	err = plugin.Initialize(pluginsConfig, "debug")
	require.NoError(t, err)

	ip := "127.1.1.1"

	assert.Nil(t, Reload())
	// 192.168.1.12 is banned from the ipfilter plugin
	assert.True(t, IsBanned("192.168.1.12", ProtocolFTP))

	AddDefenderEvent(ip, ProtocolFTP, HostEventNoLoginTried)
	assert.False(t, IsBanned(ip, ProtocolFTP))

	banTime, err := GetDefenderBanTime(ip)
	assert.NoError(t, err)
	assert.Nil(t, banTime)
	assert.False(t, DeleteDefenderHost(ip))
	score, err := GetDefenderScore(ip)
	assert.NoError(t, err)
	assert.Equal(t, 0, score)
	_, err = GetDefenderHost(ip)
	assert.Error(t, err)
	hosts, err := GetDefenderHosts()
	assert.NoError(t, err)
	assert.Nil(t, hosts)

	Config.DefenderConfig = DefenderConfig{
		Enabled:          true,
		Driver:           DefenderDriverProvider,
		BanTime:          10,
		BanTimeIncrement: 50,
		Threshold:        0,
		ScoreInvalid:     2,
		ScoreValid:       1,
		ScoreNoAuth:      2,
		ObservationTime:  15,
		EntriesSoftLimit: 100,
		EntriesHardLimit: 150,
		LoginDelay: LoginDelay{
			PasswordFailed: 200,
		},
	}
	err = Initialize(Config, 0)
	// ScoreInvalid cannot be greater than threshold
	assert.Error(t, err)
	Config.DefenderConfig.Driver = "unsupported"
	err = Initialize(Config, 0)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "unsupported defender driver")
	}
	Config.DefenderConfig.Driver = DefenderDriverMemory
	err = Initialize(Config, 0)
	// ScoreInvalid cannot be greater than threshold
	assert.Error(t, err)
	Config.DefenderConfig.Threshold = 3

	err = Initialize(Config, 0)
	assert.NoError(t, err)
	assert.Nil(t, Reload())

	AddDefenderEvent(ip, ProtocolSSH, HostEventNoLoginTried)
	assert.False(t, IsBanned(ip, ProtocolSSH))
	score, err = GetDefenderScore(ip)
	assert.NoError(t, err)
	assert.Equal(t, 2, score)
	entry, err := GetDefenderHost(ip)
	assert.NoError(t, err)
	asJSON, err := json.Marshal(&entry)
	assert.NoError(t, err)
	assert.Equal(t, `{"id":"3132372e312e312e31","ip":"127.1.1.1","score":2}`, string(asJSON), "entry %v", entry)
	assert.True(t, DeleteDefenderHost(ip))
	banTime, err = GetDefenderBanTime(ip)
	assert.NoError(t, err)
	assert.Nil(t, banTime)

	AddDefenderEvent(ip, ProtocolHTTP, HostEventLoginFailed)
	AddDefenderEvent(ip, ProtocolHTTP, HostEventNoLoginTried)
	assert.True(t, IsBanned(ip, ProtocolHTTP))
	score, err = GetDefenderScore(ip)
	assert.NoError(t, err)
	assert.Equal(t, 0, score)
	banTime, err = GetDefenderBanTime(ip)
	assert.NoError(t, err)
	assert.NotNil(t, banTime)
	hosts, err = GetDefenderHosts()
	assert.NoError(t, err)
	assert.Len(t, hosts, 1)
	entry, err = GetDefenderHost(ip)
	assert.NoError(t, err)
	assert.False(t, entry.BanTime.IsZero())
	assert.True(t, DeleteDefenderHost(ip))
	hosts, err = GetDefenderHosts()
	assert.NoError(t, err)
	assert.Len(t, hosts, 0)
	banTime, err = GetDefenderBanTime(ip)
	assert.NoError(t, err)
	assert.Nil(t, banTime)
	assert.False(t, DeleteDefenderHost(ip))

	startTime := time.Now()
	DelayLogin(nil)
	elapsed := time.Since(startTime)
	assert.Less(t, elapsed, time.Millisecond*50)

	startTime = time.Now()
	DelayLogin(ErrInternalFailure)
	elapsed = time.Since(startTime)
	assert.Greater(t, elapsed, time.Millisecond*150)

	Config = configCopy
}

func TestRateLimitersIntegration(t *testing.T) {
	configCopy := Config

	enabled, protocols := Config.GetRateLimitersStatus()
	assert.False(t, enabled)
	assert.Len(t, protocols, 0)

	entries := []dataprovider.IPListEntry{
		{
			IPOrNet: "172.16.24.7/32",
			Type:    dataprovider.IPListTypeRateLimiterSafeList,
			Mode:    dataprovider.ListModeAllow,
		},
		{
			IPOrNet: "172.16.0.0/16",
			Type:    dataprovider.IPListTypeRateLimiterSafeList,
			Mode:    dataprovider.ListModeAllow,
		},
	}

	for idx := range entries {
		e := entries[idx]
		err := dataprovider.AddIPListEntry(&e, "", "", "")
		assert.NoError(t, err)
	}

	Config.RateLimitersConfig = []RateLimiterConfig{
		{
			Average:   100,
			Period:    10,
			Burst:     5,
			Type:      int(rateLimiterTypeGlobal),
			Protocols: rateLimiterProtocolValues,
		},
		{
			Average:                1,
			Period:                 1000,
			Burst:                  1,
			Type:                   int(rateLimiterTypeSource),
			Protocols:              []string{ProtocolWebDAV, ProtocolWebDAV, ProtocolFTP},
			GenerateDefenderEvents: true,
			EntriesSoftLimit:       100,
			EntriesHardLimit:       150,
		},
	}
	err := Initialize(Config, 0)
	assert.Error(t, err)
	Config.RateLimitersConfig[0].Period = 1000

	err = Initialize(Config, 0)
	assert.NoError(t, err)
	assert.NotNil(t, Config.rateLimitersList)

	assert.Len(t, rateLimiters, 4)
	assert.Len(t, rateLimiters[ProtocolSSH], 1)
	assert.Len(t, rateLimiters[ProtocolFTP], 2)
	assert.Len(t, rateLimiters[ProtocolWebDAV], 2)
	assert.Len(t, rateLimiters[ProtocolHTTP], 1)

	enabled, protocols = Config.GetRateLimitersStatus()
	assert.True(t, enabled)
	assert.Len(t, protocols, 4)
	assert.Contains(t, protocols, ProtocolFTP)
	assert.Contains(t, protocols, ProtocolSSH)
	assert.Contains(t, protocols, ProtocolHTTP)
	assert.Contains(t, protocols, ProtocolWebDAV)

	source1 := "127.1.1.1"
	source2 := "127.1.1.2"
	source3 := "172.16.24.7" // in safelist

	_, err = LimitRate(ProtocolSSH, source1)
	assert.NoError(t, err)
	_, err = LimitRate(ProtocolFTP, source1)
	assert.NoError(t, err)
	// sleep to allow the add configured burst to the token.
	// This sleep is not enough to add the per-source burst
	time.Sleep(20 * time.Millisecond)
	_, err = LimitRate(ProtocolWebDAV, source2)
	assert.NoError(t, err)
	_, err = LimitRate(ProtocolFTP, source1)
	assert.Error(t, err)
	_, err = LimitRate(ProtocolWebDAV, source2)
	assert.Error(t, err)
	_, err = LimitRate(ProtocolSSH, source1)
	assert.NoError(t, err)
	_, err = LimitRate(ProtocolSSH, source2)
	assert.NoError(t, err)
	for range 10 {
		_, err = LimitRate(ProtocolWebDAV, source3)
		assert.NoError(t, err)
	}
	for _, e := range entries {
		err := dataprovider.DeleteIPListEntry(e.IPOrNet, e.Type, "", "", "")
		assert.NoError(t, err)
	}

	assert.Nil(t, configCopy.rateLimitersList)
	Config = configCopy
}

func TestUserMaxSessions(t *testing.T) {
	c := NewBaseConnection("id", ProtocolSFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			MaxSessions: 1,
		},
	})
	fakeConn := &fakeConnection{
		BaseConnection: c,
	}
	err := Connections.Add(fakeConn)
	assert.NoError(t, err)
	err = Connections.Add(fakeConn)
	assert.Error(t, err)
	err = Connections.Swap(fakeConn)
	assert.NoError(t, err)
	Connections.Remove(fakeConn.GetID())
	Connections.Lock()
	Connections.removeUserConnection(userTestUsername)
	Connections.Unlock()
	assert.Len(t, Connections.GetStats(""), 0)
}

func TestMaxConnections(t *testing.T) {
	oldValue := Config.MaxTotalConnections
	perHost := Config.MaxPerHostConnections

	Config.MaxPerHostConnections = 0

	ipAddr := "192.168.7.8"
	tConn := NewBaseConnection("id", ProtocolSFTP, "", ipAddr, dataprovider.User{})
	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolFTP))
	assert.NoError(t, Connections.IsNewTransferAllowed(tConn))

	Config.MaxTotalConnections = 1
	Config.MaxPerHostConnections = perHost

	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolHTTP))
	assert.NoError(t, Connections.IsNewTransferAllowed(tConn))
	isShuttingDown.Store(true)
	assert.ErrorIs(t, Connections.IsNewTransferAllowed(tConn), ErrShuttingDown)
	isShuttingDown.Store(false)

	c := NewBaseConnection("id", ProtocolSFTP, "", "", dataprovider.User{})
	fakeConn := &fakeConnection{
		BaseConnection: c,
	}
	err := Connections.Add(fakeConn)
	assert.NoError(t, err)
	assert.Len(t, Connections.GetStats(""), 1)
	assert.Error(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolSSH))
	Connections.transfers.add(userTestUsername)
	assert.Error(t, Connections.IsNewTransferAllowed(tConn))
	Connections.transfers.remove(userTestUsername)
	assert.Equal(t, int32(0), Connections.GetTotalTransfers())

	res := Connections.Close(fakeConn.GetID(), "")
	assert.True(t, res)
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 0 }, 300*time.Millisecond, 50*time.Millisecond)

	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolSSH))
	Connections.AddClientConnection(ipAddr)
	Connections.AddClientConnection(ipAddr)
	assert.Error(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolSSH))
	Connections.RemoveClientConnection(ipAddr)
	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolWebDAV))
	Connections.transfers.add(userTestUsername)
	assert.Error(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolSSH))
	Connections.transfers.remove(userTestUsername)
	Connections.RemoveClientConnection(ipAddr)

	Config.MaxTotalConnections = oldValue
}

func TestIsNewTransferAllowedPerHost(t *testing.T) {
	oldMaxTotal := Config.MaxTotalConnections
	oldMaxPerHost := Config.MaxPerHostConnections
	t.Cleanup(func() {
		Config.MaxTotalConnections = oldMaxTotal
		Config.MaxPerHostConnections = oldMaxPerHost
		isShuttingDown.Store(false)
	})

	newConn := func(connID, username, ipAddr string, maxSessions int) *BaseConnection {
		return NewBaseConnection(connID, ProtocolSFTP, "", ipAddr, dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username:    username,
				MaxSessions: maxSessions,
			},
		})
	}

	// all limits disabled: never denied, even with active transfers tracked
	Config.MaxTotalConnections = 0
	Config.MaxPerHostConnections = 0
	Connections.transfers.add("u-disabled")
	Connections.transfersPerIP.add("10.0.0.1")
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("c0", "u-disabled", "10.0.0.1", 0)))
	Connections.transfers.remove("u-disabled")
	Connections.transfersPerIP.remove("10.0.0.1")

	// per-IP cap: keyed by client IP, not username, consistent with MaxPerHostConnections
	Config.MaxPerHostConnections = 1
	ip1 := "192.0.2.10"
	ip2 := "192.0.2.11"
	Connections.transfersPerIP.add(ip1)
	// the per-username counter being saturated must NOT affect the per-IP decision
	Connections.transfers.add("other-user")
	assert.Error(t, Connections.IsNewTransferAllowed(newConn("ci", "user-a", ip1, 0)))
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("ci", "user-a", ip2, 0)))
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("ci", "user-a", "", 0)))
	Connections.transfers.remove("other-user")
	Connections.transfersPerIP.remove(ip1)
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("ci", "user-a", ip1, 0)))
	Config.MaxPerHostConnections = 0

	// per-user cap: keyed by username via User.MaxSessions, independent of the config
	// limits. With both config limits disabled the guard must NOT short-circuit when
	// maxSessions > 0: this closes the SFTP multiplexing hole (many concurrent
	// transfers on a single connection).
	Config.MaxTotalConnections = 0
	Config.MaxPerHostConnections = 0
	userM := "user-m"
	Connections.transfers.add(userM)
	Connections.transfers.add(userM)
	// same username, two active transfers, MaxSessions=2: a new transfer is denied
	assert.Error(t, Connections.IsNewTransferAllowed(newConn("cm", userM, "198.51.100.30", 2)))
	// a different user on the same IP is unaffected: the cap is per-username
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("cm", "user-n", "198.51.100.30", 2)))
	// the same user below its own limit is allowed
	Connections.transfers.remove(userM)
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("cm", userM, "198.51.100.30", 2)))
	// MaxSessions=0 disables the per-user cap even with transfers tracked
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("cm", userM, "198.51.100.30", 0)))
	// an empty username is never subject to the per-user cap
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("cm", "", "198.51.100.30", 2)))
	Connections.transfers.remove(userM)
	assert.Equal(t, int32(0), Connections.GetTotalTransfers())

	// global cap: active transfers count toward MaxTotalConnections
	Config.MaxTotalConnections = 1
	Connections.transfers.add("user-a")
	assert.Error(t, Connections.IsNewTransferAllowed(newConn("cg", "user-a", "203.0.113.5", 0)))
	Connections.transfers.remove("user-a")
	assert.NoError(t, Connections.IsNewTransferAllowed(newConn("cg", "user-a", "203.0.113.5", 0)))
	assert.Equal(t, int32(0), Connections.GetTotalTransfers())
	Config.MaxTotalConnections = 0

	// shutdown takes precedence
	isShuttingDown.Store(true)
	assert.ErrorIs(t, Connections.IsNewTransferAllowed(newConn("cs", "user-a", "198.51.100.7", 0)), ErrShuttingDown)
	isShuttingDown.Store(false)

	// Add() enforces only the session count, not active transfers
	userC := "user-c"
	Connections.transfers.add(userC)
	conn1 := &fakeConnection{BaseConnection: newConn("uc1", userC, "198.51.100.20", 1)}
	assert.NoError(t, Connections.Add(conn1))
	conn2 := &fakeConnection{BaseConnection: newConn("uc2", userC, "198.51.100.20", 1)}
	err := Connections.Add(conn2)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "too many open sessions")
	}
	Connections.Remove(conn1.GetID())
	Connections.transfers.remove(userC)
	assert.Equal(t, int32(0), Connections.GetTotalTransfers())
}

func TestConnectionRoles(t *testing.T) {
	username := "testUsername"
	role1 := "testRole1"
	role2 := "testRole2"
	c := NewBaseConnection("id", ProtocolSFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Role:     role1,
		},
	})
	fakeConn := &fakeConnection{
		BaseConnection: c,
	}
	err := Connections.Add(fakeConn)
	assert.NoError(t, err)
	assert.Len(t, Connections.GetStats(""), 1)
	assert.Len(t, Connections.GetStats(role1), 1)
	assert.Len(t, Connections.GetStats(role2), 0)

	res := Connections.Close(fakeConn.GetID(), role2)
	assert.False(t, res)
	assert.Len(t, Connections.GetStats(""), 1)
	res = Connections.Close(fakeConn.GetID(), role1)
	assert.True(t, res)
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 0 }, 300*time.Millisecond, 50*time.Millisecond)
}

func TestMaxConnectionPerHost(t *testing.T) {
	defender, err := newInMemoryDefender(&DefenderConfig{
		Enabled:            true,
		Driver:             DefenderDriverMemory,
		BanTime:            30,
		BanTimeIncrement:   50,
		Threshold:          15,
		ScoreInvalid:       2,
		ScoreValid:         1,
		ScoreLimitExceeded: 3,
		ObservationTime:    30,
		EntriesSoftLimit:   100,
		EntriesHardLimit:   150,
	})
	require.NoError(t, err)

	oldMaxPerHostConn := Config.MaxPerHostConnections
	oldDefender := Config.defender

	Config.MaxPerHostConnections = 2
	Config.defender = defender

	ipAddr := "192.168.9.9"
	Connections.AddClientConnection(ipAddr)
	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolSSH))

	Connections.AddClientConnection(ipAddr)
	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolWebDAV))

	Connections.AddClientConnection(ipAddr)
	assert.Error(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolFTP))
	assert.Equal(t, int32(3), Connections.GetClientConnections())
	// Add the IP to the defender safe list
	entry := dataprovider.IPListEntry{
		IPOrNet: ipAddr,
		Type:    dataprovider.IPListTypeDefender,
		Mode:    dataprovider.ListModeAllow,
	}
	err = dataprovider.AddIPListEntry(&entry, "", "", "")
	assert.NoError(t, err)

	Connections.AddClientConnection(ipAddr)
	assert.NoError(t, Connections.IsNewConnectionAllowed(ipAddr, ProtocolSSH))

	err = dataprovider.DeleteIPListEntry(entry.IPOrNet, dataprovider.IPListTypeDefender, "", "", "")
	assert.NoError(t, err)

	Connections.RemoveClientConnection(ipAddr)
	Connections.RemoveClientConnection(ipAddr)
	Connections.RemoveClientConnection(ipAddr)
	Connections.RemoveClientConnection(ipAddr)

	assert.Equal(t, int32(0), Connections.GetClientConnections())

	Config.MaxPerHostConnections = oldMaxPerHostConn
	Config.defender = oldDefender
}

func TestIdleChannelsCloseTimeout(t *testing.T) {
	configCopy := Config
	Config.IdleTimeout = 1
	Config.idleTimeoutAsDuration = time.Minute
	timeoutCopy := idleChannelsCloseTimeout
	idleChannelsCloseTimeout = 200 * time.Millisecond
	defer func() {
		Config = configCopy
		idleChannelsCloseTimeout = timeoutCopy
	}()

	user := dataprovider.User{BaseUser: sdk.BaseUser{Username: "stalled_user", Status: 1}}
	// the idle channels of these SSH connections close only after the
	// transport is closed, as when the client stops reading
	var stalled []*atomic.Bool
	for i := range 20 {
		id := fmt.Sprintf("sshstalled%d", i)
		transportClosed := make(chan struct{})
		isClosed := &atomic.Bool{}
		stalled = append(stalled, isClosed)
		Connections.AddSSHConnection(NewSSHConnection(id, closerFunc(func() error {
			if isClosed.CompareAndSwap(false, true) {
				Connections.RemoveSSHConnection(id)
				close(transportClosed)
			}
			return nil
		}), &dataprovider.User{}, "", ""))
		idle := &blockingDisconnectConn{
			fakeConnection:  &fakeConnection{BaseConnection: NewBaseConnection(id+"_1", ProtocolSFTP, "", "", user)},
			transportClosed: transportClosed,
		}
		idle.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
		require.NoError(t, Connections.Add(idle))
		active := &fakeConnection{BaseConnection: NewBaseConnection(id+"_2", ProtocolSFTP, "", "", user)}
		require.NoError(t, Connections.Add(active))
	}
	// the idle channel of this SSH connection closes at once
	pipeConn, _ := net.Pipe()
	sshNetConn := &customNetConn{Conn: pipeConn, id: "sshreading"}
	Connections.AddSSHConnection(NewSSHConnection(sshNetConn.id, sshNetConn, &dataprovider.User{}, "", ""))
	idle := &fakeConnection{BaseConnection: NewBaseConnection("sshreading_1", ProtocolSFTP, "", "", user)}
	idle.lastActivity.Store(time.Now().Add(-time.Hour).UnixNano())
	require.NoError(t, Connections.Add(idle))
	active := &fakeConnection{BaseConnection: NewBaseConnection("sshreading_2", ProtocolSFTP, "", "", user)}
	require.NoError(t, Connections.Add(active))

	start := time.Now()
	Connections.checkIdles()
	assert.Less(t, time.Since(start), time.Second)
	for _, isClosed := range stalled {
		assert.True(t, isClosed.Load())
	}
	assert.False(t, sshNetConn.isClosed)
	// the pending channel closes end once their SSH connection is closed
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 21 }, time.Second, 50*time.Millisecond)
	stats := Connections.GetStats("")
	for _, stat := range stats {
		assert.True(t, strings.HasSuffix(stat.ConnectionID, "_2"), stat.ConnectionID)
	}

	for _, stat := range stats {
		Connections.Remove(stat.ConnectionID)
	}
	require.NoError(t, sshNetConn.Close())
}

func TestCheckAccountsAccessTime(t *testing.T) {
	u := &dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    "acc_access_time",
			Password:    "pwd",
			HomeDir:     filepath.Join(os.TempDir(), "acc_access_time"),
			Status:      1,
			Permissions: map[string][]string{"/": {dataprovider.PermAny}},
		},
	}
	require.NoError(t, dataprovider.AddUser(u, "", "", ""))
	user, err := dataprovider.UserExists(u.Username, "")
	require.NoError(t, err)
	allowed := &fakeConnection{BaseConnection: NewBaseConnection("acc_time_1", ProtocolFTP, "", "", user)}
	require.NoError(t, Connections.Add(allowed))
	// the account validity is the stored one: the expiration was extended
	expiredUser := user
	expiredUser.ExpirationDate = util.GetTimeAsMsSinceEpoch(time.Now().Add(-1 * time.Hour))
	extended := &fakeConnection{BaseConnection: NewBaseConnection("acc_time_2", ProtocolFTP, "", "", expiredUser)}
	require.NoError(t, Connections.Add(extended))
	// the login conditions are the ones loaded with the connection
	now := time.Now().UTC()
	if dataprovider.UseLocalTime() {
		now = time.Now().Local()
	}
	user.Filters.AccessTime = []sdk.TimePeriod{
		{
			DayOfWeek: (int(now.Weekday()) + 1) % 7,
			From:      "00:00",
			To:        "23:59",
		},
	}
	pipeConn, _ := net.Pipe()
	sshNetConn := &customNetConn{Conn: pipeConn, id: "accsshtime"}
	Connections.AddSSHConnection(NewSSHConnection(sshNetConn.id, sshNetConn, &dataprovider.User{}, "", ""))
	notAllowed := &fakeConnection{BaseConnection: NewBaseConnection("accsshtime_1", ProtocolSFTP, "", "", user)}
	require.NoError(t, Connections.Add(notAllowed))

	Connections.checkAccounts()
	stats := Connections.GetStats("")
	require.Len(t, stats, 2)
	assert.ElementsMatch(t, []string{allowed.GetID(), extended.GetID()},
		[]string{stats[0].ConnectionID, stats[1].ConnectionID})
	assert.True(t, sshNetConn.isClosed)

	Connections.Remove(allowed.GetID())
	Connections.Remove(extended.GetID())
	require.NoError(t, dataprovider.DeleteUser(u.Username, "", "", ""))
}

func TestIdleConnections(t *testing.T) {
	configCopy := Config

	Config.IdleTimeout = 1
	err := Initialize(Config, 0)
	assert.NoError(t, err)

	conn1, conn2 := net.Pipe()
	customConn1 := &customNetConn{
		Conn: conn1,
		id:   "id1",
	}
	customConn2 := &customNetConn{
		Conn: conn2,
		id:   "id2",
	}
	sshConn1 := NewSSHConnection(customConn1.id, customConn1, &dataprovider.User{}, "", "")
	sshConn2 := NewSSHConnection(customConn2.id, customConn2, &dataprovider.User{}, "", "")

	username := "test_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			Status:   1,
		},
	}
	c := NewBaseConnection(sshConn1.id+"_1", ProtocolSFTP, "", "", user)
	c.lastActivity.Store(time.Now().Add(-24 * time.Hour).UnixNano())
	fakeConn := &fakeConnection{
		BaseConnection: c,
	}
	// both ssh connections are expired but they should get removed only
	// if there is no associated connection
	sshConn1.lastActivity.Store(c.lastActivity.Load())
	sshConn2.lastActivity.Store(c.lastActivity.Load())
	Connections.AddSSHConnection(sshConn1)
	err = Connections.Add(fakeConn)
	assert.NoError(t, err)
	assert.Equal(t, Connections.GetActiveSessions(username), 1)
	c = NewBaseConnection(sshConn2.id+"_1", ProtocolSSH, "", "", user)
	fakeConn = &fakeConnection{
		BaseConnection: c,
	}
	Connections.AddSSHConnection(sshConn2)
	err = Connections.Add(fakeConn)
	assert.NoError(t, err)
	assert.Equal(t, Connections.GetActiveSessions(username), 2)

	cFTP := NewBaseConnection("id2", ProtocolFTP, "", "", dataprovider.User{})
	cFTP.lastActivity.Store(time.Now().UnixNano())
	fakeConn = &fakeConnection{
		BaseConnection: cFTP,
	}
	err = Connections.Add(fakeConn)
	assert.NoError(t, err)
	assert.Equal(t, 2, Connections.GetActiveSessions(username))
	assert.Len(t, Connections.GetStats(""), 3)
	Connections.RLock()
	assert.Len(t, Connections.sshConnections, 2)
	Connections.RUnlock()

	startPeriodicChecks(100*time.Millisecond, 0)
	assert.Eventually(t, func() bool { return Connections.GetActiveSessions(username) == 1 }, 2*time.Second, 200*time.Millisecond)
	assert.Eventually(t, func() bool {
		Connections.RLock()
		defer Connections.RUnlock()
		return len(Connections.sshConnections) == 1
	}, 1*time.Second, 200*time.Millisecond)
	stopEventScheduler()
	assert.Len(t, Connections.GetStats(""), 2)
	c.lastActivity.Store(time.Now().Add(-24 * time.Hour).UnixNano())
	cFTP.lastActivity.Store(time.Now().Add(-24 * time.Hour).UnixNano())
	sshConn2.lastActivity.Store(c.lastActivity.Load())
	startPeriodicChecks(100*time.Millisecond, 1)
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 0 }, 2*time.Second, 200*time.Millisecond)
	assert.Eventually(t, func() bool {
		Connections.RLock()
		defer Connections.RUnlock()
		return len(Connections.sshConnections) == 0
	}, 1*time.Second, 200*time.Millisecond)
	assert.Equal(t, int32(0), Connections.GetClientConnections())
	stopEventScheduler()
	assert.True(t, customConn1.isClosed)
	assert.True(t, customConn2.isClosed)

	Config = configCopy
}

func TestCloseConnection(t *testing.T) {
	c := NewBaseConnection("id", ProtocolSFTP, "", "", dataprovider.User{})
	fakeConn := &fakeConnection{
		BaseConnection: c,
	}
	assert.NoError(t, Connections.IsNewConnectionAllowed("127.0.0.1", ProtocolHTTP))
	err := Connections.Add(fakeConn)
	assert.NoError(t, err)
	assert.Len(t, Connections.GetStats(""), 1)
	res := Connections.Close(fakeConn.GetID(), "")
	assert.True(t, res)
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 0 }, 300*time.Millisecond, 50*time.Millisecond)
	res = Connections.Close(fakeConn.GetID(), "")
	assert.False(t, res)
	Connections.Remove(fakeConn.GetID())
}

func TestSwapConnection(t *testing.T) {
	c := NewBaseConnection("id", ProtocolFTP, "", "", dataprovider.User{})
	fakeConn := &fakeConnection{
		BaseConnection: c,
	}
	err := Connections.Add(fakeConn)
	assert.NoError(t, err)
	if assert.Len(t, Connections.GetStats(""), 1) {
		assert.Equal(t, "", Connections.GetStats("")[0].Username)
	}
	c = NewBaseConnection("id", ProtocolFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username:    userTestUsername,
			MaxSessions: 1,
		},
	})
	fakeConn = &fakeConnection{
		BaseConnection: c,
	}
	c1 := NewBaseConnection("id1", ProtocolFTP, "", "", dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: userTestUsername,
		},
	})
	fakeConn1 := &fakeConnection{
		BaseConnection: c1,
	}
	err = Connections.Add(fakeConn1)
	assert.NoError(t, err)
	err = Connections.Swap(fakeConn)
	assert.Error(t, err)
	Connections.Remove(fakeConn1.ID)
	err = Connections.Swap(fakeConn)
	assert.NoError(t, err)
	if assert.Len(t, Connections.GetStats(""), 1) {
		assert.Equal(t, userTestUsername, Connections.GetStats("")[0].Username)
	}
	res := Connections.Close(fakeConn.GetID(), "")
	assert.True(t, res)
	assert.Eventually(t, func() bool { return len(Connections.GetStats("")) == 0 }, 300*time.Millisecond, 50*time.Millisecond)
	err = Connections.Swap(fakeConn)
	assert.Error(t, err)
}

func TestAtomicUpload(t *testing.T) {
	configCopy := Config

	Config.UploadMode = UploadModeStandard
	assert.False(t, Config.IsAtomicUploadEnabled())
	Config.UploadMode = UploadModeAtomic
	assert.True(t, Config.IsAtomicUploadEnabled())
	Config.UploadMode = UploadModeAtomicWithResume
	assert.True(t, Config.IsAtomicUploadEnabled())

	Config = configCopy
}

func TestConnectionStatus(t *testing.T) {
	username := "test_user"
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
		},
	}
	fs := vfs.NewOsFs("", os.TempDir(), "", nil)
	c1 := NewBaseConnection("id1", ProtocolSFTP, "", "", user)
	fakeConn1 := &fakeConnection{
		BaseConnection: c1,
	}
	t1 := NewBaseTransfer(nil, c1, nil, "/p1", "/p1", "/r1", TransferUpload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	t1.BytesReceived.Store(123)
	t2 := NewBaseTransfer(nil, c1, nil, "/p2", "/p2", "/r2", TransferDownload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	t2.BytesSent.Store(456)
	c2 := NewBaseConnection("id2", ProtocolSSH, "", "", user)
	fakeConn2 := &fakeConnection{
		BaseConnection: c2,
		command:        "md5sum",
	}
	c3 := NewBaseConnection("id3", ProtocolWebDAV, "", "", user)
	fakeConn3 := &fakeConnection{
		BaseConnection: c3,
		command:        "PROPFIND",
	}
	t3 := NewBaseTransfer(nil, c3, nil, "/p2", "/p2", "/r2", TransferDownload, 0, 0, 0, 0, true, fs, dataprovider.TransferQuota{})
	err := Connections.Add(fakeConn1)
	assert.NoError(t, err)
	err = Connections.Add(fakeConn2)
	assert.NoError(t, err)
	err = Connections.Add(fakeConn3)
	assert.NoError(t, err)

	stats := Connections.GetStats("")
	assert.Len(t, stats, 3)
	for _, stat := range stats {
		assert.Equal(t, stat.Username, username)
		switch stat.ConnectionID {
		case "SFTP_id1":
			assert.Len(t, stat.Transfers, 2)
		case "DAV_id3":
			assert.Len(t, stat.Transfers, 1)
		}
	}

	err = t1.Close()
	assert.NoError(t, err)
	err = t2.Close()
	assert.NoError(t, err)

	err = fakeConn3.SignalTransfersAbort()
	assert.NoError(t, err)
	assert.True(t, t3.abortTransfer.Load())
	err = t3.Close()
	assert.NoError(t, err)
	err = fakeConn3.SignalTransfersAbort()
	assert.Error(t, err)

	Connections.Remove(fakeConn1.GetID())
	stats = Connections.GetStats("")
	assert.Len(t, stats, 2)
	assert.Equal(t, fakeConn3.GetID(), stats[0].ConnectionID)
	assert.Equal(t, fakeConn2.GetID(), stats[1].ConnectionID)
	Connections.Remove(fakeConn2.GetID())
	stats = Connections.GetStats("")
	assert.Len(t, stats, 1)
	assert.Equal(t, fakeConn3.GetID(), stats[0].ConnectionID)
	Connections.Remove(fakeConn3.GetID())
	stats = Connections.GetStats("")
	assert.Len(t, stats, 0)
}

func TestQuotaScans(t *testing.T) {
	username := "username"
	assert.True(t, QuotaScans.AddUserQuotaScan(username, ""))
	assert.False(t, QuotaScans.AddUserQuotaScan(username, ""))
	usersScans := QuotaScans.GetUsersQuotaScans("")
	if assert.Len(t, usersScans, 1) {
		assert.Equal(t, usersScans[0].Username, username)
		assert.Equal(t, QuotaScans.UserScans[0].StartTime, usersScans[0].StartTime)
		QuotaScans.UserScans[0].StartTime = 0
		assert.NotEqual(t, QuotaScans.UserScans[0].StartTime, usersScans[0].StartTime)
	}

	assert.True(t, QuotaScans.RemoveUserQuotaScan(username))
	assert.False(t, QuotaScans.RemoveUserQuotaScan(username))
	assert.Len(t, QuotaScans.GetUsersQuotaScans(""), 0)
	assert.Len(t, usersScans, 1)

	folderName := "folder"
	assert.True(t, QuotaScans.AddVFolderQuotaScan(folderName))
	assert.False(t, QuotaScans.AddVFolderQuotaScan(folderName))
	if assert.Len(t, QuotaScans.GetVFoldersQuotaScans(), 1) {
		assert.Equal(t, QuotaScans.GetVFoldersQuotaScans()[0].Name, folderName)
	}

	assert.True(t, QuotaScans.RemoveVFolderQuotaScan(folderName))
	assert.False(t, QuotaScans.RemoveVFolderQuotaScan(folderName))
	assert.Len(t, QuotaScans.GetVFoldersQuotaScans(), 0)
}

func TestQuotaScansRole(t *testing.T) {
	username := "u"
	role1 := "r1"
	role2 := "r2"
	assert.True(t, QuotaScans.AddUserQuotaScan(username, role1))
	assert.False(t, QuotaScans.AddUserQuotaScan(username, ""))
	usersScans := QuotaScans.GetUsersQuotaScans("")
	assert.Len(t, usersScans, 1)
	assert.Empty(t, usersScans[0].Role)
	usersScans = QuotaScans.GetUsersQuotaScans(role1)
	assert.Len(t, usersScans, 1)
	usersScans = QuotaScans.GetUsersQuotaScans(role2)
	assert.Len(t, usersScans, 0)
	assert.True(t, QuotaScans.RemoveUserQuotaScan(username))
	assert.False(t, QuotaScans.RemoveUserQuotaScan(username))
	assert.Len(t, QuotaScans.GetUsersQuotaScans(""), 0)
}

func TestProxyPolicy(t *testing.T) {
	addr := net.TCPAddr{}
	downstream := net.TCPAddr{IP: net.ParseIP("1.1.1.1")}
	p := getProxyPolicy(nil, nil, proxyproto.IGNORE)
	policy, err := p(proxyproto.ConnPolicyOptions{
		Upstream:   &addr,
		Downstream: &downstream,
	})
	assert.ErrorIs(t, err, proxyproto.ErrInvalidUpstream)
	assert.Equal(t, proxyproto.REJECT, policy)
	ip1 := net.ParseIP("10.8.1.1")
	ip2 := net.ParseIP("10.8.1.2")
	ip3 := net.ParseIP("10.8.1.3")
	allowed, err := util.ParseAllowedIPAndRanges([]string{ip1.String()})
	assert.NoError(t, err)
	skipped, err := util.ParseAllowedIPAndRanges([]string{ip2.String(), ip3.String()})
	assert.NoError(t, err)
	p = getProxyPolicy(allowed, skipped, proxyproto.IGNORE)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: ip1},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.USE, policy)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: ip2},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.SKIP, policy)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: ip3},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.SKIP, policy)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: net.ParseIP("10.8.1.4")},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.IGNORE, policy)
	p = getProxyPolicy(allowed, skipped, proxyproto.REQUIRE)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: ip1},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.REQUIRE, policy)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: ip2},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.SKIP, policy)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: ip3},
		Downstream: &downstream,
	})
	assert.NoError(t, err)
	assert.Equal(t, proxyproto.SKIP, policy)
	policy, err = p(proxyproto.ConnPolicyOptions{
		Upstream:   &net.TCPAddr{IP: net.ParseIP("10.8.1.5")},
		Downstream: &downstream,
	})
	assert.ErrorIs(t, err, proxyproto.ErrInvalidUpstream)
	assert.Equal(t, proxyproto.REJECT, policy)
}

func TestGetIPFromRemoteAddress(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"192.168.1.10:54321", "192.168.1.10"},
		{"192.168.1.10", "192.168.1.10"},
		{"[2001:db8::1]:2022", "2001:db8::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[fe80::1%eth0]:2022", "fe80::1"},
		{"fe80::1%eth0", "fe80::1"},
		{"[fe80::1%a]b]:2022", "fe80::1"},
		{"[fe80::1%a]b]", "fe80::1"},
		{"[::ffff:1.2.3.4]:80", "::ffff:1.2.3.4"},
		{"@", "@"},
		{"", ""},
		{"[2001:db8::1", "[2001:db8::1"},
		{"[2001:db8::1]x", "[2001:db8::1]x"},
	} {
		assert.Equal(t, tc.want, util.GetIPFromRemoteAddress(tc.in), tc.in)
	}
	ip, err := util.GetIPFromNetAddr(&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 2022, Zone: "eth0"})
	assert.NoError(t, err)
	assert.True(t, ip.Equal(net.ParseIP("fe80::1")))
	_, err = util.GetIPFromNetAddr(&net.UnixAddr{Name: "@", Net: "unix"})
	assert.Error(t, err)
	_, err = util.GetIPFromNetAddr(nil)
	assert.Error(t, err)
}

func TestProxyProtocolVersion(t *testing.T) {
	c := Configuration{
		ProxyProtocol: 0,
	}
	_, err := c.GetProxyListener(nil)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "proxy protocol not configured")
	}
	c.ProxyProtocol = 1
	listener, err := c.GetProxyListener(nil)
	assert.NoError(t, err)
	proxyListener, ok := listener.(*proxyproto.Listener)
	require.True(t, ok)
	assert.NotNil(t, proxyListener.ConnPolicy)

	c.ProxyProtocol = 2
	listener, err = c.GetProxyListener(nil)
	assert.NoError(t, err)
	proxyListener, ok = listener.(*proxyproto.Listener)
	require.True(t, ok)
	assert.NotNil(t, proxyListener.ConnPolicy)
}

func TestStartupHook(t *testing.T) {
	Config.StartupHook = ""

	assert.NoError(t, Config.ExecuteStartupHook())

	Config.StartupHook = "http://foo\x7f.com/startup"
	assert.Error(t, Config.ExecuteStartupHook())

	Config.StartupHook = "http://invalid:5678/"
	assert.Error(t, Config.ExecuteStartupHook())

	Config.StartupHook = fmt.Sprintf("http://%v", httpAddr)
	assert.NoError(t, Config.ExecuteStartupHook())

	Config.StartupHook = "invalidhook"
	assert.Error(t, Config.ExecuteStartupHook())

	if runtime.GOOS != osWindows {
		hookCmd, err := exec.LookPath("true")
		assert.NoError(t, err)
		Config.StartupHook = hookCmd
		assert.NoError(t, Config.ExecuteStartupHook())
	}

	Config.StartupHook = ""
}

func TestPostDisconnectHook(t *testing.T) {
	Config.PostDisconnectHook = "http://127.0.0.1/"

	remoteAddr := "127.0.0.1:80"
	Config.checkPostDisconnectHook(remoteAddr, ProtocolHTTP, "", "", time.Now())
	Config.checkPostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())

	Config.PostDisconnectHook = "http://bar\x7f.com/"
	Config.executePostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())

	Config.PostDisconnectHook = fmt.Sprintf("http://%v", httpAddr)
	Config.executePostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())

	Config.PostDisconnectHook = "relativePath"
	Config.executePostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())

	if runtime.GOOS == osWindows {
		Config.PostDisconnectHook = "C:\\a\\bad\\command"
		Config.executePostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())
	} else {
		Config.PostDisconnectHook = "/invalid/path"
		Config.executePostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())

		hookCmd, err := exec.LookPath("true")
		assert.NoError(t, err)
		Config.PostDisconnectHook = hookCmd
		Config.executePostDisconnectHook(remoteAddr, ProtocolSFTP, "", "", time.Now())
	}
	Config.PostDisconnectHook = ""
}

func TestPostConnectHook(t *testing.T) {
	Config.PostConnectHook = ""

	ipAddr := "127.0.0.1"

	assert.NoError(t, Config.ExecutePostConnectHook(ipAddr, ProtocolFTP))

	Config.PostConnectHook = "http://foo\x7f.com/"
	assert.Error(t, Config.ExecutePostConnectHook(ipAddr, ProtocolSFTP))

	Config.PostConnectHook = "http://invalid:1234/"
	assert.Error(t, Config.ExecutePostConnectHook(ipAddr, ProtocolSFTP))

	Config.PostConnectHook = fmt.Sprintf("http://%v/404", httpAddr)
	assert.Error(t, Config.ExecutePostConnectHook(ipAddr, ProtocolFTP))

	Config.PostConnectHook = fmt.Sprintf("http://%v", httpAddr)
	assert.NoError(t, Config.ExecutePostConnectHook(ipAddr, ProtocolFTP))

	Config.PostConnectHook = "invalid"
	assert.Error(t, Config.ExecutePostConnectHook(ipAddr, ProtocolFTP))

	if runtime.GOOS == osWindows {
		Config.PostConnectHook = "C:\\bad\\command"
		assert.Error(t, Config.ExecutePostConnectHook(ipAddr, ProtocolSFTP))
	} else {
		Config.PostConnectHook = "/invalid/path"
		assert.Error(t, Config.ExecutePostConnectHook(ipAddr, ProtocolSFTP))

		hookCmd, err := exec.LookPath("true")
		assert.NoError(t, err)
		Config.PostConnectHook = hookCmd
		assert.NoError(t, Config.ExecutePostConnectHook(ipAddr, ProtocolSFTP))
	}

	Config.PostConnectHook = ""
}

func TestOpenNonRegularFile(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("this test is not available on Windows")
	}
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "fifo")
	require.NoError(t, exec.Command("mkfifo", fifoPath).Run())
	// a writer keeps the FIFO open without writing, so reading would block
	r, err := os.OpenFile(fifoPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	w, err := os.OpenFile(fifoPath, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	require.NoError(t, err)
	defer w.Close()
	require.NoError(t, r.Close())
	testFile := filepath.Join(dir, "file.txt")
	require.NoError(t, os.WriteFile(testFile, []byte("some text"), 0644))

	osFs := vfs.NewOsFs("id", dir, "", nil)
	cryptFs, err := vfs.NewCryptFs("id", dir, "", vfs.CryptFsConfig{Passphrase: kms.NewPlainSecret("secret")})
	require.NoError(t, err)
	for _, fs := range []vfs.Fs{osFs, cryptFs} {
		for _, name := range []string{fifoPath, dir} {
			_, _, _, err = fs.Open(name, 0)
			assert.True(t, fs.IsNotSupported(err), "%s open %q: %v", fs.Name(), name, err)
			_, err = fs.GetMimeType(name)
			assert.True(t, fs.IsNotSupported(err), "%s mime type %q: %v", fs.Name(), name, err)
		}
	}
	f, _, _, err := osFs.Open(testFile, 0)
	if assert.NoError(t, err) {
		assert.NoError(t, f.Close())
	}
	mimeType, err := osFs.GetMimeType(testFile)
	assert.NoError(t, err)
	assert.Equal(t, "text/plain; charset=utf-8", mimeType)
	assert.NoError(t, osFs.Close())
	assert.NoError(t, cryptFs.Close())
}

func TestCryptoConvertFileInfo(t *testing.T) {
	name := "name"
	fs, err := vfs.NewCryptFs("connID1", os.TempDir(), "", vfs.CryptFsConfig{
		Passphrase: kms.NewPlainSecret("secret"),
	})
	require.NoError(t, err)
	cryptFs := fs.(*vfs.CryptFs)
	info := vfs.NewFileInfo(name, true, 48, time.Now(), false)
	assert.Equal(t, info, cryptFs.ConvertFileInfo(info))
	info = vfs.NewFileInfo(name, false, 48, time.Now(), false)
	assert.NotEqual(t, info.Size(), cryptFs.ConvertFileInfo(info).Size())
	info = vfs.NewFileInfo(name, false, 33, time.Now(), false)
	assert.Equal(t, int64(0), cryptFs.ConvertFileInfo(info).Size())
	info = vfs.NewFileInfo(name, false, 1, time.Now(), false)
	assert.Equal(t, int64(0), cryptFs.ConvertFileInfo(info).Size())
}

func TestFolderCopy(t *testing.T) {
	folder := vfs.BaseVirtualFolder{
		ID:              1,
		Name:            "name",
		MappedPath:      filepath.Clean(os.TempDir()),
		UsedQuotaSize:   4096,
		UsedQuotaFiles:  2,
		LastQuotaUpdate: util.GetTimeAsMsSinceEpoch(time.Now()),
		Users:           []string{"user1", "user2"},
	}
	folderCopy := folder.GetACopy()
	folder.ID = 2
	folder.Users = []string{"user3"}
	require.Len(t, folderCopy.Users, 2)
	require.True(t, slices.Contains(folderCopy.Users, "user1"))
	require.True(t, slices.Contains(folderCopy.Users, "user2"))
	require.Equal(t, int64(1), folderCopy.ID)
	require.Equal(t, folder.Name, folderCopy.Name)
	require.Equal(t, folder.MappedPath, folderCopy.MappedPath)
	require.Equal(t, folder.UsedQuotaSize, folderCopy.UsedQuotaSize)
	require.Equal(t, folder.UsedQuotaFiles, folderCopy.UsedQuotaFiles)
	require.Equal(t, folder.LastQuotaUpdate, folderCopy.LastQuotaUpdate)

	folder.FsConfig = vfs.Filesystem{
		CryptConfig: vfs.CryptFsConfig{
			Passphrase: kms.NewPlainSecret("crypto secret"),
		},
	}
	folderCopy = folder.GetACopy()
	folder.FsConfig.CryptConfig.Passphrase = kms.NewEmptySecret()
	require.Len(t, folderCopy.Users, 1)
	require.True(t, slices.Contains(folderCopy.Users, "user3"))
	require.Equal(t, int64(2), folderCopy.ID)
	require.Equal(t, folder.Name, folderCopy.Name)
	require.Equal(t, folder.MappedPath, folderCopy.MappedPath)
	require.Equal(t, folder.UsedQuotaSize, folderCopy.UsedQuotaSize)
	require.Equal(t, folder.UsedQuotaFiles, folderCopy.UsedQuotaFiles)
	require.Equal(t, folder.LastQuotaUpdate, folderCopy.LastQuotaUpdate)
	require.Equal(t, "crypto secret", folderCopy.FsConfig.CryptConfig.Passphrase.GetPayload())
}

func TestCachedFs(t *testing.T) {
	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			HomeDir: filepath.Clean(os.TempDir()),
		},
	}
	conn := NewBaseConnection("id", ProtocolSFTP, "", "", user)
	// changing the user should not affect the connection
	user.HomeDir = filepath.Join(os.TempDir(), "temp")
	err := os.Mkdir(user.HomeDir, os.ModePerm)
	assert.NoError(t, err)
	fs, err := user.GetFilesystem("")
	assert.NoError(t, err)
	p, err := fs.ResolvePath("/")
	assert.NoError(t, err)
	assert.Equal(t, user.GetHomeDir(), p)

	_, p, err = conn.GetFsAndResolvedPath("/")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Clean(os.TempDir()), p)
	// the filesystem is cached changing the provider will not affect the connection
	conn.User.FsConfig.Provider = sdk.S3FilesystemProvider
	_, p, err = conn.GetFsAndResolvedPath("/")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Clean(os.TempDir()), p)
	// close the filesystems before removing the home dir: on Windows the
	// open root prevents the directory from being deleted
	err = user.CloseFs()
	assert.NoError(t, err)
	err = conn.CloseFS()
	assert.NoError(t, err)
	user = dataprovider.User{}
	user.HomeDir = filepath.Join(os.TempDir(), "temp")
	user.FsConfig.Provider = sdk.S3FilesystemProvider
	_, err = user.GetFilesystem("")
	assert.Error(t, err)

	err = os.Remove(user.HomeDir)
	assert.NoError(t, err)
}

func TestParseAllowedIPAndRanges(t *testing.T) {
	_, err := util.ParseAllowedIPAndRanges([]string{"1.1.1.1", "not an ip"})
	assert.Error(t, err)
	_, err = util.ParseAllowedIPAndRanges([]string{"1.1.1.5", "192.168.1.0/240"})
	assert.Error(t, err)
	allow, err := util.ParseAllowedIPAndRanges([]string{"192.168.1.2", "172.16.0.0/24"})
	assert.NoError(t, err)
	assert.True(t, allow[0](net.ParseIP("192.168.1.2")))
	assert.False(t, allow[0](net.ParseIP("192.168.2.2")))
	assert.True(t, allow[1](net.ParseIP("172.16.0.1")))
	assert.False(t, allow[1](net.ParseIP("172.16.1.1")))
}

func TestHideConfidentialData(_ *testing.T) {
	for _, provider := range []sdk.FilesystemProvider{sdk.LocalFilesystemProvider,
		sdk.CryptedFilesystemProvider, sdk.S3FilesystemProvider, sdk.GCSFilesystemProvider,
		sdk.AzureBlobFilesystemProvider, sdk.SFTPFilesystemProvider,
	} {
		u := dataprovider.User{
			FsConfig: vfs.Filesystem{
				Provider: provider,
			},
		}
		u.PrepareForRendering()
		f := vfs.BaseVirtualFolder{
			FsConfig: vfs.Filesystem{
				Provider: provider,
			},
		}
		f.PrepareForRendering()
	}
	a := dataprovider.Admin{}
	a.HideConfidentialData()
}

func TestUserPerms(t *testing.T) {
	u := dataprovider.User{}
	u.Permissions = make(map[string][]string)
	u.Permissions["/"] = []string{dataprovider.PermUpload, dataprovider.PermDelete}
	assert.True(t, u.HasAnyPerm([]string{dataprovider.PermRename, dataprovider.PermDelete}, "/"))
	assert.False(t, u.HasAnyPerm([]string{dataprovider.PermRename, dataprovider.PermCreateDirs}, "/"))
	u.Permissions["/"] = []string{dataprovider.PermDelete, dataprovider.PermCreateDirs}
	assert.True(t, u.HasPermsDeleteAll("/"))
	assert.False(t, u.HasPermsRenameAll("/"))
	u.Permissions["/"] = []string{dataprovider.PermDeleteDirs, dataprovider.PermDeleteFiles, dataprovider.PermRenameDirs}
	assert.True(t, u.HasPermsDeleteAll("/"))
	assert.False(t, u.HasPermsRenameAll("/"))
	u.Permissions["/"] = []string{dataprovider.PermDeleteDirs, dataprovider.PermRenameFiles, dataprovider.PermRenameDirs}
	assert.False(t, u.HasPermsDeleteAll("/"))
	assert.True(t, u.HasPermsRenameAll("/"))
}

func TestGetTLSVersion(t *testing.T) {
	tlsVer := util.GetTLSVersion(0)
	assert.Equal(t, uint16(tls.VersionTLS12), tlsVer)
	tlsVer = util.GetTLSVersion(12)
	assert.Equal(t, uint16(tls.VersionTLS12), tlsVer)
	tlsVer = util.GetTLSVersion(2)
	assert.Equal(t, uint16(tls.VersionTLS12), tlsVer)
	tlsVer = util.GetTLSVersion(13)
	assert.Equal(t, uint16(tls.VersionTLS13), tlsVer)
}

func TestCleanPath(t *testing.T) {
	assert.Equal(t, "/", util.CleanPath("/"))
	assert.Equal(t, "/", util.CleanPath("."))
	assert.Equal(t, "/", util.CleanPath(""))
	assert.Equal(t, "/", util.CleanPath("/."))
	assert.Equal(t, "/", util.CleanPath("/a/.."))
	assert.Equal(t, "/a", util.CleanPath("/a/"))
	assert.Equal(t, "/a", util.CleanPath("a/"))
	// filepath.ToSlash does not touch \ as char on unix systems
	// so os.PathSeparator is used for windows compatible tests
	bslash := string(os.PathSeparator)
	assert.Equal(t, "/", util.CleanPath(bslash))
	assert.Equal(t, "/", util.CleanPath(bslash+bslash))
	assert.Equal(t, "/a", util.CleanPath(bslash+"a"+bslash))
	assert.Equal(t, "/a", util.CleanPath("a"+bslash))
	assert.Equal(t, "/a/b/c", util.CleanPath(bslash+"a"+bslash+bslash+"b"+bslash+bslash+"c"+bslash))
	assert.Equal(t, "/C:/a", util.CleanPath("C:"+bslash+"a"))
}

func TestUserRecentActivity(t *testing.T) {
	u := dataprovider.User{}
	res := u.HasRecentActivity()
	assert.False(t, res)
	u.LastLogin = util.GetTimeAsMsSinceEpoch(time.Now())
	res = u.HasRecentActivity()
	assert.True(t, res)
	u.LastLogin = util.GetTimeAsMsSinceEpoch(time.Now().Add(1 * time.Minute))
	res = u.HasRecentActivity()
	assert.False(t, res)
	u.LastLogin = util.GetTimeAsMsSinceEpoch(time.Now().Add(1 * time.Second))
	res = u.HasRecentActivity()
	assert.True(t, res)
}

func TestVfsSameResource(t *testing.T) {
	fs := vfs.Filesystem{}
	other := vfs.Filesystem{}
	res := fs.IsSameResource(other)
	assert.True(t, res)
	fs = vfs.Filesystem{
		Provider: sdk.S3FilesystemProvider,
		S3Config: vfs.S3FsConfig{
			BaseS3FsConfig: sdk.BaseS3FsConfig{
				Bucket: "a",
				Region: "b",
			},
		},
	}
	other = vfs.Filesystem{
		Provider: sdk.S3FilesystemProvider,
		S3Config: vfs.S3FsConfig{
			BaseS3FsConfig: sdk.BaseS3FsConfig{
				Bucket: "a",
				Region: "c",
			},
		},
	}
	res = fs.IsSameResource(other)
	assert.False(t, res)
	other = vfs.Filesystem{
		Provider: sdk.S3FilesystemProvider,
		S3Config: vfs.S3FsConfig{
			BaseS3FsConfig: sdk.BaseS3FsConfig{
				Bucket: "a",
				Region: "b",
			},
		},
	}
	res = fs.IsSameResource(other)
	assert.True(t, res)
	fs = vfs.Filesystem{
		Provider: sdk.GCSFilesystemProvider,
		GCSConfig: vfs.GCSFsConfig{
			BaseGCSFsConfig: sdk.BaseGCSFsConfig{
				Bucket: "b",
			},
		},
	}
	other = vfs.Filesystem{
		Provider: sdk.GCSFilesystemProvider,
		GCSConfig: vfs.GCSFsConfig{
			BaseGCSFsConfig: sdk.BaseGCSFsConfig{
				Bucket: "c",
			},
		},
	}
	res = fs.IsSameResource(other)
	assert.False(t, res)
	other = vfs.Filesystem{
		Provider: sdk.GCSFilesystemProvider,
		GCSConfig: vfs.GCSFsConfig{
			BaseGCSFsConfig: sdk.BaseGCSFsConfig{
				Bucket: "b",
			},
		},
	}
	res = fs.IsSameResource(other)
	assert.True(t, res)
	sasURL := kms.NewPlainSecret("http://127.0.0.1/sasurl")
	fs = vfs.Filesystem{
		Provider: sdk.AzureBlobFilesystemProvider,
		AzBlobConfig: vfs.AzBlobFsConfig{
			BaseAzBlobFsConfig: sdk.BaseAzBlobFsConfig{
				AccountName: "a",
			},
			SASURL: sasURL,
		},
	}
	err := fs.Validate("data1")
	assert.NoError(t, err)
	other = vfs.Filesystem{
		Provider: sdk.AzureBlobFilesystemProvider,
		AzBlobConfig: vfs.AzBlobFsConfig{
			BaseAzBlobFsConfig: sdk.BaseAzBlobFsConfig{
				AccountName: "a",
			},
			SASURL: sasURL,
		},
	}
	err = other.Validate("data2")
	assert.NoError(t, err)
	err = fs.AzBlobConfig.SASURL.TryDecrypt()
	assert.NoError(t, err)
	err = other.AzBlobConfig.SASURL.TryDecrypt()
	assert.NoError(t, err)
	res = fs.IsSameResource(other)
	assert.True(t, res)
	fs.AzBlobConfig.AccountName = "b"
	res = fs.IsSameResource(other)
	assert.False(t, res)
	fs.AzBlobConfig.AccountName = "a"
	other.AzBlobConfig.SASURL = kms.NewPlainSecret("http://127.1.1.1/sasurl")
	err = other.Validate("data2")
	assert.NoError(t, err)
	err = other.AzBlobConfig.SASURL.TryDecrypt()
	assert.NoError(t, err)
	res = fs.IsSameResource(other)
	assert.False(t, res)
	fs.AzBlobConfig.SASURL = nil
	other.AzBlobConfig.SASURL = nil
	fs.AzBlobConfig.Container = "c1"
	other.AzBlobConfig.Container = "c1"
	res = fs.IsSameResource(other)
	assert.True(t, res)
	other.AzBlobConfig.Container = "c2"
	res = fs.IsSameResource(other)
	assert.False(t, res)
}

func TestVfsSameResourceEqualityCheckMode(t *testing.T) {
	newSFTPFs := func(endpoint, username string, mode int) vfs.Filesystem {
		return vfs.Filesystem{
			Provider: sdk.SFTPFilesystemProvider,
			SFTPConfig: vfs.SFTPFsConfig{
				BaseSFTPFsConfig: sdk.BaseSFTPFsConfig{
					Endpoint:          endpoint,
					Username:          username,
					EqualityCheckMode: mode,
				},
			},
		}
	}
	newHTTPFs := func(endpoint, username string, mode int) vfs.Filesystem {
		return vfs.Filesystem{
			Provider: sdk.HTTPFilesystemProvider,
			HTTPConfig: vfs.HTTPFsConfig{
				BaseHTTPFsConfig: sdk.BaseHTTPFsConfig{
					Endpoint:          endpoint,
					Username:          username,
					EqualityCheckMode: mode,
				},
			},
		}
	}
	for _, provider := range []struct {
		name     string
		endpoint string
		newFs    func(string, string, int) vfs.Filesystem
	}{
		{"sftp", "127.0.0.1:2022", newSFTPFs},
		{"http", "http://127.0.0.1/httpfs", newHTTPFs},
	} {
		for _, tc := range []struct {
			mode, otherMode int
			sameUsername    bool
			expected        bool
		}{
			{0, 0, false, false},
			{0, 1, false, false},
			{1, 0, false, false},
			{1, 1, false, true},
			{0, 0, true, true},
			{0, 1, true, true},
			{1, 0, true, true},
			{1, 1, true, true},
		} {
			otherUsername := "b"
			if tc.sameUsername {
				otherUsername = "a"
			}
			fs := provider.newFs(provider.endpoint, "a", tc.mode)
			other := provider.newFs(provider.endpoint, otherUsername, tc.otherMode)
			assert.Equal(t, tc.expected, fs.IsSameResource(other), "%s modes %d/%d same username %t",
				provider.name, tc.mode, tc.otherMode, tc.sameUsername)
			assert.Equal(t, tc.expected, other.IsSameResource(fs), "%s modes %d/%d same username %t",
				provider.name, tc.otherMode, tc.mode, tc.sameUsername)
			// a different endpoint is a different resource whatever the mode
			other = provider.newFs(provider.endpoint+"1", "a", tc.otherMode)
			assert.False(t, fs.IsSameResource(other), "%s modes %d/%d different endpoint",
				provider.name, tc.mode, tc.otherMode)
		}
	}
}

func TestVfsSameResourceHTTPFsAPIKey(t *testing.T) {
	newHTTPFs := func(apiKey string, mode int) vfs.Filesystem {
		fs := vfs.Filesystem{
			Provider: sdk.HTTPFilesystemProvider,
			HTTPConfig: vfs.HTTPFsConfig{
				BaseHTTPFsConfig: sdk.BaseHTTPFsConfig{
					Endpoint:          "http://127.0.0.1/httpfs",
					EqualityCheckMode: mode,
				},
				APIKey: kms.NewPlainSecret(apiKey),
			},
		}
		err := fs.Validate("data")
		require.NoError(t, err)
		require.True(t, fs.HTTPConfig.APIKey.IsEncrypted())
		return fs
	}
	// the same API key encrypted twice is the same resource
	fs := newHTTPFs("key1", 0)
	assert.True(t, fs.IsSameResource(newHTTPFs("key1", 0)))
	// different API keys identify different accounts
	assert.False(t, fs.IsSameResource(newHTTPFs("key2", 0)))
	assert.False(t, fs.IsSameResource(newHTTPFs("key2", 1)))
	// unless the relaxed equality check is set on both sides
	fs = newHTTPFs("key1", 1)
	assert.True(t, fs.IsSameResource(newHTTPFs("key2", 1)))
	// a decrypted API key can be compared with an encrypted one
	fs = newHTTPFs("key1", 0)
	err := fs.HTTPConfig.APIKey.TryDecrypt()
	require.NoError(t, err)
	assert.True(t, fs.IsSameResource(newHTTPFs("key1", 0)))
	assert.False(t, fs.IsSameResource(newHTTPFs("key2", 0)))
	// a missing API key is not the same as a set one
	other := newHTTPFs("key1", 0)
	other.HTTPConfig.APIKey = nil
	assert.False(t, fs.IsSameResource(other))
	fs.HTTPConfig.APIKey = nil
	assert.True(t, fs.IsSameResource(other))
}

func TestUpdateTransferTimestamps(t *testing.T) {
	username := "user_test_timestamps"
	user := &dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: username,
			HomeDir:  filepath.Join(os.TempDir(), username),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
	}
	err := dataprovider.AddUser(user, "", "", "")
	assert.NoError(t, err)
	assert.Equal(t, int64(0), user.FirstUpload)
	assert.Equal(t, int64(0), user.FirstDownload)

	err = dataprovider.UpdateUserTransferTimestamps(username, true)
	assert.NoError(t, err)
	userGet, err := dataprovider.UserExists(username, "")
	assert.NoError(t, err)
	assert.Greater(t, userGet.FirstUpload, int64(0))
	assert.Equal(t, int64(0), user.FirstDownload)
	err = dataprovider.UpdateUserTransferTimestamps(username, false)
	assert.NoError(t, err)
	userGet, err = dataprovider.UserExists(username, "")
	assert.NoError(t, err)
	assert.Greater(t, userGet.FirstUpload, int64(0))
	assert.Greater(t, userGet.FirstDownload, int64(0))
	// updating again must fail
	err = dataprovider.UpdateUserTransferTimestamps(username, true)
	assert.Error(t, err)
	err = dataprovider.UpdateUserTransferTimestamps(username, false)
	assert.Error(t, err)
	// cleanup
	err = dataprovider.DeleteUser(username, "", "", "")
	assert.NoError(t, err)
}

func TestIPList(t *testing.T) {
	type test struct {
		ip            string
		protocol      string
		expectedMatch bool
		expectedMode  int
		expectedErr   bool
	}

	entries := []dataprovider.IPListEntry{
		{
			IPOrNet: "192.168.0.0/25",
			Type:    dataprovider.IPListTypeDefender,
			Mode:    dataprovider.ListModeAllow,
		},
		{
			IPOrNet:   "192.168.0.128/25",
			Type:      dataprovider.IPListTypeDefender,
			Mode:      dataprovider.ListModeDeny,
			Protocols: 3,
		},
		{
			IPOrNet:   "192.168.2.128/32",
			Type:      dataprovider.IPListTypeDefender,
			Mode:      dataprovider.ListModeAllow,
			Protocols: 5,
		},
		{
			IPOrNet:   "::/0",
			Type:      dataprovider.IPListTypeDefender,
			Mode:      dataprovider.ListModeDeny,
			Protocols: 4,
		},
		{
			IPOrNet:   "2001:4860:4860::8888/120",
			Type:      dataprovider.IPListTypeDefender,
			Mode:      dataprovider.ListModeDeny,
			Protocols: 1,
		},
		{
			IPOrNet:   "2001:4860:4860::8988/120",
			Type:      dataprovider.IPListTypeDefender,
			Mode:      dataprovider.ListModeAllow,
			Protocols: 3,
		},
		{
			IPOrNet:   "::1/128",
			Type:      dataprovider.IPListTypeDefender,
			Mode:      dataprovider.ListModeAllow,
			Protocols: 0,
		},
	}
	ipList, err := dataprovider.NewIPList(dataprovider.IPListTypeDefender)
	require.NoError(t, err)
	for idx := range entries {
		e := entries[idx]
		err := dataprovider.AddIPListEntry(&e, "", "", "")
		assert.NoError(t, err)
		entries[idx].IPOrNet = e.IPOrNet
	}
	tests := []test{
		{ip: "1.1.1.1", protocol: ProtocolSSH, expectedMatch: false, expectedMode: 0, expectedErr: false},
		{ip: "invalid ip", protocol: ProtocolSSH, expectedMatch: false, expectedMode: 0, expectedErr: true},
		{ip: "192.168.0.1", protocol: ProtocolFTP, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "192.168.0.2", protocol: ProtocolHTTP, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "192.168.0.3", protocol: ProtocolWebDAV, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "192.168.0.4", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "192.168.0.156", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeDeny, expectedErr: false},
		{ip: "192.168.0.158", protocol: ProtocolFTP, expectedMatch: true, expectedMode: dataprovider.ListModeDeny, expectedErr: false},
		{ip: "192.168.0.158", protocol: ProtocolHTTP, expectedMatch: false, expectedMode: 0, expectedErr: false},
		{ip: "192.168.2.128", protocol: ProtocolHTTP, expectedMatch: false, expectedMode: 0, expectedErr: false},
		{ip: "192.168.2.128", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "::2", protocol: ProtocolSSH, expectedMatch: false, expectedMode: 0, expectedErr: false},
		{ip: "::2", protocol: ProtocolWebDAV, expectedMatch: true, expectedMode: dataprovider.ListModeDeny, expectedErr: false},
		{ip: "::1", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "::1", protocol: ProtocolHTTP, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "2001:4860:4860:0000:0000:0000:0000:8889", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeDeny, expectedErr: false},
		{ip: "2001:4860:4860:0000:0000:0000:0000:8889", protocol: ProtocolFTP, expectedMatch: false, expectedMode: 0, expectedErr: false},
		{ip: "2001:4860:4860:0000:0000:0000:0000:8989", protocol: ProtocolFTP, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "2001:4860:4860:0000:0000:0000:0000:89F1", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "2001:4860:4860:0000:0000:0000:0000:89F1", protocol: ProtocolHTTP, expectedMatch: false, expectedMode: 0, expectedErr: false},
		// IPv4-mapped IPv6 addresses must be matched against the IPv4 entries only
		{ip: "::ffff:1.1.1.1", protocol: ProtocolWebDAV, expectedMatch: false, expectedMode: 0, expectedErr: false},
		{ip: "::ffff:192.168.0.3", protocol: ProtocolWebDAV, expectedMatch: true, expectedMode: dataprovider.ListModeAllow, expectedErr: false},
		{ip: "::ffff:192.168.0.156", protocol: ProtocolSSH, expectedMatch: true, expectedMode: dataprovider.ListModeDeny, expectedErr: false},
	}

	for _, tc := range tests {
		match, mode, err := ipList.IsListed(tc.ip, tc.protocol)
		if tc.expectedErr {
			assert.Error(t, err, "ip %s, protocol %s", tc.ip, tc.protocol)
		} else {
			assert.NoError(t, err, "ip %s, protocol %s", tc.ip, tc.protocol)
		}
		assert.Equal(t, tc.expectedMatch, match, "ip %s, protocol %s", tc.ip, tc.protocol)
		assert.Equal(t, tc.expectedMode, mode, "ip %s, protocol %s", tc.ip, tc.protocol)
	}

	ipList.DisableMemoryMode()

	for _, tc := range tests {
		match, mode, err := ipList.IsListed(tc.ip, tc.protocol)
		if tc.expectedErr {
			assert.Error(t, err, "ip %s, protocol %s", tc.ip, tc.protocol)
		} else {
			assert.NoError(t, err, "ip %s, protocol %s", tc.ip, tc.protocol)
		}
		assert.Equal(t, tc.expectedMatch, match, "ip %s, protocol %s", tc.ip, tc.protocol)
		assert.Equal(t, tc.expectedMode, mode, "ip %s, protocol %s", tc.ip, tc.protocol)
	}

	for _, e := range entries {
		err := dataprovider.DeleteIPListEntry(e.IPOrNet, e.Type, "", "", "")
		assert.NoError(t, err)
	}
}

func TestSQLPlaceholderLimits(t *testing.T) {
	numGroups := 120
	numUsers := 120
	var groupMapping []sdk.GroupMapping

	folder := vfs.BaseVirtualFolder{
		Name:       "testfolder",
		MappedPath: filepath.Join(os.TempDir(), "folder"),
	}
	err := dataprovider.AddFolder(&folder, "", "", "")
	assert.NoError(t, err)

	for i := range numGroups {
		group := dataprovider.Group{
			BaseGroup: sdk.BaseGroup{
				Name: fmt.Sprintf("testgroup%d", i),
			},
			UserSettings: dataprovider.GroupUserSettings{
				BaseGroupUserSettings: sdk.BaseGroupUserSettings{
					Permissions: map[string][]string{
						fmt.Sprintf("/dir%d", i): {dataprovider.PermAny},
					},
				},
			},
		}
		group.VirtualFolders = append(group.VirtualFolders, vfs.VirtualFolder{
			BaseVirtualFolder: folder,
			VirtualPath:       "/vdir",
		})
		err := dataprovider.AddGroup(&group, "", "", "")
		assert.NoError(t, err)

		groupMapping = append(groupMapping, sdk.GroupMapping{
			Name: group.Name,
			Type: sdk.GroupTypeSecondary,
		})
	}

	user := dataprovider.User{
		BaseUser: sdk.BaseUser{
			Username: "testusername",
			HomeDir:  filepath.Join(os.TempDir(), "testhome"),
			Status:   1,
			Permissions: map[string][]string{
				"/": {dataprovider.PermAny},
			},
		},
		Groups: groupMapping,
	}
	err = dataprovider.AddUser(&user, "", "", "")
	assert.NoError(t, err)

	users, err := dataprovider.GetUsersForQuotaCheck(map[string]bool{user.Username: true})
	assert.NoError(t, err)
	if assert.Len(t, users, 1) {
		for i := range numGroups {
			_, ok := users[0].Permissions[fmt.Sprintf("/dir%d", i)]
			assert.True(t, ok)
		}
	}

	err = dataprovider.DeleteUser(user.Username, "", "", "")
	assert.NoError(t, err)

	for i := range numUsers {
		user := dataprovider.User{
			BaseUser: sdk.BaseUser{
				Username: fmt.Sprintf("testusername%d", i),
				HomeDir:  filepath.Join(os.TempDir()),
				Status:   1,
				Permissions: map[string][]string{
					"/": {dataprovider.PermAny},
				},
			},
			Groups: []sdk.GroupMapping{
				{
					Name: "testgroup0",
					Type: sdk.GroupTypePrimary,
				},
			},
		}
		err := dataprovider.AddUser(&user, "", "", "")
		assert.NoError(t, err)
	}

	time.Sleep(100 * time.Millisecond)

	f, err := dataprovider.GetFolderByName(folder.Name)
	assert.NoError(t, err)
	assert.Len(t, f.Groups, numGroups)
	err = dataprovider.UpdateFolder(&f, f.Users, f.Groups, "", "", "")
	assert.NoError(t, err)

	for i := range numUsers {
		username := fmt.Sprintf("testusername%d", i)
		user, err := dataprovider.UserExists(username, "")
		assert.NoError(t, err)
		assert.Greater(t, user.UpdatedAt, user.CreatedAt)
		err = dataprovider.DeleteUser(username, "", "", "")
		assert.NoError(t, err)
	}

	for i := range numGroups {
		groupName := fmt.Sprintf("testgroup%d", i)
		err = dataprovider.DeleteGroup(groupName, "", "", "")
		assert.NoError(t, err)
	}

	err = dataprovider.DeleteFolder(folder.Name, "", "", "")
	assert.NoError(t, err)
}

func TestALPNProtocols(t *testing.T) {
	protocols := util.GetALPNProtocols(nil)
	assert.Equal(t, []string{"http/1.1", "h2"}, protocols)
	protocols = util.GetALPNProtocols([]string{"invalid1", "invalid2"})
	assert.Equal(t, []string{"http/1.1", "h2"}, protocols)
	protocols = util.GetALPNProtocols([]string{"invalid1", "h2", "invalid2"})
	assert.Equal(t, []string{"h2"}, protocols)
	protocols = util.GetALPNProtocols([]string{"h2", "http/1.1"})
	assert.Equal(t, []string{"h2", "http/1.1"}, protocols)
}

func TestServerVersion(t *testing.T) {
	appName := "SFTPGo"
	version.SetConfig("")
	v := version.GetServerVersion("_", false)
	assert.Equal(t, fmt.Sprintf("%s_%s", appName, version.Get().Version), v)
	v = version.GetServerVersion("-", true)
	assert.Equal(t, fmt.Sprintf("%s-%s-", appName, version.Get().Version), v)
	version.SetConfig("short")
	v = version.GetServerVersion("_", false)
	assert.Equal(t, appName, v)
	v = version.GetServerVersion("_", true)
	assert.Equal(t, appName+"_", v)
	version.SetConfig("")
}

func BenchmarkBcryptHashing(b *testing.B) {
	bcryptPassword := "bcryptpassword"
	for b.Loop() {
		_, err := bcrypt.GenerateFromPassword([]byte(bcryptPassword), 10)
		if err != nil {
			panic(err)
		}
	}
}

func BenchmarkCompareBcryptPassword(b *testing.B) {
	bcryptPassword := "$2a$10$lPDdnDimJZ7d5/GwL6xDuOqoZVRXok6OHHhivCnanWUtcgN0Zafki"
	for b.Loop() {
		err := bcrypt.CompareHashAndPassword([]byte(bcryptPassword), []byte("password"))
		if err != nil {
			panic(err)
		}
	}
}

func BenchmarkArgon2Hashing(b *testing.B) {
	argonPassword := "argon2password"
	for b.Loop() {
		_, err := argon2id.CreateHash(argonPassword, argon2id.DefaultParams)
		if err != nil {
			panic(err)
		}
	}
}

func BenchmarkCompareArgon2Password(b *testing.B) {
	argon2Password := "$argon2id$v=19$m=65536,t=1,p=2$aOoAOdAwvzhOgi7wUFjXlw$wn/y37dBWdKHtPXHR03nNaKHWKPXyNuVXOknaU+YZ+s"
	for b.Loop() {
		_, err := argon2id.ComparePasswordAndHash("password", argon2Password)
		if err != nil {
			panic(err)
		}
	}
}

func BenchmarkAddRemoveConnections(b *testing.B) {
	var conns []ActiveConnection
	for i := range 100 {
		conns = append(conns, &fakeConnection{
			BaseConnection: NewBaseConnection(fmt.Sprintf("id%d", i), ProtocolSFTP, "", "", dataprovider.User{
				BaseUser: sdk.BaseUser{
					Username: userTestUsername,
				},
			}),
		})
	}
	b.ResetTimer()
	for b.Loop() {
		for _, c := range conns {
			if err := Connections.Add(c); err != nil {
				panic(err)
			}
		}
		var wg sync.WaitGroup
		for idx := range slices.Backward(conns) {
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				Connections.Remove(conns[index].GetID())
			}(idx)
		}
		wg.Wait()
	}
}

func BenchmarkAddRemoveSSHConnections(b *testing.B) {
	conn1, conn2 := net.Pipe()
	var conns []*SSHConnection
	for i := range 2000 {
		conns = append(conns, NewSSHConnection(fmt.Sprintf("id%d", i), conn1, &dataprovider.User{}, "", ""))
	}
	b.ResetTimer()
	for b.Loop() {
		for _, c := range conns {
			Connections.AddSSHConnection(c)
		}
		for _, conn := range slices.Backward(conns) {
			Connections.RemoveSSHConnection(conn.GetID())
		}
	}
	conn1.Close()
	conn2.Close()
}
