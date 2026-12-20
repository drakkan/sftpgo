package webdavd_test

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/drakkan/sftpgo/v2/internal/common"
	"github.com/drakkan/sftpgo/v2/internal/httpdtest"
	"github.com/drakkan/sftpgo/v2/internal/webdavd"
)

type conditionalReply struct {
	status int
	tag    string
	body   string
	err    error
}

func TestWebDAVConditionalRequests(t *testing.T) {
	previousMode := common.Config.UploadMode
	common.Config.UploadMode = common.UploadModeAtomic
	t.Cleanup(func() { common.Config.UploadMode = previousMode })
	server := httptest.NewServer(webdavd.NewConditionalTestHandler())
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()
	u := getTestUser()
	u.Username += "_conditional"
	u.HomeDir = t.TempDir()
	user, _, err := httpdtest.AddUser(u, http.StatusCreated)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := httpdtest.RemoveUser(user, http.StatusOK)
		require.NoError(t, err)
	})

	client := &http.Client{Timeout: 10 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	request := func(method, path, data, header, value string) conditionalReply {
		req, err := http.NewRequest(method, server.URL+"/"+path, strings.NewReader(data))
		if err != nil {
			return conditionalReply{err: err}
		}
		req.SetBasicAuth(user.Username, defaultPassword)
		if header != "" {
			req.Header.Set(header, value)
		}
		if method == http.MethodPut {
			// Equal size and mtime must not conceal different bytes.
			req.Header.Set(ocMtimeHeader, "1668879480")
		}
		resp, err := client.Do(req)
		if err != nil {
			return conditionalReply{err: err}
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return conditionalReply{resp.StatusCode, resp.Header.Get("ETag"), string(b), err}
	}
	check := func(t *testing.T, r conditionalReply, allowed ...int) {
		t.Helper()
		require.NoError(t, r.err)
		require.Contains(t, allowed, r.status)
	}
	state := func(t *testing.T, path, data, tag string) {
		t.Helper()
		r := request("GET", path, "", "", "")
		check(t, r, 200)
		require.Equal(t, data, r.body)
		require.Equal(t, tag, r.tag)
		head := request("HEAD", path, "", "", "")
		check(t, head, 200)
		require.Equal(t, tag, head.tag)
		props := request("PROPFIND", path, `<propfind xmlns="DAV:"><prop><getetag/></prop></propfind>`, "Depth", "0")
		check(t, props, http.StatusMultiStatus)
		var result struct {
			Tag string `xml:"response>propstat>prop>getetag"`
		}
		require.NoError(t, xml.Unmarshal([]byte(props.body), &result))
		require.Equal(t, tag, result.Tag)
	}
	seed := func(t *testing.T, path string) string {
		t.Helper()
		r := request("PUT", path, "AAAA", "If-None-Match", "*")
		check(t, r, 201)
		require.Regexp(t, `^"[!#-~\x80-\xFF]*"$`, r.tag)
		state(t, path, "AAAA", r.tag)
		return r.tag
	}

	t.Run("preconditions", func(t *testing.T) {
		const p = "sequence"
		check(t, request("PUT", p, "BBBB", "If-Match", "*"), 412)
		check(t, request("GET", p, "", "", ""), 404)
		tag := seed(t, p)
		check(t, request("PUT", p, "BBBB", "If-None-Match", "*"), 412)
		check(t, request("PUT", p, "BBBB", "If-Match", "W/"+tag), 412)
		check(t, request("PUT", p, "BBBB", "If-None-Match", "W/"+tag), 412)
		state(t, p, "AAAA", tag)
		r := request("PUT", p, "BBBB", "If-Match", tag)
		check(t, r, 200, 201, 204)
		require.Regexp(t, `^"[!#-~\x80-\xFF]*"$`, r.tag)
		require.NotEqual(t, tag, r.tag)
		check(t, request("PUT", p, "CCCC", "If-Match", tag), 412)
		check(t, request("DELETE", p, "", "If-Match", tag), 412)
		state(t, p, "BBBB", r.tag)
		check(t, request("DELETE", p, "", "If-Match", r.tag), 200, 204)
		check(t, request("GET", p, "", "", ""), 404)
	})

	for _, p := range []string{"race-create", "race-replace"} {
		t.Run(p, func(t *testing.T) {
			header, value := "If-None-Match", "*"
			if p == "race-replace" {
				header, value = "If-Match", seed(t, p)
			}
			type attempt struct {
				data string
				r    conditionalReply
			}
			start := make(chan struct{})
			results := make(chan attempt, 2)
			for _, data := range []string{"BBBB", "CCCC"} {
				go func(data string) {
					<-start
					results <- attempt{data, request("PUT", p, data, header, value)}
				}(data)
			}
			close(start)
			a, b := <-results, <-results
			if a.r.status == 412 {
				a, b = b, a
			}
			if p == "race-create" {
				check(t, a.r, 201)
			} else {
				check(t, a.r, 200, 201, 204)
			}
			check(t, b.r, 412)
			state(t, p, a.data, a.r.tag)
		})
	}

	for _, p := range []string{"abort-create", "abort-replace"} {
		t.Run(p, func(t *testing.T) {
			header, value := "If-None-Match", "*"
			if p == "abort-replace" {
				header, value = "If-Match", seed(t, p)
			}
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
			req, err := http.NewRequest("PUT", "http://"+addr+"/"+p, nil)
			require.NoError(t, err)
			req.SetBasicAuth(user.Username, defaultPassword)
			_, err = fmt.Fprintf(conn, "PUT /%s HTTP/1.1\r\nHost: %s\r\nAuthorization: %s\r\n%s: %s\r\nContent-Length: 16\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
				p, addr, req.Header.Get("Authorization"), header, value)
			require.NoError(t, err)
			reader := bufio.NewReader(conn)
			interim, err := http.ReadResponse(reader, req)
			require.NoError(t, err)
			interim.Body.Close()
			require.Equal(t, http.StatusContinue, interim.StatusCode)
			_, err = io.WriteString(conn, "partial")
			require.NoError(t, err)
			require.NoError(t, conn.(*net.TCPConn).CloseWrite())
			// Half-close only the writer so the final reply synchronizes recovery.
			resp, err := http.ReadResponse(reader, req)
			if err == nil {
				resp.Body.Close()
				require.GreaterOrEqual(t, resp.StatusCode, 400)
			} else {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}
			if p == "abort-replace" {
				state(t, p, "AAAA", value)
			} else {
				check(t, request("GET", p, "", "", ""), 404)
			}
			check(t, request("PUT", p, "DONE", header, value), 200, 201, 204)
		})
	}
}
