package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
	"github.com/emersion/go-imap/backend/memory"
	"github.com/emersion/go-imap/client"
	"github.com/emersion/go-imap/server"
	"go.uber.org/zap/zaptest"
)

const (
	testUsername = "username" // the only account of the memory backend
	testPassword = "password"
	testTimeout  = 10 * time.Second
)

// waitFor polls cond until it holds, failing the test after testTimeout.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// shownNotification is a notification recorded by fakeNotifier.
type shownNotification struct {
	id       uint32
	summary  string
	body     string
	actions  []string
	onAction func(action string)
}

// fakeNotifier records notifications instead of sending them over DBus.
type fakeNotifier struct {
	mu     sync.Mutex
	shown  []shownNotification
	closed []uint32
}

func (f *fakeNotifier) ShowNotification(summary, body, _ string, actions []string, _ int32, onAction func(action string)) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uint32(len(f.shown) + 1)
	f.shown = append(f.shown, shownNotification{id, summary, body, actions, onAction})
	return id, nil
}

func (f *fakeNotifier) CloseNotification(id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, id)
	return nil
}

func (f *fakeNotifier) all() []shownNotification {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.shown)
}

func (f *fakeNotifier) isClosed(id uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.closed, id)
}

// waitShown waits for a notification whose body contains text.
func (f *fakeNotifier) waitShown(t *testing.T, text string) shownNotification {
	t.Helper()
	var found shownNotification
	waitFor(t, fmt.Sprintf("a notification containing %q", text), func() bool {
		for _, n := range f.all() {
			if strings.Contains(n.body, text) {
				found = n
				return true
			}
		}
		return false
	})
	return found
}

// testServer is an in-process IMAP server with an INBOX and a Trash mailbox.
// It wraps the go-imap memory backend, adding the locking and the unilateral
// updates that the latter lacks.
type testServer struct {
	addr         string
	srv          *server.Server
	user         backend.User
	updates      chan backend.Update
	offline      atomic.Bool  // refuse new connections
	rejectLogins atomic.Bool  // refuse any credentials
	dials        atomic.Int32 // connection attempts, including refused ones
	uidValidity  atomic.Uint32

	mu sync.Mutex // guards the content of the mailboxes

	connsMu sync.Mutex
	conns   []*testConn
}

// testConn is a server side connection that can stop answering, as if the
// network had silently gone away.
type testConn struct {
	net.Conn
	frozen atomic.Bool
}

func (c *testConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	for err == nil && c.frozen.Load() {
		n, err = c.Conn.Read(p)
	}
	return n, err
}

type testListener struct {
	net.Listener
	server *testServer
}

func (l testListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c := &testConn{Conn: conn}
	l.server.connsMu.Lock()
	defer l.server.connsMu.Unlock()
	l.server.conns = append(l.server.conns, c)
	return c, nil
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	user, err := memory.New().Login(nil, testUsername, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := user.CreateMailbox("Trash"); err != nil {
		t.Fatal(err)
	}
	s := &testServer{user: user, updates: make(chan backend.Update, 64)}
	s.uidValidity.Store(1)
	s.memoryMailbox("INBOX").Messages = nil

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = listener.Addr().String()
	s.srv = server.New(s)
	s.srv.AllowInsecureAuth = true
	s.srv.ErrorLog = log.New(io.Discard, "", 0)
	go func() { _ = s.srv.Serve(testListener{listener, s}) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

// Login implements backend.Backend.
func (s *testServer) Login(_ *imap.ConnInfo, username, password string) (backend.User, error) {
	if s.rejectLogins.Load() || username != testUsername || password != testPassword {
		return nil, errors.New("bad username or password")
	}
	return &testUser{User: s.user, server: s}, nil
}

// Updates implements backend.BackendUpdater.
func (s *testServer) Updates() <-chan backend.Update { return s.updates }

func (s *testServer) dial(string) (*client.Client, error) {
	s.dials.Add(1)
	if s.offline.Load() {
		return nil, errors.New("server is offline")
	}
	return client.Dial(s.addr)
}

// goOffline drops every connection and refuses new ones until goOnline.
func (s *testServer) goOffline() {
	s.offline.Store(true)
	s.srv.ForEachConn(func(c server.Conn) { _ = c.Close() })
}

// freeze makes the current connections stop answering, without closing them. New
// connections work normally.
func (s *testServer) freeze() {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	for _, c := range s.conns {
		c.frozen.Store(true)
	}
}

// openConns returns the number of connections currently open.
func (s *testServer) openConns() int {
	n := 0
	s.srv.ForEachConn(func(server.Conn) { n++ })
	return n
}

func (s *testServer) goOnline() { s.offline.Store(false) }

func (s *testServer) memoryMailbox(name string) *memory.Mailbox {
	mbox, err := s.user.GetMailbox(name)
	if err != nil {
		panic(err)
	}
	return mbox.(*memory.Mailbox)
}

// deliver adds a message to INBOX and announces it to the connected clients.
func (s *testServer) deliver(t *testing.T, subject string, flags ...string) {
	t.Helper()
	body := "From: Alice <alice@example.org>\r\n" +
		"To: bob@example.org\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: Fri, 01 Jan 2027 10:00:00 +0000\r\n" +
		"\r\n" +
		"Hi there\r\n"

	s.mu.Lock()
	defer s.mu.Unlock()
	inbox := s.memoryMailbox("INBOX")
	if err := inbox.CreateMessage(flags, time.Now(), strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	status := imap.NewMailboxStatus("INBOX", []imap.StatusItem{imap.StatusMessages})
	status.Messages = uint32(len(inbox.Messages))
	s.updates <- &backend.MailboxUpdate{Update: backend.NewUpdate("", ""), MailboxStatus: status}
}

// expungeAll empties INBOX, as if another client had deleted every message.
func (s *testServer) expungeAll(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, msg := range s.memoryMailbox("INBOX").Messages {
		msg.Flags = append(msg.Flags, imap.DeletedFlag)
	}
	if err := s.expungeLocked("INBOX"); err != nil {
		t.Fatal(err)
	}
}

func (s *testServer) expungeLocked(name string) error {
	mbox := s.memoryMailbox(name)
	for i, msg := range slices.Backward(mbox.Messages) {
		if slices.Contains(msg.Flags, imap.DeletedFlag) {
			s.updates <- &backend.ExpungeUpdate{Update: backend.NewUpdate("", ""), SeqNum: uint32(i + 1)}
		}
	}
	return mbox.Expunge()
}

// messages returns the flags of each message in a mailbox.
func (s *testServer) messages(name string) [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]string
	for _, msg := range s.memoryMailbox(name).Messages {
		out = append(out, slices.Clone(msg.Flags))
	}
	return out
}

type testUser struct {
	backend.User
	server *testServer
}

func (u *testUser) GetMailbox(name string) (backend.Mailbox, error) {
	mbox, err := u.User.GetMailbox(name)
	if err != nil {
		return nil, err
	}
	return &testMailbox{Mailbox: mbox, server: u.server}, nil
}

// testMailbox serializes the accesses to a memory mailbox.
type testMailbox struct {
	backend.Mailbox
	server *testServer
}

func (m *testMailbox) Status(items []imap.StatusItem) (*imap.MailboxStatus, error) {
	m.server.mu.Lock()
	defer m.server.mu.Unlock()
	status, err := m.Mailbox.Status(items)
	if err == nil {
		status.UidValidity = m.server.uidValidity.Load()
	}
	return status, err
}

func (m *testMailbox) ListMessages(uid bool, seqSet *imap.SeqSet, items []imap.FetchItem, ch chan<- *imap.Message) error {
	m.server.mu.Lock()
	defer m.server.mu.Unlock()
	return m.Mailbox.ListMessages(uid, seqSet, items, ch)
}

func (m *testMailbox) SearchMessages(uid bool, criteria *imap.SearchCriteria) ([]uint32, error) {
	m.server.mu.Lock()
	defer m.server.mu.Unlock()
	return m.Mailbox.SearchMessages(uid, criteria)
}

func (m *testMailbox) UpdateMessagesFlags(uid bool, seqSet *imap.SeqSet, op imap.FlagsOp, flags []string) error {
	m.server.mu.Lock()
	defer m.server.mu.Unlock()
	return m.Mailbox.UpdateMessagesFlags(uid, seqSet, op, flags)
}

func (m *testMailbox) CopyMessages(uid bool, seqSet *imap.SeqSet, dest string) error {
	m.server.mu.Lock()
	defer m.server.mu.Unlock()
	return m.Mailbox.CopyMessages(uid, seqSet, dest)
}

func (m *testMailbox) Expunge() error {
	m.server.mu.Lock()
	defer m.server.mu.Unlock()
	return m.server.expungeLocked(m.Name())
}

func testProvider() ProviderConfiguration {
	return ProviderConfiguration{
		Label:       "test",
		Username:    testUsername,
		Password:    testPassword,
		Mailbox:     "INBOX",
		TrashAction: TrashAction{Enabled: true, TrashMailbox: "Trash", AlsoMarkRead: true},
		MarkAsRead:  MarkAsReadAction{Enabled: true},
	}
}

// startClient runs runIMAPClient against s with a fake notifier and short
// delays. The client is stopped, and the globals restored, when the test ends:
// for this reason tests using it must not be parallel. Each setup function runs
// just before the client starts, and can change the globals further.
func startClient(t *testing.T, s *testServer, conf ProviderConfiguration, setup ...func()) *fakeNotifier {
	t.Helper()
	notifier, _ := startStoppableClient(t, s, conf, setup...)
	return notifier
}

// startStoppableClient is like startClient, but also returns a function that
// asks the client to stop before the end of the test.
func startStoppableClient(t *testing.T, s *testServer, conf ProviderConfiguration, setup ...func()) (*fakeNotifier, context.CancelFunc) {
	t.Helper()
	notifier := &fakeNotifier{}

	oldDial, oldNotifier, oldDelay, oldKeepAlive := dialIMAP, getNotifier, reconnectDelay, imapKeepAlive
	oldIdleStop, oldSeen, oldNotifications := idleStopTimeout, seenStatus, notifications
	dialIMAP = s.dial
	getNotifier = func() (desktopNotifier, error) { return notifier, nil }
	reconnectDelay = 20 * time.Millisecond
	imapKeepAlive = 200 * time.Millisecond
	seenStatus, notifications = NewSeenStatus(), NewNotifications()
	for _, f := range setup {
		f()
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	logger := zaptest.NewLogger(t).Sugar()
	go func() {
		defer close(done)
		runIMAPClient(ctx, logger, conf, IMAPClient{Name: "test client", CommandLine: "true"})
	}()

	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(testTimeout):
			// Leave the globals alone: the client is still using them.
			t.Error("the client did not stop after its context was cancelled")
			return
		}
		dialIMAP, getNotifier, reconnectDelay, imapKeepAlive = oldDial, oldNotifier, oldDelay, oldKeepAlive
		idleStopTimeout, seenStatus, notifications = oldIdleStop, oldSeen, oldNotifications
	})
	return notifier, cancel
}
