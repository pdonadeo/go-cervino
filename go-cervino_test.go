package main

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap"
	"go.uber.org/zap/zaptest"
)

func TestUnreadMailIsNotifiedAtStartup(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "already read", imap.SeenFlag)
	s.deliver(t, "still <unread>")
	notifier := startClient(t, s, testProvider())

	n := notifier.waitShown(t, "unread")
	if want := "New email in test"; n.summary != want {
		t.Errorf("summary = %q, want %q", n.summary, want)
	}
	if want := "<b>still &lt;unread&gt;</b> from <i>Alice</i>"; n.body != want {
		t.Errorf("body = %q, want %q", n.body, want)
	}
	if got := len(notifier.all()); got != 1 {
		t.Errorf("got %d notifications, want 1", got)
	}
}

func TestNewMailIsNotifiedOnce(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "first")
	notifier := startClient(t, s, testProvider())
	notifier.waitShown(t, "first")

	s.deliver(t, "second")
	notifier.waitShown(t, "second")
	s.deliver(t, "third")
	notifier.waitShown(t, "third")

	if got := len(notifier.all()); got != 3 {
		t.Errorf("got %d notifications, want 3", got)
	}
}

// Mail received while disconnected must be notified on reconnection, without
// repeating the notifications already shown.
func TestMailReceivedWhileDisconnectedIsNotified(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "before")
	notifier := startClient(t, s, testProvider())
	notifier.waitShown(t, "before")

	dials := s.dials.Load()
	s.goOffline()
	waitFor(t, "a reconnection attempt", func() bool { return s.dials.Load() > dials })
	s.deliver(t, "meanwhile")
	s.goOnline()

	notifier.waitShown(t, "meanwhile")
	if got := len(notifier.all()); got != 2 {
		t.Errorf("got %d notifications, want 2", got)
	}
}

// A connection closed by the server must be noticed right away, not at the next
// keep-alive.
func TestDroppedConnectionIsNoticedImmediately(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "before")
	notifier := startClient(t, s, testProvider(), func() { imapKeepAlive = time.Hour })
	notifier.waitShown(t, "before")

	dials := s.dials.Load()
	s.goOffline()
	waitFor(t, "a reconnection attempt", func() bool { return s.dials.Load() > dials })
}

// If the server stops answering, the connection must be closed anyway.
func TestUnresponsiveConnectionIsClosed(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "message")
	notifier, stop := startStoppableClient(t, s, testProvider(), func() {
		imapKeepAlive = time.Hour
		idleStopTimeout = 50 * time.Millisecond
	})
	notifier.waitShown(t, "message")

	s.freeze()
	stop()
	waitFor(t, "the connection to be closed", func() bool { return s.openConns() == 0 })
}

func TestCloseConnectionWhenLogoutTimesOut(t *testing.T) {
	old := logoutTimeout
	defer func() { logoutTimeout = old }()
	logoutTimeout = 50 * time.Millisecond

	s := newTestServer(t)
	c, err := s.dial("")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(testUsername, testPassword); err != nil {
		t.Fatal(err)
	}
	s.freeze()
	closeConnection(c)
	waitFor(t, "the connection to be closed", func() bool { return s.openConns() == 0 })
}

func TestNotificationIsClosedWhenMailDisappears(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "short-lived")
	notifier := startClient(t, s, testProvider())
	n := notifier.waitShown(t, "short-lived")

	s.expungeAll(t)
	waitFor(t, "the notification to be closed", func() bool { return notifier.isClosed(n.id) })
}

func TestMarkAsReadAction(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "to be read")
	notifier := startClient(t, s, testProvider())
	n := notifier.waitShown(t, "to be read")

	n.onAction(string(ActionMarkAsRead))
	waitFor(t, "the message to be marked as read", func() bool {
		return slices.Contains(s.messages("INBOX")[0], imap.SeenFlag)
	})
}

func TestTrashAction(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "to be trashed")
	notifier := startClient(t, s, testProvider())
	n := notifier.waitShown(t, "to be trashed")

	n.onAction(string(ActionTrash))
	waitFor(t, "the message to leave INBOX", func() bool { return len(s.messages("INBOX")) == 0 })

	trash := s.messages("Trash")
	if len(trash) != 1 {
		t.Fatalf("got %d messages in Trash, want 1", len(trash))
	}
	if !slices.Contains(trash[0], imap.SeenFlag) {
		t.Errorf("trashed message flags = %v, want %s", trash[0], imap.SeenFlag)
	}
}

func TestActionWorksAfterReconnection(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "before")
	notifier := startClient(t, s, testProvider())
	old := notifier.waitShown(t, "before")

	s.goOffline()
	s.deliver(t, "after")
	s.goOnline()
	notifier.waitShown(t, "after")

	old.onAction(string(ActionMarkAsRead))
	waitFor(t, "the message to be marked as read", func() bool {
		return slices.Contains(s.messages("INBOX")[0], imap.SeenFlag)
	})
}

// The click on a notification can be what reveals that the connection is dead,
// for example after a suspend: the action must be carried out anyway.
func TestActionOnDeadConnectionIsRetried(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "message")
	notifier := startClient(t, s, testProvider(), func() {
		imapKeepAlive = time.Hour
		idleStopTimeout = 50 * time.Millisecond
	})
	n := notifier.waitShown(t, "message")

	s.freeze()
	n.onAction(string(ActionMarkAsRead))
	waitFor(t, "the message to be marked as read", func() bool {
		return slices.Contains(s.messages("INBOX")[0], imap.SeenFlag)
	})
}

// When UIDVALIDITY changes, old UIDs may identify other messages: acting on
// them could trash the wrong mail.
func TestActionIsDroppedWhenUIDValidityChanges(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "before")
	notifier := startClient(t, s, testProvider())
	old := notifier.waitShown(t, "before")

	s.goOffline()
	s.uidValidity.Store(2)
	s.deliver(t, "after")
	s.goOnline()
	current := notifier.waitShown(t, "after")

	old.onAction(string(ActionTrash))
	current.onAction(string(ActionMarkAsRead))
	waitFor(t, "the second message to be marked as read", func() bool {
		inbox := s.messages("INBOX")
		return slices.Contains(inbox[len(inbox)-1], imap.SeenFlag)
	})
	if got := len(s.messages("Trash")); got != 0 {
		t.Errorf("got %d messages in Trash, want 0", got)
	}
}

// A failing login is retried continuously, but notified only once; the
// notification goes away as soon as a login succeeds.
func TestLoginFailureIsNotifiedOnce(t *testing.T) {
	s := newTestServer(t)
	s.rejectLogins.Store(true)
	notifier := startClient(t, s, testProvider())

	waitFor(t, "some login attempts", func() bool { return s.dials.Load() >= 4 })
	shown := notifier.all()
	if len(shown) != 1 {
		t.Fatalf("got %d notifications, want 1", len(shown))
	}
	if want := "Login failed: test"; shown[0].summary != want {
		t.Errorf("summary = %q, want %q", shown[0].summary, want)
	}

	s.rejectLogins.Store(false)
	waitFor(t, "the notification to be closed", func() bool { return notifier.isClosed(shown[0].id) })
}

// A mailbox that cannot be selected must not cause a busy loop of logins, nor
// leave a connection open for each attempt.
func TestSelectFailureIsRetriedAfterADelay(t *testing.T) {
	s := newTestServer(t)
	conf := testProvider()
	conf.Mailbox = "no such mailbox"
	startClient(t, s, conf)
	waitFor(t, "the first retry", func() bool { return s.dials.Load() >= 2 })

	before := s.dials.Load()
	time.Sleep(10 * reconnectDelay)
	if got := s.dials.Load() - before; got > 11 {
		t.Errorf("got %d connection attempts in 10 reconnect delays", got)
	}
	if got := s.openConns(); got > 2 {
		t.Errorf("%d connections are still open", got)
	}
}

// If the notifier is not available yet, mail must be notified as soon as it is,
// without waiting for other mail to arrive.
func TestMailIsNotifiedOnceNotifierIsAvailable(t *testing.T) {
	s := newTestServer(t)
	s.deliver(t, "early")
	var attempts atomic.Int32
	notifier := startClient(t, s, testProvider(), func() {
		imapKeepAlive = time.Hour
		available := getNotifier
		getNotifier = func() (desktopNotifier, error) {
			if attempts.Add(1) <= 3 {
				return nil, errors.New("no session bus")
			}
			return available()
		}
	})

	notifier.waitShown(t, "early")
	if got := s.dials.Load(); got != 1 {
		t.Errorf("got %d connections, want 1", got)
	}
}

func TestRemoveNotificationWithoutNotifier(t *testing.T) {
	old := getNotifier
	defer func() { getNotifier = old }()
	getNotifier = func() (desktopNotifier, error) { return nil, errors.New("no session bus") }

	n := NewNotifications()
	n.add("test", 1, 42)
	n.remove(zaptest.NewLogger(t).Sugar(), "test", 1) // must not exit
}

func TestSeenStatusIsPerLabel(t *testing.T) {
	s := NewSeenStatus()
	s.markSeen("a", []uint32{1, 2})
	if !s.isSeen("a", 1) || !s.isSeen("a", 2) {
		t.Error("marked UIDs are not seen")
	}
	if s.isSeen("a", 3) || s.isSeen("b", 1) {
		t.Error("UIDs never marked are seen")
	}
}

func TestSeenStatusForgetsOldestUIDs(t *testing.T) {
	uids := make([]uint32, MaxSeenUIDs+1)
	for i := range uids {
		uids[i] = uint32(i + 1)
	}
	s := NewSeenStatus()
	s.markSeen("a", uids)

	if got, want := len(s.getSeenByLabel("a")), len(uids)-MaxSeenUIDs/2; got != want {
		t.Errorf("%d UIDs left, want %d", got, want)
	}
	for _, uid := range uids {
		if got, want := s.isSeen("a", uid), uid > MaxSeenUIDs/2; got != want {
			t.Fatalf("isSeen(%d) = %v, want %v", uid, got, want)
		}
	}
}

func TestWithTimeout(t *testing.T) {
	errTest := errors.New("test")
	if err := withTimeout(testTimeout, func() error { return errTest }); !errors.Is(err, errTest) {
		t.Errorf("err = %v, want the error of the function", err)
	}

	release := make(chan struct{})
	defer close(release)
	err := withTimeout(10*time.Millisecond, func() error { <-release; return nil })
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("err = %v, want a timeout", err)
	}
}
