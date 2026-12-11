package notify_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/notify"
)

func TestAddedChannelIsListedWithoutItsSecretPath(t *testing.T) {
	store := notify.NewStore(newDB(t))
	added := addChannel(t, store, webhook("https://ntfy.example.lan/secret-topic-name"))
	if added.ID == "" || added.CreatedAt.IsZero() {
		t.Fatalf("an added channel needs an id and a creation time, got %+v", added)
	}

	channels, err := store.Channels(t.Context())
	if err != nil {
		t.Fatalf("channels: %v", err)
	}
	if len(channels) != 1 || channels[0].ID != added.ID || channels[0].Webhook.URL != "https://ntfy.example.lan/secret-topic-name" {
		t.Fatalf("want the stored channel back, got %+v", channels)
	}
	target := channels[0].Target()
	if !strings.Contains(target, "ntfy.example.lan") || strings.Contains(target, "secret-topic-name") {
		t.Fatalf("the display name must show the host and hide the path, got %q", target)
	}

	got, err := store.Channel(t.Context(), added.ID)
	if err != nil || got.ID != added.ID || got.MinSeverity != "medium" {
		t.Fatalf("want the channel by id, got %+v, %v", got, err)
	}
}

func TestChannelSettingsAreChecked(t *testing.T) {
	store := notify.NewStore(newDB(t))
	for name, change := range map[string]func(*notify.Channel){
		"no address":       func(c *notify.Channel) { c.Webhook.URL = "" },
		"no scheme":        func(c *notify.Channel) { c.Webhook.URL = "ntfy.example.lan/topic" },
		"not a web scheme": func(c *notify.Channel) { c.Webhook.URL = "ftp://example.lan/topic" },
		"unknown format":   func(c *notify.Channel) { c.Webhook.Format = "xml" },
		"unknown severity": func(c *notify.Channel) { c.MinSeverity = "urgent" },
		"unknown kind":     func(c *notify.Channel) { c.Kind = "pager" },
	} {
		channel := webhook("https://ntfy.example.lan/topic")
		change(&channel)
		if _, err := store.Add(t.Context(), channel); !errors.Is(err, notify.ErrBadChannel) {
			t.Errorf("%s: want ErrBadChannel, got %v", name, err)
		}
	}
	channels, err := store.Channels(t.Context())
	if err != nil || len(channels) != 0 {
		t.Fatalf("a refused channel must not be stored, got %+v, %v", channels, err)
	}
}

func TestRemovedChannelIsGoneWithItsDeliveryRecords(t *testing.T) {
	db := newDB(t)
	store := notify.NewStore(db)
	channel := addChannel(t, store, webhook("https://ntfy.example.lan/topic"))
	alert := raise(t, db, ruleSudo)
	sender := &fakeSender{}
	tick(t, notify.NewDispatcher(db, nil).WithSenders(func(notify.Channel) (notify.Sender, error) { return sender, nil }))
	if sender.count() != 1 || counts(t, store, channel.ID).Sent != 1 {
		t.Fatalf("setup: alert %s must be delivered once", alert.ID)
	}

	if err := store.Remove(t.Context(), channel.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := store.Channel(t.Context(), channel.ID); !errors.Is(err, notify.ErrNoSuchChannel) {
		t.Fatalf("want ErrNoSuchChannel after removal, got %v", err)
	}
	if left := counts(t, store, channel.ID); left != (notify.Counts{}) {
		t.Fatalf("delivery records of a removed channel must be gone, got %+v", left)
	}
	if err := store.Remove(t.Context(), channel.ID); !errors.Is(err, notify.ErrNoSuchChannel) {
		t.Fatalf("removing twice must say there is no such channel, got %v", err)
	}
}
