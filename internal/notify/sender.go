package notify

import (
	"context"
	"fmt"
)

type Sender interface {
	Send(ctx context.Context, message Message) error
}

func SenderFor(channel Channel) (Sender, error) {
	if err := channel.validate(); err != nil {
		return nil, err
	}
	if channel.Kind != KindWebhook {
		return nil, fmt.Errorf("%w: unknown kind %q", ErrBadChannel, channel.Kind)
	}
	return newWebhookSender(channel.Webhook), nil
}
