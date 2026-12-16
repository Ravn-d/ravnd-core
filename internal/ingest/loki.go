package ingest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/snappy"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	maxLokiDecoded = 64 << 20
	maxLokiEntries = 100000
)

var errLokiFormat = errors.New("not a valid Loki push request")

type lokiEntry struct {
	Time time.Time
	Line string
}

type lokiStream struct {
	Labels  map[string]string
	Raw     string
	Entries []lokiEntry
}

func decodeLokiPush(contentType string, body []byte) ([]lokiStream, error) {
	if strings.HasPrefix(contentType, "application/json") {
		return decodeLokiJSON(body)
	}
	size, err := snappy.DecodedLen(body)
	if err != nil || size > maxLokiDecoded {
		return nil, fmt.Errorf("%w: the body is not snappy data of an allowed size", errLokiFormat)
	}
	raw, err := snappy.Decode(nil, body)
	if err != nil {
		return nil, fmt.Errorf("%w: snappy: %w", errLokiFormat, err)
	}
	return decodeLokiProto(raw)
}

func decodeLokiProto(raw []byte) ([]lokiStream, error) {
	var streams []lokiStream
	entries := 0
	err := eachField(raw, func(num protowire.Number, value []byte) error {
		if num != 1 {
			return nil
		}
		stream, err := decodeLokiStream(value)
		entries += len(stream.Entries)
		if entries > maxLokiEntries {
			return fmt.Errorf("%w: more than %d lines in one push", errLokiFormat, maxLokiEntries)
		}
		streams = append(streams, stream)
		return err
	})
	return streams, err
}

func decodeLokiStream(raw []byte) (lokiStream, error) {
	var stream lokiStream
	err := eachField(raw, func(num protowire.Number, value []byte) error {
		if num == 1 {
			stream.Raw = string(value)
			labels, err := parseLokiLabels(stream.Raw)
			stream.Labels = labels
			return err
		}
		if num != 2 {
			return nil
		}
		entry, err := decodeLokiEntry(value)
		stream.Entries = append(stream.Entries, entry)
		return err
	})
	return stream, err
}

func decodeLokiEntry(raw []byte) (lokiEntry, error) {
	var entry lokiEntry
	err := eachField(raw, func(num protowire.Number, value []byte) error {
		if num == 1 {
			sec, nanos, err := decodeTimestamp(value)
			entry.Time = time.Unix(sec, nanos).UTC()
			return err
		}
		if num == 2 {
			entry.Line = string(value)
		}
		return nil
	})
	return entry, err
}

func decodeTimestamp(raw []byte) (int64, int64, error) {
	var sec, nanos int64
	err := eachVarint(raw, func(num protowire.Number, v uint64) {
		if num == 1 {
			sec = int64(v)
		}
		if num == 2 {
			nanos = int64(int32(v))
		}
	})
	return sec, nanos, err
}

func eachField(raw []byte, use func(protowire.Number, []byte) error) error {
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return fmt.Errorf("%w: %w", errLokiFormat, protowire.ParseError(n))
		}
		raw = raw[n:]
		if typ != protowire.BytesType {
			n = protowire.ConsumeFieldValue(num, typ, raw)
			if n < 0 {
				return fmt.Errorf("%w: %w", errLokiFormat, protowire.ParseError(n))
			}
			raw = raw[n:]
			continue
		}
		value, n := protowire.ConsumeBytes(raw)
		if n < 0 {
			return fmt.Errorf("%w: %w", errLokiFormat, protowire.ParseError(n))
		}
		raw = raw[n:]
		if err := use(num, value); err != nil {
			return err
		}
	}
	return nil
}

func eachVarint(raw []byte, use func(protowire.Number, uint64)) error {
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return fmt.Errorf("%w: %w", errLokiFormat, protowire.ParseError(n))
		}
		raw = raw[n:]
		if typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(raw)
			if m < 0 {
				return fmt.Errorf("%w: %w", errLokiFormat, protowire.ParseError(m))
			}
			use(num, v)
			raw = raw[m:]
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, raw)
		if n < 0 {
			return fmt.Errorf("%w: %w", errLokiFormat, protowire.ParseError(n))
		}
		raw = raw[n:]
	}
	return nil
}

func parseLokiLabels(text string) (map[string]string, error) {
	labels := map[string]string{}
	rest := strings.TrimSpace(text)
	if !strings.HasPrefix(rest, "{") || !strings.HasSuffix(rest, "}") {
		return nil, fmt.Errorf("%w: labels %q", errLokiFormat, text)
	}
	rest = strings.TrimSpace(rest[1 : len(rest)-1])
	for rest != "" {
		name, after, ok := strings.Cut(rest, "=")
		if !ok {
			return nil, fmt.Errorf("%w: labels %q", errLokiFormat, text)
		}
		after = strings.TrimSpace(after)
		quoted, err := strconv.QuotedPrefix(after)
		if err != nil {
			return nil, fmt.Errorf("%w: labels %q", errLokiFormat, text)
		}
		value, err := strconv.Unquote(quoted)
		if err != nil {
			return nil, fmt.Errorf("%w: labels %q", errLokiFormat, text)
		}
		labels[strings.TrimSpace(name)] = value
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(after[len(quoted):]), ","))
	}
	return labels, nil
}

type lokiJSON struct {
	Streams []struct {
		Stream map[string]string `json:"stream"`
		Values [][]string        `json:"values"`
	} `json:"streams"`
}

func decodeLokiJSON(body []byte) ([]lokiStream, error) {
	var push lokiJSON
	if err := json.Unmarshal(body, &push); err != nil {
		return nil, fmt.Errorf("%w: %w", errLokiFormat, err)
	}
	streams := make([]lokiStream, 0, len(push.Streams))
	entries := 0
	for _, s := range push.Streams {
		stream := lokiStream{Labels: s.Stream, Raw: labelText(s.Stream)}
		for _, v := range s.Values {
			if len(v) < 2 {
				return nil, fmt.Errorf("%w: a value needs a time and a line", errLokiFormat)
			}
			ns, err := strconv.ParseInt(v[0], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%w: time %q", errLokiFormat, v[0])
			}
			stream.Entries = append(stream.Entries, lokiEntry{Time: time.Unix(0, ns).UTC(), Line: v[1]})
		}
		entries += len(stream.Entries)
		if entries > maxLokiEntries {
			return nil, fmt.Errorf("%w: more than %d lines in one push", errLokiFormat, maxLokiEntries)
		}
		streams = append(streams, stream)
	}
	return streams, nil
}

func labelText(labels map[string]string) string {
	parts := make([]string, 0, len(labels))
	for k, v := range labels {
		parts = append(parts, k+"="+strconv.Quote(v))
	}
	slices.Sort(parts)
	return "{" + strings.Join(parts, ", ") + "}"
}
