package publisher

import (
	"testing"
	"time"

	"github.com/segmentio/kafka-go"
)

// kafka-go flushes a partial batch only after BatchTimeout, one second by
// default, and every publish here is synchronous. A small timeout is what
// lets a one-record Kafka-input write return in milliseconds.
func TestWriterBatchTimeoutDefaultsToMillisecondsNotASecond(t *testing.T) {
	if got := WriterBatchTimeout(0); got != 10*time.Millisecond {
		t.Fatalf("WriterBatchTimeout(0) = %v; want 10ms", got)
	}
	if got := WriterBatchTimeout(-5); got != 10*time.Millisecond {
		t.Fatalf("WriterBatchTimeout(-5) = %v; want 10ms", got)
	}
	if got := WriterBatchTimeout(50); got != 50*time.Millisecond {
		t.Fatalf("WriterBatchTimeout(50) = %v; want 50ms", got)
	}
}

func TestWriterCompressionNames(t *testing.T) {
	cases := map[string]kafka.Compression{
		"":       0,
		"none":   0,
		"gzip":   kafka.Gzip,
		" GZIP":  kafka.Gzip,
		"snappy": kafka.Snappy,
		"lz4":    kafka.Lz4,
		"zstd":   kafka.Zstd,
	}
	for name, want := range cases {
		got, err := WriterCompression(name)
		if err != nil {
			t.Fatalf("WriterCompression(%q) error: %v", name, err)
		}
		if got != want {
			t.Fatalf("WriterCompression(%q) = %v; want %v", name, got, want)
		}
	}
}

// A typo must fail construction rather than ship uncompressed traffic an
// operator believes is compressed.
func TestWriterCompressionRefusesUnknownNames(t *testing.T) {
	if _, err := WriterCompression("lzma"); err == nil {
		t.Fatal("WriterCompression(\"lzma\") returned no error")
	}
}
