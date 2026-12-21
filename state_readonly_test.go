//go:build unix

package format

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A reader with read permission only (clxone-dns-log, 04 section 8.2)
// opens the file, follows the event ring and cannot push commands.
func TestOpenStateReadOnly(t *testing.T) {
	img := fakeStateImage(t, 4, 1)
	path := filepath.Join(t.TempDir(), "state.dat")
	if err := os.WriteFile(path, img, 0o400); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, err := OpenState(path); err == nil {
			t.Fatal("OpenState opened a read-only file for writing")
		}
	}
	s, err := OpenStateReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.PushCmd(CmdFlushCache, nil, time.Time{}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("PushCmd on a read-only handle: %v", err)
	}
	r := s.NewEventReader(RingSystem)
	if _, ok := r.Next(); ok {
		t.Fatal("event read from an empty ring")
	}
	if s.EventRingHead(RingSecurity) != 0 || s.EventRingCount(RingSecurity) != 4 ||
		s.EventRingHead(RingSchedule) != 0 || s.EventRingCount(RingSchedule) != 4 {
		t.Fatalf("rings: heads %d/%d counts %d/%d", s.EventRingHead(RingSecurity), s.EventRingHead(RingSchedule),
			s.EventRingCount(RingSecurity), s.EventRingCount(RingSchedule))
	}
	if _, ok := s.NewEventReader(RingSecurity).Next(); ok {
		t.Fatal("event read from an empty security ring")
	}

	// The mapping is shared: an event the plugin writes later is seen; each
	// reader follows its own ring and counts its own losses.
	ring := s.sections[STSectionEventRing]
	ev := make([]byte, SizeSTEvent)
	binary.LittleEndian.PutUint64(ev[0:], 1)
	binary.LittleEndian.PutUint64(ev[8:], 4242)
	binary.LittleEndian.PutUint16(ev[16:], 3)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// state.dat 6.0: sequence 1 is in slot 0, head is the last sequence written.
	if _, err := f.WriteAt(ev, int64(ring.Off+STRingHeaderSize)); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 8)
	binary.LittleEndian.PutUint64(head, 1)
	if _, err := f.WriteAt(head, int64(ring.Off)); err != nil {
		t.Fatal(err)
	}
	got, ok := r.Next()
	if !ok || got.Seq != 1 || got.TimeMs != 4242 || got.Type != 3 {
		t.Fatalf("event after write: %+v ok %v", got, ok)
	}
}
