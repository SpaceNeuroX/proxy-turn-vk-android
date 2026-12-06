package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func oldServerUnwrap(key, wire, dst []byte) (int, error) {
	const rtpHeaderLen = 12
	if len(wire) < rtpHeaderLen+1 {
		return 0, errors.New("obfs: packet too short")
	}
	if (wire[0] >> 6) != 2 {
		return 0, errors.New("obfs: not RTP v2")
	}
	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-rtpHeaderLen {
			return 0, fmt.Errorf("obfs: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}
	ciphertextLen := payloadEnd - rtpHeaderLen
	if ciphertextLen <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no payload")
	}
	if ciphertextLen-chacha20poly1305.Overhead > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}
	nonce := obfsBuildNonce(ssrc, seq, ts)
	aead, err := getAEAD(key)
	if err != nil {
		return 0, err
	}
	plain, err := aead.Open(dst[:0], nonce, wire[rtpHeaderLen:payloadEnd], wire[:rtpHeaderLen])
	if err != nil {
		return 0, err
	}
	return len(plain), nil
}

type oldReplayWindow struct {
	seen        map[[12]byte]uint64
	ssrc        uint32
	highestTime uint64
	initialized bool
}

func (w *oldReplayWindow) accept(wire []byte) bool {
	const span = uint64(4096 * 961)
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	var nonce [12]byte
	copy(nonce[:], obfsBuildNonce(ssrc, seq, ts))
	if !w.initialized {
		w.ssrc, w.highestTime, w.seen, w.initialized = ssrc, uint64(ts), map[[12]byte]uint64{}, true
	} else if w.ssrc != ssrc {
		return false
	}
	if _, ok := w.seen[nonce]; ok {
		return false
	}
	extended := w.highestTime&^uint64(0xffffffff) | uint64(ts)
	if extended+(1<<31) < w.highestTime {
		extended += 1 << 32
	} else if extended > w.highestTime+(1<<31) && extended >= 1<<32 {
		extended -= 1 << 32
	}
	if extended+span < w.highestTime {
		return false
	}
	if extended > w.highestTime {
		w.highestTime = extended
	}
	if len(w.seen) >= 8192 {
		cutoff := w.highestTime - min(w.highestTime, span)
		for k, v := range w.seen {
			if v < cutoff {
				delete(w.seen, k)
			}
		}
		if len(w.seen) >= 8192 {
			return false
		}
	}
	w.seen[nonce] = extended
	return true
}

func testObfs(t *testing.T, mode string) ([]byte, *ObfsConfig, *ObfsState) {
	t.Helper()
	key, err := deriveWrapKey("obfs-test-password")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := NewObfsConfig(mode)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewObfsState()
	if err != nil {
		t.Fatal(err)
	}
	return key, cfg, st
}

func mustWrap(t *testing.T, key, payload []byte, cfg *ObfsConfig, st *ObfsState) []byte {
	t.Helper()
	wire, err := obfsWrapPacket(key, payload, cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestObfsOfferMarksFirstPacketsOnly(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.OfferExtension()
	plain := make([]byte, 64)
	for i := 0; i < extOfferPackets+5; i++ {
		wire := mustWrap(t, key, []byte("hello"), cfg, st)
		if wire[0]&0x10 != 0 {
			t.Fatalf("packet %d has extension before server agreed", i)
		}
		if got, want := wire[1]&0x80 != 0, i < extOfferPackets; got != want {
			t.Fatalf("packet %d marker=%v, want %v", i, got, want)
		}
		if wire[1]&0x7f != 111 {
			t.Fatalf("payload type %d", wire[1]&0x7f)
		}
		m, err := obfsUnwrapPacket(key, wire, plain)
		if err != nil || string(plain[:m]) != "hello" {
			t.Fatalf("new unwrap: %v %q", err, plain[:m])
		}
	}
}

func TestObfsOldServerAcceptsOfferingClient(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.OfferExtension()
	plain := make([]byte, 2048)
	var replay oldReplayWindow
	for i := 0; i < 20000; i++ {
		payload := bytes.Repeat([]byte{byte(i)}, 1+i%1300)
		wire := mustWrap(t, key, payload, cfg, st)
		if !obfsIsRTPPacket(wire) {
			t.Fatalf("packet %d not recognised as RTP", i)
		}
		m, err := oldServerUnwrap(key, wire, plain)
		if err != nil {
			t.Fatalf("old server rejected packet %d: %v", i, err)
		}
		if !bytes.Equal(plain[:m], payload) {
			t.Fatalf("packet %d payload mismatch", i)
		}
		if !replay.accept(wire) {
			t.Fatalf("old server replay window rejected packet %d", i)
		}
	}
}

func TestObfsExtensionHeaderLayout(t *testing.T) {
	for _, mode := range []string{"audio", "video"} {
		key, cfg, st := testObfs(t, mode)
		mustWrap(t, key, []byte("legacy"), cfg, st)
		st.EnableExtension()
		plain := make([]byte, 64)
		var prevTwcc uint16
		for i := 0; i < 3; i++ {
			wire := mustWrap(t, key, []byte("extended"), cfg, st)
			if wire[0] != 0xb0 {
				t.Fatalf("%s: first byte %#x, want V=2 P=1 X=1", mode, wire[0])
			}
			if wire[1]&0x80 != 0 || wire[1]&0x7f != cfg.PayloadType {
				t.Fatalf("%s: second byte %#x", mode, wire[1])
			}
			if !bytes.Equal(wire[12:16], []byte{0xbe, 0xde, 0x00, 0x02}) || wire[16] != 0x32 || wire[20] != 0x51 || wire[23] != 0 {
				t.Fatalf("%s: extension block % x", mode, wire[12:24])
			}
			twcc := binary.BigEndian.Uint16(wire[21:23])
			if i > 0 && twcc != prevTwcc+1 {
				t.Fatalf("%s: transport-cc %d after %d", mode, twcc, prevTwcc)
			}
			prevTwcc = twcc
			abs := uint32(wire[17])<<16 | uint32(wire[18])<<8 | uint32(wire[19])
			if want := absSendTime(time.Now()); (want-abs)&0xffffff > 1<<12 {
				t.Fatalf("%s: abs-send-time %#x far from now %#x", mode, abs, want)
			}
			m, err := obfsUnwrapPacket(key, wire, plain)
			if err != nil || string(plain[:m]) != "extended" {
				t.Fatalf("%s: unwrap %v %q", mode, err, plain[:m])
			}
			if _, err := oldServerUnwrap(key, wire, plain); err == nil {
				t.Fatalf("%s: old server must not be sent extension packets", mode)
			}
		}
	}
}

func TestObfsExtensionTimestampsFollowClock(t *testing.T) {
	for _, tc := range []struct {
		mode string
		rate float64
	}{{"audio", 48000}, {"video", 90000}} {
		key, cfg, st := testObfs(t, tc.mode)
		var lastLegacy uint32
		for i := 0; i < 50; i++ {
			wire := mustWrap(t, key, []byte("x"), cfg, st)
			lastLegacy = binary.BigEndian.Uint32(wire[4:8])
		}
		st.EnableExtension()
		first := mustWrap(t, key, []byte("x"), cfg, st)
		ts0 := binary.BigEndian.Uint32(first[4:8])
		if int32(ts0-lastLegacy) <= 0 {
			t.Fatalf("%s: timestamp went back on switch: %d -> %d", tc.mode, lastLegacy, ts0)
		}
		prev := ts0
		for i := 0; i < 2000; i++ {
			wire := mustWrap(t, key, []byte("x"), cfg, st)
			ts := binary.BigEndian.Uint32(wire[4:8])
			if int32(ts-prev) <= 0 {
				t.Fatalf("%s: timestamp not increasing in burst: %d -> %d", tc.mode, prev, ts)
			}
			prev = ts
		}
		start := time.Now()
		time.Sleep(200 * time.Millisecond)
		wire := mustWrap(t, key, []byte("x"), cfg, st)
		elapsed := time.Since(start).Seconds()
		ts := binary.BigEndian.Uint32(wire[4:8])
		got := float64(ts - ts0)
		want := tc.rate * elapsed
		if got < want*0.9 || got > tc.rate*(elapsed+0.2) {
			t.Fatalf("%s: timestamp advanced %v ticks over ~%.3fs, want about %v", tc.mode, got, elapsed, want)
		}
	}
}

func TestObfsExtensionNoncesNeverRepeat(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.EnableExtension()
	seen := map[string]bool{}
	for i := 0; i < 200000; i++ {
		wire := mustWrap(t, key, []byte("n"), cfg, st)
		n := string(obfsBuildNonce(cfg.SSRC, binary.BigEndian.Uint16(wire[2:4]), binary.BigEndian.Uint32(wire[4:8])))
		if seen[n] {
			t.Fatalf("nonce repeated at packet %d", i)
		}
		seen[n] = true
	}
}

func TestObfsExtensionStopsBeforeTimestampWrap(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.EnableExtension()
	st.mu.Lock()
	st.extStart = time.Now().Add(-time.Duration(extTimestampLimit/48000+1) * time.Second)
	st.mu.Unlock()
	if _, err := obfsWrapPacket(key, []byte("x"), cfg, st); !errors.Is(err, errObfsRekey) {
		t.Fatalf("err = %v, want errObfsRekey", err)
	}
}

func TestReplayWindow(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.EnableExtension()
	var w replayWindow
	var stream [][]byte
	for i := 0; i < 30000; i++ {
		wire := mustWrap(t, key, []byte("r"), cfg, st)
		stream = append(stream, wire)
		if !w.accept(wire) {
			t.Fatalf("fresh packet %d rejected", i)
		}
	}
	if w.accept(stream[len(stream)-1]) {
		t.Fatal("duplicate accepted")
	}
	if w.accept(stream[len(stream)-5000]) {
		t.Fatal("packet older than the window accepted")
	}
	var r replayWindow
	late := mustWrap(t, key, []byte("late"), cfg, st)
	for i := 0; i < 100; i++ {
		if !r.accept(mustWrap(t, key, []byte("r"), cfg, st)) {
			t.Fatalf("in-order packet %d rejected", i)
		}
	}
	if !r.accept(late) {
		t.Fatal("reordered packet inside the window rejected")
	}
	_, foreign, otherSt := testObfs(t, "audio")
	if r.accept(mustWrap(t, key, []byte("r"), foreign, otherSt)) {
		t.Fatal("packet with another SSRC accepted")
	}
}

func TestObfsUnwrapAcceptsLongerExtensionBlock(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	f, err := st.next(cfg.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 20)
	header[0] = 0x90
	header[1] = cfg.PayloadType
	binary.BigEndian.PutUint16(header[2:4], f.seq)
	binary.BigEndian.PutUint32(header[4:8], f.ts)
	binary.BigEndian.PutUint32(header[8:12], cfg.SSRC)
	copy(header[12:], []byte{0xbe, 0xde, 0x00, 0x01, 0x10, 0xaa, 0x00, 0x00})
	aead, _ := getAEAD(key)
	wire := aead.Seal(header, obfsBuildNonce(cfg.SSRC, f.seq, f.ts), []byte("one-word-ext"), header)
	plain := make([]byte, 64)
	m, err := obfsUnwrapPacket(key, wire, plain)
	if err != nil || string(plain[:m]) != "one-word-ext" {
		t.Fatalf("unwrap: %v %q", err, plain[:m])
	}
}

func newUDPPair(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestDirectConnSwitchesToExtensionWhenServerAnswersWithIt(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.OfferExtension()
	relay, server := newUDPPair(t)
	conn := &obfsDirectConn{relay: relay, peer: server.LocalAddr(), wrapKey: key, cfg: cfg, writeState: st}
	buf := make([]byte, 2048)
	readFromClient := func() []byte {
		t.Helper()
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), buf[:n]...)
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	first := readFromClient()
	if first[0]&0x10 != 0 || first[1]&0x80 == 0 {
		t.Fatalf("first packet must be legacy with marker, got % x", first[:2])
	}
	srvCfg, _ := NewObfsConfig("audio")
	srvSt, _ := NewObfsState()
	srvSt.EnableExtension()
	reply := mustWrap(t, key, []byte("welcome"), srvCfg, srvSt)
	if _, err := server.WriteTo(reply, relay.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = relay.SetReadDeadline(time.Now().Add(2 * time.Second))
	plain := make([]byte, 1600)
	m, err := conn.Read(plain)
	if err != nil || string(plain[:m]) != "welcome" {
		t.Fatalf("read: %v %q", err, plain[:m])
	}
	if _, err := conn.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	after := readFromClient()
	if after[0]&0x10 == 0 || after[1]&0x80 != 0 {
		t.Fatalf("client did not switch to extension format: % x", after[:2])
	}
}

func TestDirectConnStaysLegacyWithOldServer(t *testing.T) {
	key, cfg, st := testObfs(t, "audio")
	st.OfferExtension()
	relay, server := newUDPPair(t)
	conn := &obfsDirectConn{relay: relay, peer: server.LocalAddr(), wrapKey: key, cfg: cfg, writeState: st}
	srvCfg, _ := NewObfsConfig("audio")
	srvSt, _ := NewObfsState()
	buf := make([]byte, 2048)
	plain := make([]byte, 1600)
	for i := 0; i < 30; i++ {
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if buf[0]&0x10 != 0 {
			t.Fatalf("packet %d sent with extension to an old server", i)
		}
		if _, err := oldServerUnwrap(key, buf[:n], plain); err != nil {
			t.Fatalf("old server cannot read packet %d: %v", i, err)
		}
		if _, err := server.WriteTo(mustWrap(t, key, []byte("pong"), srvCfg, srvSt), relay.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		_ = relay.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Read(plain); err != nil {
			t.Fatal(err)
		}
	}
	if st.ExtensionEnabled() {
		t.Fatal("extension enabled without server support")
	}
}

var serverFixtures = map[string]string{
	"legacy": "a06f269022eff0ba0cde95d5f5744f1bcc80857a9721a7005a0f7d3a5f92ff83212052f93e7ebd5040178afef2f7b65335fbc5e58d674f2406c60d",
	"ext":    "b06f69b1e3c4f2d72bc61e43bede0002325133a05175eb005cf36054b9e49f4d50d4ae8ed813186085cc767234e9aa0ced60d0889ddef343127193c0b761de9ca4f9e4a4280f",
}

func TestObfsCrossModuleFixtures(t *testing.T) {
	key, err := deriveWrapKey("cross-module-password")
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 256)
	for name, hexWire := range serverFixtures {
		wire, err := hex.DecodeString(hexWire)
		if err != nil {
			t.Fatal(err)
		}
		m, err := obfsUnwrapPacket(key, wire, plain)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(plain[:m]) != "from-server:"+name {
			t.Fatalf("%s: payload %q", name, plain[:m])
		}
	}
	if os.Getenv("PRINT_OBFS_FIXTURES") == "" {
		return
	}
	cfg, _ := NewObfsConfig("audio")
	legacy, _ := NewObfsState()
	legacy.OfferExtension()
	ext, _ := NewObfsState()
	ext.EnableExtension()
	fmt.Printf("offer: %x\n", mustWrap(t, key, []byte("from-client:offer"), cfg, legacy))
	fmt.Printf("ext: %x\n", mustWrap(t, key, []byte("from-client:ext"), cfg, ext))
}
