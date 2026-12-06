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

var clientFixtures = map[string]string{
	"offer": "a0efa37e0d507840bc3216f708a59042ffacf15a5e7f287c31726b16bfad225f458350adc8746ca4ce76bde39f01",
	"ext":   "b06fb19a03cddd25bc3216f7bede00023266f2155171cc007eafb990b4ea0497b80d7bb6ec4ac755a3dad71986ba255be27ee18ac14f7bd13c03",
}

func oldClientUnwrap(key, wire, dst []byte) (int, error) {
	if len(wire) < 13 {
		return 0, errors.New("obfs: packet too short")
	}
	if (wire[0] >> 6) != 2 {
		return 0, errors.New("obfs: not RTP v2")
	}
	headerLen := 12
	if wire[0]&0x10 != 0 {
		headerLen = 24
	}
	if len(wire) < headerLen+1 {
		return 0, errors.New("obfs: packet too short for declared extension")
	}
	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-headerLen {
			return 0, fmt.Errorf("obfs: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}
	if payloadEnd-headerLen <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no payload")
	}
	aead, err := getAEAD(key)
	if err != nil {
		return 0, err
	}
	plain, err := aead.Open(dst[:0], obfsBuildNonce(ssrc, seq, ts), wire[headerLen:payloadEnd], wire[:headerLen])
	if err != nil {
		return 0, err
	}
	return len(plain), nil
}

func sealLegacy(t *testing.T, key, payload []byte, cfg *ObfsConfig, st *ObfsState, marker bool) []byte {
	t.Helper()
	f, err := st.next(cfg.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, rtpHeaderLenLegacy)
	putRTPHeader(header, f, cfg)
	header[0] &^= 0x20
	if marker {
		header[1] |= 0x80
	}
	aead, err := getAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(header, obfsBuildNonce(cfg.SSRC, f.seq, f.ts), payload, header)
}

func TestServerReadsClientFixtures(t *testing.T) {
	key, err := deriveWrapKey("cross-module-password")
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 256)
	for name, h := range clientFixtures {
		wire, _ := hex.DecodeString(h)
		m, err := obfsUnwrapPacket(key, wire, plain)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(plain[:m]) != "from-client:"+name {
			t.Fatalf("%s: payload %q", name, plain[:m])
		}
		if !obfsPeerWantsExtension(wire) {
			t.Fatalf("%s: new client packet must signal extension support", name)
		}
	}
	if os.Getenv("PRINT_OBFS_FIXTURES") == "" {
		return
	}
	for _, name := range []string{"legacy", "ext"} {
		cfg, _ := NewObfsConfig("audio")
		st, _ := NewObfsState()
		if name == "ext" {
			st.EnableExtension()
		}
		wire, err := obfsWrapPacket(key, []byte("from-server:"+name), cfg, st, nil)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("%s: %x\n", name, wire)
	}
}

func TestServerExtensionPacketsReadableByReleasedClients(t *testing.T) {
	key, _ := deriveWrapKey("released-client")
	cfg, _ := NewObfsConfig("video")
	st, _ := NewObfsState()
	st.EnableExtension()
	plain := make([]byte, 2048)
	for i := 0; i < 1000; i++ {
		payload := bytes.Repeat([]byte{byte(i)}, 1+i%1500)
		wire, err := obfsWrapPacket(key, payload, cfg, st, nil)
		if err != nil {
			t.Fatal(err)
		}
		m, err := oldClientUnwrap(key, wire, plain)
		if err != nil || !bytes.Equal(plain[:m], payload) {
			t.Fatalf("packet %d: released client cannot read it: %v", i, err)
		}
	}
}

type echoServer struct {
	addr *net.UDPAddr
	key  []byte
}

func startEchoServer(t *testing.T) *echoServer {
	t.Helper()
	keys := newWrapKeyStore()
	if err := keys.SetPasswords("echo-main", nil); err != nil {
		t.Fatal(err)
	}
	key, _ := deriveWrapKey("echo-main")
	ln, err := listenWrapped("direct", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}, keys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			pc, _, err := ln.Accept()
			if err != nil {
				return
			}
			go func(pc net.PacketConn) {
				defer pc.Close()
				buf := make([]byte, 1600)
				for {
					_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
					n, addr, err := pc.ReadFrom(buf)
					if err != nil {
						if errors.Is(err, net.ErrClosed) || isTimeout(err) {
							return
						}
						continue
					}
					if _, err := pc.WriteTo(buf[:n], addr); err != nil {
						return
					}
				}
			}(pc)
		}
	}()
	return &echoServer{addr: ln.Addr().(*net.UDPAddr), key: key}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func exchange(t *testing.T, c *net.UDPConn, srv *echoServer, wire []byte) []byte {
	t.Helper()
	if _, err := c.WriteToUDP(wire, srv.addr); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no echo: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func dialEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestServerAnswersOfferingClientWithExtension(t *testing.T) {
	srv := startEchoServer(t)
	c := dialEcho(t)
	cfg, _ := NewObfsConfig("audio")
	st, _ := NewObfsState()
	plain := make([]byte, 2048)

	reply := exchange(t, c, srv, sealLegacy(t, srv.key, []byte("hello"), cfg, st, true))
	if reply[0]&0x10 == 0 {
		t.Fatalf("server answered offering client without extension: % x", reply[:2])
	}
	if reply[1]&0x80 != 0 {
		t.Fatalf("server reply carries marker: % x", reply[:2])
	}
	m, err := obfsUnwrapPacket(srv.key, reply, plain)
	if err != nil || string(plain[:m]) != "hello" {
		t.Fatalf("echo: %v %q", err, plain[:m])
	}

	st.EnableExtension()
	for i := 0; i < 200; i++ {
		payload := []byte(fmt.Sprintf("ext-%d", i))
		wire, err := obfsWrapPacket(srv.key, payload, cfg, st, nil)
		if err != nil {
			t.Fatal(err)
		}
		reply := exchange(t, c, srv, wire)
		if reply[0]&0x10 == 0 {
			t.Fatalf("reply %d lost extension", i)
		}
		m, err := obfsUnwrapPacket(srv.key, reply, plain)
		if err != nil || string(plain[:m]) != string(payload) {
			t.Fatalf("reply %d: %v %q", i, err, plain[:m])
		}
	}
}

func TestServerKeepsLegacyFormatForOldClients(t *testing.T) {
	srv := startEchoServer(t)
	c := dialEcho(t)
	cfg, _ := NewObfsConfig("audio")
	st, _ := NewObfsState()
	plain := make([]byte, 2048)
	for i := 0; i < 50; i++ {
		payload := []byte(fmt.Sprintf("old-%d", i))
		wire, err := obfsWrapPacket(srv.key, payload, cfg, st, nil)
		if err != nil {
			t.Fatal(err)
		}
		reply := exchange(t, c, srv, wire)
		if reply[0]&0x10 != 0 || reply[1]&0x80 != 0 {
			t.Fatalf("reply %d changed format for an old client: % x", i, reply[:2])
		}
		m, err := oldClientUnwrap(srv.key, reply, plain)
		if err != nil || string(plain[:m]) != string(payload) {
			t.Fatalf("reply %d: %v %q", i, err, plain[:m])
		}
	}
}

func TestServerReplayWindowHandlesClockTimestamps(t *testing.T) {
	key, _ := deriveWrapKey("replay")
	cfg, _ := NewObfsConfig("audio")
	st, _ := NewObfsState()
	st.EnableExtension()
	var w replayWindow
	var last []byte
	for i := 0; i < 30000; i++ {
		wire, err := obfsWrapPacket(key, []byte("r"), cfg, st, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !w.accept(wire) {
			t.Fatalf("packet %d rejected", i)
		}
		last = wire
	}
	if w.accept(last) {
		t.Fatal("duplicate accepted")
	}
}
