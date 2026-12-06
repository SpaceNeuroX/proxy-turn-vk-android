package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dtlsnet "github.com/pion/dtls/v3/pkg/net"
	pionudp "github.com/pion/transport/v4/udp"
	"golang.org/x/crypto/chacha20poly1305"
)

// ==================== RTP Обфускация ====================

type ObfsConfig struct {
	SSRC        uint32
	PayloadType uint8
	PaddingMax  int
}

var aeadCache sync.Map
var wrapCredentialBindings sync.Map

const (
	replayWindowPackets    = uint64(4096)
	replayWindowMaxEntries = 8192
	extTimestampLimit      = uint32(1 << 31)
)

var errObfsRekey = errors.New("obfs: RTP timestamp exhausted, reconnect required")

type replayWindow struct {
	mu          sync.Mutex
	seen        map[[12]byte]uint64
	ssrc        uint32
	highest     uint64
	initialized bool
}

func (w *replayWindow) accept(wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy {
		return false
	}
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	var nonce [12]byte
	copy(nonce[:], obfsBuildNonce(ssrc, seq, ts))
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.initialized {
		w.ssrc = ssrc
		w.highest = 1<<32 | uint64(seq)
		w.seen = make(map[[12]byte]uint64, 4096)
		w.initialized = true
	} else if w.ssrc != ssrc {
		return false
	}
	if _, exists := w.seen[nonce]; exists {
		return false
	}
	index := w.highest&^0xffff | uint64(seq)
	if index+(1<<15) < w.highest {
		index += 1 << 16
	} else if index > w.highest+(1<<15) {
		index -= 1 << 16
	}
	if index+replayWindowPackets < w.highest {
		return false
	}
	if index > w.highest {
		w.highest = index
	}
	if len(w.seen) >= replayWindowMaxEntries {
		cutoff := w.highest - replayWindowPackets
		for value, packetIndex := range w.seen {
			if packetIndex < cutoff {
				delete(w.seen, value)
			}
		}
		if len(w.seen) >= replayWindowMaxEntries {
			return false
		}
	}
	w.seen[nonce] = index
	return true
}

func getAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes", wrapKeyLen)
	}
	keyStr := string(key)
	if val, ok := aeadCache.Load(keyStr); ok {
		return val.(cipher.AEAD), nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	aeadCache.Store(keyStr, aead)
	return aead, nil
}

func evictAEAD(key []byte) {
	if len(key) == wrapKeyLen {
		aeadCache.Delete(string(key))
	}
}

type ObfsState struct {
	mu       sync.Mutex
	initSeq  uint16
	initTs   uint32
	count    uint64
	ext      bool
	extBase  uint32
	extStart time.Time
	extLast  int64
	lastTs   uint32
	twcc     uint16
}

func NewObfsConfig(mode string) (*ObfsConfig, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	pt := uint8(111)
	pad := 24
	if strings.EqualFold(strings.TrimSpace(mode), "video") {
		pt = 96
		pad = 60
	}
	return &ObfsConfig{
		SSRC:        binary.BigEndian.Uint32(buf[:]),
		PayloadType: pt,
		PaddingMax:  pad,
	}, nil
}

func NewObfsState() (*ObfsState, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	initTs := binary.BigEndian.Uint32(buf[2:6])
	return &ObfsState{
		initSeq: binary.BigEndian.Uint16(buf[0:2]),
		initTs:  initTs,
		lastTs:  initTs,
		twcc:    binary.BigEndian.Uint16(buf[6:8]),
	}, nil
}

func (s *ObfsState) EnableExtension() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ext {
		return
	}
	s.ext = true
	s.extBase = s.lastTs + 1
	s.extStart = time.Now()
	s.extLast = -1
}

func (s *ObfsState) ExtensionEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ext
}

type rtpFields struct {
	seq  uint16
	ts   uint32
	ext  bool
	abs  uint32
	twcc uint16
}

func (s *ObfsState) next(payloadType uint8) (rtpFields, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.count
	s.count++
	f := rtpFields{seq: s.initSeq + uint16(c)}
	if !s.ext {
		f.ts = s.initTs + uint32(c)*960 + uint32(c>>16)
		s.lastTs = f.ts
		return f, nil
	}
	progress := int64(rtpTicks(time.Since(s.extStart), payloadType))
	if progress <= s.extLast {
		progress = s.extLast + 1
	}
	if progress >= int64(extTimestampLimit) {
		return f, errObfsRekey
	}
	s.extLast = progress
	ts := s.extBase + uint32(progress)
	s.lastTs = ts
	f.ts = ts
	f.ext = true
	f.abs = absSendTime(time.Now())
	f.twcc = s.twcc
	s.twcc++
	return f, nil
}

func rtpTicks(elapsed time.Duration, payloadType uint8) uint64 {
	rate := uint64(48000)
	if payloadType == 96 {
		rate = 90000
	}
	secs := uint64(elapsed / time.Second)
	nanos := uint64(elapsed % time.Second)
	return secs*rate + nanos*rate/uint64(time.Second)
}

func absSendTime(t time.Time) uint32 {
	frac := uint64(t.Nanosecond()) << 18 / uint64(time.Second)
	return uint32(uint64(t.Unix())<<18|frac) & 0xffffff
}

func obfsBuildNonce(ssrc uint32, seq uint16, ts uint32) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[0:4], ssrc)
	binary.BigEndian.PutUint16(n[4:6], seq)
	binary.BigEndian.PutUint32(n[8:12], ts)
	return n
}

const (
	rtpHeaderLenFull   = 24
	rtpHeaderLenLegacy = 12
)

func putRTPHeader(out []byte, f rtpFields, cfg *ObfsConfig) int {
	out[0] = 0x80 | 0x20
	out[1] = cfg.PayloadType & 0x7F
	binary.BigEndian.PutUint16(out[2:4], f.seq)
	binary.BigEndian.PutUint32(out[4:8], f.ts)
	binary.BigEndian.PutUint32(out[8:12], cfg.SSRC)
	if !f.ext {
		return rtpHeaderLenLegacy
	}
	out[0] |= 0x10
	out[12], out[13], out[14], out[15] = 0xbe, 0xde, 0x00, 0x02
	out[16] = 0x32
	out[17], out[18], out[19] = byte(f.abs>>16), byte(f.abs>>8), byte(f.abs)
	out[20] = 0x51
	binary.BigEndian.PutUint16(out[21:23], f.twcc)
	out[23] = 0
	return rtpHeaderLenFull
}

func rtpHeaderLength(wire []byte) (int, error) {
	if wire[0]&0x10 == 0 {
		return rtpHeaderLenLegacy, nil
	}
	if len(wire) < rtpHeaderLenLegacy+4 {
		return 0, errors.New("obfs: packet too short for declared extension")
	}
	return rtpHeaderLenLegacy + 4 + 4*int(binary.BigEndian.Uint16(wire[14:16])), nil
}

func obfsPeerWantsExtension(wire []byte) bool {
	return len(wire) > 1 && (wire[0]&0x10 != 0 || wire[1]&0x80 != 0)
}

// obfsWrapPacket упаковывает payload в RTP-obfs кадр. dst переиспользуется
// как выходной буфер, если его вместимости хватает (передайте nil, чтобы
// всегда аллоцировать новый — используется клиентской стороной go_client,
// отдельным модулем, где эта функция не переиспользуется построчно).
func obfsWrapPacket(key, payload []byte, cfg *ObfsConfig, state *ObfsState, dst []byte) ([]byte, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(payload) == 0 {
		return nil, errors.New("obfs: empty payload")
	}
	f, err := state.next(cfg.PayloadType)
	if err != nil {
		return nil, err
	}
	nonce := obfsBuildNonce(cfg.SSRC, f.seq, f.ts)
	padRand := 0
	if cfg.PaddingMax > 0 {
		var rndBuf [1]byte
		if _, err := rand.Read(rndBuf[:]); err != nil {
			return nil, fmt.Errorf("obfs: padding random: %w", err)
		}
		padRand = int(rndBuf[0]) % cfg.PaddingMax
	}
	padTotal := padRand + 1
	headerLen := rtpHeaderLenLegacy
	if f.ext {
		headerLen = rtpHeaderLenFull
	}
	outLen := headerLen + len(payload) + chacha20poly1305.Overhead + padTotal
	out := dst
	if cap(out) < outLen {
		out = make([]byte, outLen)
	} else {
		out = out[:outLen]
	}

	putRTPHeader(out, f, cfg)

	aead, err := getAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("obfs: cipher init: %w", err)
	}
	sealed := aead.Seal(out[headerLen:headerLen], nonce, payload, out[:headerLen])
	padStart := headerLen + len(sealed)
	if padRand > 0 {
		if _, err := rand.Read(out[padStart : padStart+padRand]); err != nil {
			return nil, fmt.Errorf("obfs: padding bytes: %w", err)
		}
	}
	out[outLen-1] = byte(padTotal)
	return out, nil
}

func obfsUnwrapPacket(key, wire, dst []byte) (int, error) {
	if len(key) != wrapKeyLen {
		return 0, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(wire) < rtpHeaderLenLegacy+1 {
		return 0, errors.New("obfs: packet too short")
	}
	if (wire[0] >> 6) != 2 {
		return 0, errors.New("obfs: not RTP v2")
	}
	headerLen, err := rtpHeaderLength(wire)
	if err != nil {
		return 0, err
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
	ciphertextLen := payloadEnd - headerLen
	if ciphertextLen <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no payload")
	}
	if ciphertextLen-chacha20poly1305.Overhead > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}
	nonce := obfsBuildNonce(ssrc, seq, ts)
	aead, err := getAEAD(key)
	if err != nil {
		return 0, fmt.Errorf("obfs: cipher init: %w", err)
	}
	plain, err := aead.Open(dst[:0], nonce, wire[headerLen:payloadEnd], wire[:headerLen])
	if err != nil {
		return 0, fmt.Errorf("obfs: auth: %w", err)
	}
	return len(plain), nil
}
func obfsIsRTPPacket(wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy+1 {
		return false
	}
	if (wire[0] >> 6) != 2 {
		return false
	}
	pt := wire[1] & 0x7F
	return pt == 111 || pt == 96
}

// socketBufSize — размер SO_RCVBUF/SO_SNDBUF на общем UDP-сокете листенера.
// Без явной установки сокет сидит на дефолте ядра (обычно ~212KB), хотя
// net.core.rmem_max/wmem_max уже подняты sysctl'ом (см. enableBBR). При
// сотнях одновременных клиентов на одном сокете дефолтный буфер — источник
// молчаливых ENOBUFS-дропов под всплеском нагрузки.
const socketBufSize = 8 * 1024 * 1024

// listenWrapped поднимает UDP-листенер с RTP-obfs. name — "dtls", "direct"
// или "raw": попадает в ответы на диагностические пробы и в журнал.
func listenWrapped(name string, addr *net.UDPAddr, keys *wrapKeyStore) (dtlsnet.PacketListener, error) {
	if keys == nil || keys.Count() == 0 {
		return nil, errors.New("wrap: no active keys")
	}
	lc := pionudp.ListenConfig{ReadBufferSize: socketBufSize, WriteBufferSize: socketBufSize}
	inner, err := lc.Listen("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("wrap: udp listen: %w", err)
	}
	return &wrapPacketListener{
		inner: dtlsnet.PacketListenerFromListener(inner),
		keys:  keys,
		name:  name,
	}, nil
}

type wrapPacketListener struct {
	inner dtlsnet.PacketListener
	keys  *wrapKeyStore
	name  string
}

func (l *wrapPacketListener) Accept() (net.PacketConn, net.Addr, error) {
	pc, addr, err := l.inner.Accept()
	if err != nil {
		return pc, addr, err
	}
	return &wrapPacketConn{inner: pc, keys: l.keys, listener: l.name}, addr, nil
}

func (l *wrapPacketListener) Close() error   { return l.inner.Close() }
func (l *wrapPacketListener) Addr() net.Addr { return l.inner.Addr() }

type wrapPacketConn struct {
	inner     net.PacketConn
	keys      *wrapKeyStore
	listener  string // dtls / direct / raw — см. listenWrapped
	key       []byte
	keyID     string
	bindingID string
	selected  int32
	authLog   int32
	obfsCfg   *ObfsConfig
	obfsWrite *ObfsState
	replay    replayWindow
	peerExt   int32
}

func wrapConnectionBindingID(local, remote net.Addr) string {
	if local == nil || remote == nil {
		return ""
	}
	return local.String() + "|" + remote.String()
}

func connectionCredentialMatches(conn net.Conn, password string) bool {
	if conn == nil || password == "" {
		return false
	}
	id := wrapConnectionBindingID(conn.LocalAddr(), conn.RemoteAddr())
	value, ok := wrapCredentialBindings.Load(id)
	return ok && value == "pass:"+wrapKeyID(password)
}

// wrapReadBufPool — промежуточный буфер под RTP-заголовок+AEAD-тег+padding
// поверх p (см. ReadFrom ниже). Раньше аллоцировался заново на КАЖДЫЙ входящий
// пакет — при сотнях клиентов и тысячах pps это заметное GC-давление в
// downlink-пути. p приходит из bufPool (1600 байт, см. handleConn/handleConnRaw),
// поэтому 1700 с запасом хватает под len(p)+80.
var wrapReadBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 1800)
		return &b
	},
}

func (c *wrapPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := wrapReadBufPool.Get().(*[]byte)
	defer wrapReadBufPool.Put(bufPtr)
	need := len(p) + 128
	if cap(*bufPtr) < need {
		*bufPtr = make([]byte, need)
	}
	buf := (*bufPtr)[:need]
	n, addr, err := c.inner.ReadFrom(buf)
	if err != nil {
		return 0, addr, err
	}
	raw := buf[:n]

	if atomic.LoadInt32(&c.selected) == 0 {
		key, keyID, m, uErr := c.keys.Unwrap(raw, p)
		if uErr != nil {
			// Проба ключом диагностики сервера (см. netdiag.go): отвечаем и
			// закрываем соединение, сессию по этому ключу не открываем.
			if serverDiag.tryDiagKey(c, raw, p, addr) {
				return 0, addr, errDiagnosticProbe
			}
			if obfsIsRTPPacket(raw) {
				serverDiag.noteAuthFailure(c.listener, addr)
			}
			if atomic.CompareAndSwapInt32(&c.authLog, 0, 1) {
				log.Printf("[WRAP] Отказ: RTP AEAD auth failed from %s (keys=%d)", addr.String(), c.keys.Count())
			}
			return 0, addr, uErr
		}
		if req, ok := parseDiagRequest(p[:m]); ok {
			// Проба ключом пароля: пароль верный, сообщаем его статус.
			serverDiag.answerDiagProbe(c, raw, req, key, keyID, addr)
			zeroBytes(key)
			return 0, addr, errDiagnosticProbe
		}
		cfg, cfgErr := NewObfsConfig("audio")
		if cfgErr != nil {
			return 0, addr, fmt.Errorf("wrap: random config: %w", cfgErr)
		}
		writeState, stateErr := NewObfsState()
		if stateErr != nil {
			return 0, addr, fmt.Errorf("wrap: random state: %w", stateErr)
		}
		c.key = append([]byte(nil), key...) // Клонируем ключ в независимую память!
		c.keyID = keyID
		c.bindingID = wrapConnectionBindingID(c.LocalAddr(), addr)
		wrapCredentialBindings.Store(c.bindingID, keyID)
		c.obfsCfg = cfg
		if len(raw) > 1 {
			c.obfsCfg.PayloadType = raw[1] & 0x7F
			if c.obfsCfg.PayloadType == 96 {
				c.obfsCfg.PaddingMax = 60
			}
		}
		c.obfsWrite = writeState
		atomic.StoreInt32(&c.selected, 1)
		if !c.replay.accept(raw) {
			return 0, addr, errors.New("wrap: replay")
		}
		c.notePeerExtension(raw)
		if atomic.CompareAndSwapInt32(&c.authLog, 0, 1) {
			log.Printf("[WRAP] OK: ключ выбран для %s (keys=%d)", addr.String(), c.keys.Count())
		}
		return m, addr, nil
	}

	m, uErr := obfsUnwrapPacket(c.key, raw, p)
	if uErr != nil {
		// Если расшифровка старым ключом провалилась — возможно, пароль обновился!
		// Пробуем пере-верифицировать пакет по всем активным ключам
		key, keyID, m2, uErr2 := c.keys.Unwrap(raw, p)
		if uErr2 == nil {
			if !bytes.Equal(key, c.key) {
				c.replay = replayWindow{}
			}
			if !c.replay.accept(raw) {
				return 0, addr, errors.New("wrap: replay")
			}
			cfg, cfgErr := NewObfsConfig("audio")
			if cfgErr != nil {
				return 0, addr, fmt.Errorf("wrap: random config: %w", cfgErr)
			}
			writeState, stateErr := NewObfsState()
			if stateErr != nil {
				return 0, addr, fmt.Errorf("wrap: random state: %w", stateErr)
			}
			c.key = append([]byte(nil), key...) // На лету обновляем ключ сессии!
			c.keyID = keyID
			c.bindingID = wrapConnectionBindingID(c.LocalAddr(), addr)
			wrapCredentialBindings.Store(c.bindingID, keyID)
			c.obfsCfg = cfg
			if len(raw) > 1 {
				c.obfsCfg.PayloadType = raw[1] & 0x7F
				if c.obfsCfg.PayloadType == 96 {
					c.obfsCfg.PaddingMax = 60
				}
			}
			c.obfsWrite = writeState
			c.notePeerExtension(raw)
			log.Printf("[WRAP] Обновлен ключ на лету для %s (пароль изменился/обновился)", addr.String())
			return m2, addr, nil
		}
		return 0, addr, fmt.Errorf("obfs unwrap: %w", uErr)
	}
	if !c.replay.accept(raw) {
		return 0, addr, errors.New("wrap: replay")
	}
	c.notePeerExtension(raw)
	return m, addr, nil
}

func (c *wrapPacketConn) notePeerExtension(raw []byte) {
	if obfsPeerWantsExtension(raw) {
		atomic.StoreInt32(&c.peerExt, 1)
	}
}

func (c *wrapPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if atomic.LoadInt32(&c.selected) == 0 || len(c.key) != wrapKeyLen {
		return 0, errors.New("wrap: key not selected")
	}
	if c.obfsCfg == nil || c.obfsWrite == nil {
		cfg, cfgErr := NewObfsConfig("audio")
		if cfgErr != nil {
			return 0, fmt.Errorf("wrap: random config: %w", cfgErr)
		}
		writeState, stateErr := NewObfsState()
		if stateErr != nil {
			return 0, fmt.Errorf("wrap: random state: %w", stateErr)
		}
		c.obfsCfg = cfg
		c.obfsWrite = writeState
	}
	if atomic.LoadInt32(&c.peerExt) == 1 {
		c.obfsWrite.EnableExtension()
	}
	bufPtr := wrapReadBufPool.Get().(*[]byte)
	defer wrapReadBufPool.Put(bufPtr)
	wrapped, wErr := obfsWrapPacket(c.key, p, c.obfsCfg, c.obfsWrite, *bufPtr)
	if wErr != nil {
		return 0, fmt.Errorf("obfs wrap: %w", wErr)
	}
	if _, err := c.inner.WriteTo(wrapped, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wrapPacketConn) Close() error {
	if c.bindingID != "" {
		wrapCredentialBindings.Delete(c.bindingID)
	}
	evikey := c.key
	c.key = nil
	zeroBytes(evikey)
	return c.inner.Close()
}
func (c *wrapPacketConn) LocalAddr() net.Addr                { return c.inner.LocalAddr() }
func (c *wrapPacketConn) SetDeadline(t time.Time) error      { return c.inner.SetDeadline(t) }
func (c *wrapPacketConn) SetReadDeadline(t time.Time) error  { return c.inner.SetReadDeadline(t) }
func (c *wrapPacketConn) SetWriteDeadline(t time.Time) error { return c.inner.SetWriteDeadline(t) }
