package main

const (
	wgIfaceName           = "wdtt0"
	wgServerAddr          = "10.66.66.1"
	wgServerCIDR          = wgServerAddr + "/16"
	defaultInternalWGPort = 56001
	wgMTU                 = 1280
	keepalive             = 25

	// Raw-IP роутер (без WireGuard) — отдельный TUN/подсеть/NAT, полностью
	// параллельно WG-пути. Подсеть намеренно не пересекается с wgServerCIDR.
	rawIfaceName  = "wdttraw0"
	rawServerAddr = "10.70.66.1"
	rawServerCIDR = rawServerAddr + "/16"
	// Raw-режим не несёт WG data header (~32 байта) — только RTP-obfs (24 байта
	// заголовок с расширениями + 16 байт AEAD tag, крупные пакеты без padding)
	// и TURN ChannelData (4 байта). С MTU=1280 пакет до TURN занимает не больше
	// 1352 байт вместе с IP/UDP — размер, близкий к пакетам настоящего WebRTC.
	// Ниже 1280 нельзя: это минимум для IPv6 и QUIC.
	rawMTU = 1280
)

var dns = "8.8.8.8"
