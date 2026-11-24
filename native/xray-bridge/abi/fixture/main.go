package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

func main() {
	if len(os.Args) != 2 {
		panic("fixture directory argument required")
	}
	root := os.Args[1]
	if err := os.Mkdir(root, 0700); err != nil {
		panic(err)
	}
	geoDir := filepath.Join(root, "geo")
	if err := os.Mkdir(geoDir, 0700); err != nil {
		panic(err)
	}

	files := map[string]proto.Message{
		"geoip.dat": &geodata.GeoIPList{Entry: []*geodata.GeoIP{{
			Code: "TEST",
			Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 1}, Prefix: 32}},
		}}},
		"geosite.dat": &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{
			Code:   "TEST",
			Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "abi.invalid"}},
		}}},
	}
	var manifest [96]byte
	for index, name := range []string{"geoip.dat", "geosite.dat"} {
		data, err := proto.Marshal(files[name])
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(geoDir, name), data, 0600); err != nil {
			panic(err)
		}
		digest := sha256.Sum256(data)
		copy(manifest[index*32:(index+1)*32], digest[:])
	}

	config := &core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&dns.Config{NameServer: []*dns.NameServer{{
			Address: &xnet.Endpoint{Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: "localhost"}}},
		}}}),
		serial.ToTypedMessage(&router.Config{}),
	}, Outbound: []*core.OutboundHandlerConfig{
		{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})},
		{Tag: "sys/direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{DomainStrategy: internet.DomainStrategy_AS_IS})},
	}}
	configBytes, err := proto.Marshal(config)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.pb"), configBytes, 0600); err != nil {
		panic(err)
	}

	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	ticketDigest := sha256.Sum256([]byte(token))
	copy(manifest[64:], ticketDigest[:])
	if err := os.WriteFile(filepath.Join(root, "manifest.bin"), manifest[:], 0600); err != nil {
		panic(err)
	}

	rejected, err := proto.Marshal(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage(&router.Config{}),
	}})
	if err != nil {
		panic(err)
	}
	if len(rejected) == 0 {
		panic(errors.New("rejected profile fixture unexpectedly empty"))
	}
	if err := os.WriteFile(filepath.Join(root, "rejected.pb"), rejected, 0600); err != nil {
		panic(err)
	}
}
