//go:build !windows

package bridge

import (
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/proxy/tun"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func validatePlatformInboundType(string) error {
	return nil
}

func validatePlatformInboundProxySettings(proxyType string, settings proto.Message) error {
	if proxyType != profileInboundTUN {
		return nil
	}
	if _, ok := settings.(*tun.Config); !ok {
		return status.Error(codes.InvalidArgument, "invalid TUN inbound settings")
	}
	return nil
}

func validatePlatformInboundSniffing(proxyType string, sniffing *proxyman.SniffingConfig) error {
	if proxyType == profileInboundTUN && (sniffing == nil || !sniffing.GetEnabled()) {
		return status.Error(codes.FailedPrecondition, "TUN inbound requires sniffing to route by domain")
	}
	return nil
}

func validatePlatformInboundReceiver(proxyType string, receiver *proxyman.ReceiverConfig) error {
	if proxyType == profileInboundTUN &&
		(receiver.GetListen() != nil || receiver.GetPortList() != nil && len(receiver.GetPortList().GetRange()) != 0) {
		return status.Error(codes.FailedPrecondition, "TUN inbound cannot configure a listener address or port")
	}
	return nil
}
