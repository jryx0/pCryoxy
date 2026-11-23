//go:build windows

package bridge

import (
	"github.com/xtls/xray-core/app/proxyman"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func validatePlatformInboundType(proxyType string) error {
	if proxyType == profileInboundTUN {
		return status.Error(codes.FailedPrecondition, "unsupported inbound proxy type")
	}
	return nil
}

func validatePlatformInboundProxySettings(string, proto.Message) error {
	return nil
}

func validatePlatformInboundSniffing(string, *proxyman.SniffingConfig) error {
	return nil
}

func validatePlatformInboundReceiver(string, *proxyman.ReceiverConfig) error {
	return nil
}
