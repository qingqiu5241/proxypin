import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/channel/channel_context.dart';

void main() {
  test('connection window never exceeds the 31-bit maximum', () {
    final context = ChannelContext();
    final initialRoom = ChannelContext.http2MaxWindowSize - 65535;

    expect(context.reserveClientHttp2Window(initialRoom), initialRoom);
    expect(context.reserveClientHttp2Window(0x00ffffff), 0);

    context.noteClientHttp2Data(1000);
    expect(context.reserveClientHttp2Window(0x00ffffff), 1000);
    expect(context.reserveClientHttp2Window(1), 0);
  });
}
