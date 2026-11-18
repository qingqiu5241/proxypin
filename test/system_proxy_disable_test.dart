import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('turning off system proxy does not install externalProxy', () {
    final src = File('lib/network/bin/server.dart').readAsStringSync();
    expect(src.contains('setSystemProxy(externalProxy'), isFalse);
    expect(src.contains('_systemProxyApplied'), isTrue);
  });

  test('windows disable notifies WinINET via cleanSystemProxy', () {
    final src = File('lib/network/util/system_proxy.dart').readAsStringSync();
    final windows = src.split('class WindowsSystemProxy').last.split('class LinuxSystemProxy').first;
    expect(windows.contains('cleanSystemProxy()'), isTrue);
  });
}
