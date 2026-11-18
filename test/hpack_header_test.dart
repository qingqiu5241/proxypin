import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/http/h2/hpack/hpack.dart';

void main() {
  test('HPACK header preserves non-ASCII octets', () {
    final header = Header(latin1.encode('x-value'), [0xe5, 0x80, 0xbc]);

    expect(header.valueString.codeUnits, [0xe5, 0x80, 0xbc]);
  });

  test('header encoding does not throw on CR or non-latin1 text', () {
    final header = Header.ascii('X-Swap-Error', 'errno = 2\r\n系统找不到指定的文件');

    expect(header.nameString, 'x-swap-error');
    expect(header.valueString, 'errno = 2${'?' * '系统找不到指定的文件'.length}');
    expect(header.value, isNot(contains(0x0d)));
    expect(header.value, isNot(contains(0x0a)));
  });
}
