import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/components/h1_only.dart';

void main() {
  Configuration config(String hosts) {
    final c = Configuration.fromJson(<String, dynamic>{});
    c.h1OnlyHosts = hosts.split(';').where((s) => s.trim().isNotEmpty).toList();
    return c;
  }

  test('exact host match', () {
    final c = config('jetstar.com');
    expect(H1Only.match(c, 'jetstar.com'), isTrue);
    expect(H1Only.match(c, 'booking.jetstar.com'), isFalse);
  });

  test('wildcard subdomain match', () {
    final c = config('*.jetstar.com');
    expect(H1Only.match(c, 'booking.jetstar.com'), isTrue);
    expect(H1Only.match(c, 'www.jetstar.com'), isTrue);
    expect(H1Only.match(c, 'jetstar.com'), isFalse, reason: '*.jetstar.com 不裸域名');
    expect(H1Only.match(c, 'notjetstar.com'), isFalse);
    expect(H1Only.match(c, 'deep.booking.jetstar.com'), isTrue);
  });

  test('bare star matches everything', () {
    final c = config('*');
    expect(H1Only.match(c, 'anything.example'), isTrue);
  });

  test('case insensitive', () {
    final c = config('*.JETSTAR.com');
    expect(H1Only.match(c, 'booking.Jetstar.Com'), isTrue);
  });

  test('null / empty host never matches', () {
    final c = config('*.jetstar.com');
    expect(H1Only.match(c, null), isFalse);
    expect(H1Only.match(c, ''), isFalse);
  });

  test('empty pattern list never matches', () {
    final c = config('');
    expect(H1Only.match(c, 'booking.jetstar.com'), isFalse);
  });

  test('multiple patterns', () {
    final c = config('*.jetstar.com;example.org');
    expect(H1Only.match(c, 'booking.jetstar.com'), isTrue);
    expect(H1Only.match(c, 'example.org'), isTrue);
    expect(H1Only.match(c, 'other.org'), isFalse);
  });

  test('config json roundtrip persists h1OnlyHosts', () {
    final map = <String, dynamic>{
      'port': 8877,
      'enabledHttp2': true,
      'h1OnlyHosts': ['*.jetstar.com'],
    };
    final c = Configuration.fromJson(map);
    expect(c.h1OnlyHosts, ['*.jetstar.com']);
    expect(c.toJson()['h1OnlyHosts'], ['*.jetstar.com']);
  });

  test('missing key in old config yields empty list', () {
    final c = Configuration.fromJson(<String, dynamic>{'port': 8877});
    expect(c.h1OnlyHosts, isEmpty);
  });
}
