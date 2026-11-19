import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/util/real_dns.dart';

void main() {
  test('198.18.0.0/15 is fake-ip, public addresses are not', () {
    expect(RealDns.isFakeIp(InternetAddress('198.18.1.179')), isTrue);
    expect(RealDns.isFakeIp(InternetAddress('198.19.255.1')), isTrue);
    expect(RealDns.isFakeIp(InternetAddress('104.18.14.84')), isFalse);
    expect(RealDns.isFakeIp(InternetAddress('2606:4700::6812:1192')), isFalse);
  });

  test('DoH parser keeps real AAAA and drops fake-ip answers', () {
    const body = '''
{"Status":0,"Answer":[
  {"name":"brunhild.challenges.cloudflare.com","type":1,"TTL":1,"data":"198.18.1.179"},
  {"name":"brunhild.challenges.cloudflare.com","type":28,"TTL":1,"data":"2606:4700::6812:1192"}
]}''';

    final addresses = RealDns.parseAnswers(body);

    expect(addresses.map((address) => address.address), ['2606:4700::6812:1192']);
  });

  test('cloudflare IPv6-only hosts can be pinned to a reachable edge', () {
    expect(RealDns.isCloudflareHost('brunhild.challenges.cloudflare.com'), isTrue);
    expect(RealDns.isCloudflareHost('kktix.com'), isFalse);
    expect(RealDns.isCloudflareChallengeHost('brunhild.challenges.cloudflare.com'), isTrue);
    expect(RealDns.isCloudflareChallengeHost('challenges.cloudflare.com'), isTrue);
    expect(RealDns.isCloudflareChallengeHost('kktix.com'), isFalse);
    expect(RealDns.isCloudflareIpv6(InternetAddress('2606:4700::6812:1092')), isTrue);
    expect(RealDns.isCloudflareIpv6(InternetAddress('2600:140b:1a00:14::17dc:5484')), isFalse);
  });
}
