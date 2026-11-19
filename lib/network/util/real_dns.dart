import 'dart:convert';
import 'dart:io';

import 'package:proxypin/network/util/logger.dart';

/// Clash / sing-box fake-ip 默认网段 198.18.0.0/15。
/// 系统 DNS 对所有域名都回这个网段时，只有真实 A 记录的域名还能靠 TUN 映射连上；
/// 只有 AAAA 的域名（例如 Cloudflare challenge 的 *.challenges.cloudflare.com）
/// 会被连到一个不存在的 IPv4，TLS 握手直接被掐断。
class RealDns {
  static const _ttl = Duration(minutes: 5);
  static final Map<String, _CacheEntry> _cache = {};

  static bool isFakeIp(InternetAddress address) {
    if (address.type != InternetAddressType.IPv4) return false;
    final bytes = address.rawAddress;
    return bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19);
  }

  static bool isIpLiteral(String host) {
    return InternetAddress.tryParse(host) != null;
  }

  /// 系统解析结果全是 fake-ip，且公共 DNS 没有可用 A 记录时，返回一个可直连的地址。
  /// 有真实 A 记录则返回 null，继续走原来的域名连接，避免绕开 TUN/上游代理。
  ///
  /// Cloudflare 的 IPv6-only 名字不能直接拨 AAAA：本机 IPv6 会绕开 fake-ip/TUN，
  /// 落到另一个出口（这里是 LAX）并被回 522。改连一个已经可达的 Cloudflare IPv4，
  /// TLS SNI 仍用原域名，边缘才能按原主机名应答。
  static Future<InternetAddress?> ipv6OnlyBypass(String host) async {
    if (isIpLiteral(host)) return null;
    List<InternetAddress> system = const [];
    try {
      system = await InternetAddress.lookup(host);
    } catch (_) {
      system = const [];
    }
    if (system.isEmpty || system.any((address) => !isFakeIp(address))) {
      return null;
    }

    final real = await lookup(host);
    final hasRealV4 = real.any((address) => address.type == InternetAddressType.IPv4 && !isFakeIp(address));
    if (hasRealV4) return null;
    InternetAddress? ipv6;
    for (final address in real) {
      if (address.type == InternetAddressType.IPv6) {
        ipv6 = address;
        break;
      }
    }
    if (ipv6 == null) return null;
    if (isCloudflareHost(host) || isCloudflareIpv6(ipv6)) {
      final edge = await cloudflareEdge();
      if (edge != null) return edge;
    }
    return ipv6;
  }

  static bool isCloudflareHost(String host) {
    final lower = host.toLowerCase();
    return lower == 'cloudflare.com' || lower.endsWith('.cloudflare.com');
  }

  /// Cloudflare 挑战域名。浏览器侧解密；上游用本机连接，不走 TLS 伪装。
  static bool isCloudflareChallengeHost(String? host) {
    if (host == null || host.isEmpty) return false;
    final lower = host.toLowerCase();
    return lower == 'challenges.cloudflare.com' || lower.endsWith('.challenges.cloudflare.com');
  }

  /// 2606:4700::/32
  static bool isCloudflareIpv6(InternetAddress address) {
    if (address.type != InternetAddressType.IPv6) return false;
    final bytes = address.rawAddress;
    return bytes.length >= 4 && bytes[0] == 0x26 && bytes[1] == 0x06 && bytes[2] == 0x47 && bytes[3] == 0x00;
  }

  static InternetAddress? _cfEdge;
  static DateTime? _cfEdgeExpires;

  /// 一个当前网络能通的 Cloudflare IPv4。challenges.cloudflare.com 有真实 A 记录，
  /// 直连它会走到和 kktix 相同的健康边缘，而不是坏掉的 IPv6 出口。
  static Future<InternetAddress?> cloudflareEdge() async {
    final cached = _cfEdge;
    if (cached != null && _cfEdgeExpires != null && _cfEdgeExpires!.isAfter(DateTime.now())) {
      return cached;
    }
    for (final host in const ['challenges.cloudflare.com', 'cloudflare.com']) {
      try {
        final answers = await lookup(host);
        for (final address in answers) {
          if (address.type == InternetAddressType.IPv4 && !isFakeIp(address)) {
            _cfEdge = address;
            _cfEdgeExpires = DateTime.now().add(_ttl);
            return address;
          }
        }
      } catch (e) {
        logger.d('cloudflare edge lookup failed for $host: $e');
      }
    }
    return null;
  }

  static Future<List<InternetAddress>> lookup(String host) async {
    final cached = _cache[host];
    if (cached != null && cached.expires.isAfter(DateTime.now())) {
      return cached.addresses;
    }
    final addresses = await _query(host);
    _cache[host] = _CacheEntry(addresses, DateTime.now().add(_ttl));
    return addresses;
  }

  static Future<List<InternetAddress>> _query(String host) async {
    final answers = <InternetAddress>[];
    for (final endpoint in const ['https://1.1.1.1/dns-query', 'https://8.8.8.8/resolve']) {
      for (final type in const ['A', 'AAAA']) {
        try {
          final body = await _doh(endpoint, host, type);
          answers.addAll(parseAnswers(body));
        } catch (e) {
          logger.d('real dns $endpoint $host $type failed: $e');
        }
      }
      if (answers.isNotEmpty) break;
    }
    return answers;
  }

  static Future<String> _doh(String endpoint, String host, String type) async {
    final client = HttpClient()
      ..findProxy = ((Uri uri) => 'DIRECT')
      ..connectionTimeout = const Duration(seconds: 5)
      ..badCertificateCallback = (X509Certificate cert, String host, int port) => true;
    try {
      final uri = Uri.parse(endpoint).replace(queryParameters: {
        'name': host,
        'type': type,
      });
      final request = await client.getUrl(uri).timeout(const Duration(seconds: 5));
      request.headers.set(HttpHeaders.acceptHeader, 'application/dns-json');
      final response = await request.close().timeout(const Duration(seconds: 8));
      return await utf8.decodeStream(response);
    } finally {
      client.close(force: true);
    }
  }

  static List<InternetAddress> parseAnswers(String body) {
    final json = jsonDecode(body);
    if (json is! Map) return const [];
    final answer = json['Answer'];
    if (answer is! List) return const [];
    final addresses = <InternetAddress>[];
    for (final item in answer) {
      if (item is! Map) continue;
      final type = item['type'];
      final data = item['data'];
      if (data is! String) continue;
      if (type == 1 || type == 28) {
        final address = InternetAddress.tryParse(data);
        if (address != null && !isFakeIp(address)) addresses.add(address);
      }
    }
    return addresses;
  }
}

class _CacheEntry {
  final List<InternetAddress> addresses;
  final DateTime expires;

  _CacheEntry(this.addresses, this.expires);
}
