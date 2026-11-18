/*
 * Copyright 2023 Hongen Wang All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/http_headers.dart';
import 'package:proxypin/network/util/idna.dart';
import 'package:proxypin/network/util/logger.dart';

/// 获取主机和端口
HostAndPort getHostAndPort(HttpRequest request, {bool? ssl}) {
  String requestUri = request.uri;
  //有些请求直接是路径 /xxx, 从header取host
  if (request.uri.startsWith("/")) {
    requestUri = request.headers.get(HttpHeaders.HOST)!;
  }
  return HostAndPort.of(requestUri, ssl: ssl);
}

class HostAndPort {
  static final ipv6Pattern = r'^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|'
      r'([0-9a-fA-F]{1,4}:){1,7}:|'
      r'([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|'
      r'([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|'
      r'([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|'
      r'([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|'
      r'([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|'
      r'[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|'
      r':((:[0-9a-fA-F]{1,4}){1,7}|:)|'
      r'fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|'
      r'::(ffff(:0{1,4}){0,1}:){0,1}'
      r'(([0-9]{1,3}\.){3,3}[0-9]{1,3})|'
      r'([0-9a-fA-F]{1,4}:){1,4}:'
      r'(([0-9]{1,3}\.){3,3}[0-9]{1,3}))$';

  static final ipV6RegExp = RegExp(ipv6Pattern);

  static const String httpScheme = "http://";
  static const String httpsScheme = "https://";
  static const String wsScheme = "ws://";
  static const String wssScheme = "wss://";

  static const schemes = [httpsScheme, httpScheme, wssScheme, wsScheme];

  String scheme;

  /// 规范化后的主机名: 百分号编码的域名会被解码并转为 IDNA ASCII(punycode),
  /// 避免含 `%` 的主机名在 [Socket.connect] 时被误判为 IPv6 link-local 作用域(#923)。
  String _host;

  /// 主机名
  String get host => _host;

  set host(String host) => _host = hostToAscii(host);

  final int port;
  bool? _ipv6;

  bool get isIPv6 {
    _ipv6 ??= _isIPv6(host);
    return _ipv6!;
  }

  static bool _isIPv6(String address) {
    return ipV6RegExp.hasMatch(address);
  }

  HostAndPort(this.scheme, String host, this.port, {bool? ipv6})
      : _host = hostToAscii(host),
        _ipv6 = ipv6;

  factory HostAndPort.host(String host, int port, {String? scheme}) {
    return HostAndPort(scheme ?? (port == 443 ? httpsScheme : httpScheme), host, port);
  }

  /// 是否是url
  static bool startsWithScheme(String url) {
    return schemes.any((scheme) => url.startsWith(scheme));
  }

  bool isSsl() {
    return httpsScheme.startsWith(scheme);
  }

  /// 根据url构建
  static HostAndPort of(String url, {bool? ssl}) {
    String domain = url;
    String? scheme;
    //域名格式 直接解析
    if (startsWithScheme(url)) {
      try {
        Uri uri = Uri.parse(url);
        return HostAndPort('${uri.scheme}://', uri.host, uri.port);
      } catch (e) {
        //httpScheme
        scheme = schemes.firstWhere((element) => url.startsWith(element), orElse: () => httpScheme);
        domain = url.substring(scheme.length).split("/")[0];
      }

      //说明支持ipv6
      if (domain.startsWith('[') && domain.endsWith(']')) {
        return HostAndPort(scheme, domain, scheme == httpScheme ? 80 : 443, ipv6: true);
      }
    }

    //ip格式 host:port
    var indexOf = domain.lastIndexOf(':');
    String host = domain.substring(0, indexOf == -1 ? domain.length : indexOf);
    String? port = indexOf == -1 ? null : domain.substring(indexOf + 1, domain.length);
    bool? ipv6 = host.startsWith('[') && host.endsWith(']') ? true : null;

    if (port != null) {
      bool isSsl = port == "443" || ssl == true;
      scheme ??= isSsl ? httpsScheme : httpScheme;
      return HostAndPort(scheme, host, int.parse(port), ipv6: ipv6);
    }
    scheme ??= (ssl == true ? httpsScheme : httpScheme);
    return HostAndPort(scheme, host, scheme == httpScheme ? 80 : 443, ipv6: ipv6);
  }

  String get domain {
    String host = this.host;
    if (isIPv6 && !host.startsWith('[') && !host.endsWith(']')) {
      host = '[$host]';
    }
    return '$scheme$host${(port == 80 || port == 443) ? "" : ":$port"}';
  }

  HostAndPort copyWith({String? scheme, String? host, int? port}) {
    return HostAndPort(scheme ?? this.scheme, host ?? this.host, port ?? this.port);
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is HostAndPort &&
          runtimeType == other.runtimeType &&
          scheme == other.scheme &&
          host == other.host &&
          port == other.port;

  @override
  int get hashCode => scheme.hashCode ^ host.hashCode ^ port.hashCode;

  @override
  String toString() {
    return domain;
  }
}

/// Proxy configuration.
class ProxyInfo {
  static int _proxyIndex = 0;

  bool enabled = false;

  bool capturePacket = true;
  String host = '127.0.0.1';
  int? port;

  //authorization
  String? username;
  String? password;
  bool sticky = false;
  int? stickyIndex;
  List<ProxyInfo> proxies = [];
  List<ProxyRule> rules = [];

  ProxyInfo();

  ProxyInfo.of(this.host, this.port) : enabled = true;

  bool get isAuthenticated => username?.isNotEmpty == true;

  ProxyInfo.fromJson(Map<String, dynamic> json) {
    enabled = json['enabled'] == true;
    capturePacket = json['capturePacket'] ?? true;
    host = json['host'] ?? host;
    port = json['port'];
    username = json['username'];
    password = json['password'];
    sticky = json['sticky'] == true;
    stickyIndex = json['stickyIndex'];
    proxies = ((json['proxies'] ?? []) as List).map((e) => ProxyInfo.fromJson(e)).toList();
    rules = ((json['rules'] ?? []) as List).map((e) => ProxyRule.fromJson(e)).toList();
  }

  static ProxyInfo? parseLine(String line) {
    final text = line.trim();
    if (text.isEmpty || text.startsWith('#')) return null;
    final parts = text.split(':');
    if (parts.length < 2) return null;
    final port = int.tryParse(parts[1]);
    if (port == null) return null;
    final proxy = ProxyInfo.of(parts[0], port);
    if (parts.length >= 4) {
      proxy.username = parts[2];
      proxy.password = parts.sublist(3).join(':');
    }
    return proxy;
  }

  static List<ProxyInfo> parseLines(String text) =>
      text.split(RegExp(r'\r?\n')).map(parseLine).whereType<ProxyInfo>().toList();

  static List<ProxyRule> parseRules(String text) {
    final rules = <ProxyRule>[];
    ProxyRule? rule;
    for (final rawLine in text.split(RegExp(r'\r?\n'))) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      if (line.startsWith('[') && line.endsWith(']')) {
        rule = ProxyRule(line.substring(1, line.length - 1).trim());
        rules.add(rule);
        continue;
      }
      final proxy = parseLine(line);
      if (proxy != null) rule?.proxies.add(proxy);
    }
    return rules.where((rule) => rule.proxies.isNotEmpty).toList();
  }

  String formatProxies() => proxies.map((proxy) => proxy.formatLine()).join('\n');

  String formatRules() => rules
      .map((rule) => '[${rule.hostPattern}]\n${rule.proxies.map((proxy) => proxy.formatLine()).join('\n')}')
      .join('\n\n');

  String formatLine() => [
        host,
        port,
        if (username?.isNotEmpty == true) username,
        if (username?.isNotEmpty == true) password ?? ''
      ].join(':');

  void resetSticky() {
    stickyIndex = null;
    for (final rule in rules) {
      rule.stickyIndex = null;
    }
  }

  ProxyInfo? pick({String? host}) {
    final rule = host == null ? null : _matchRule(host);
    final picked = rule != null ? rule.pick(sticky: sticky) : _pickFrom(proxies, sticky: sticky);
    if (picked != null) {
      logger.d(
          'external proxy pick host=${host ?? '-'} rule=${rule?.hostPattern ?? 'default'} sticky=$sticky -> ${picked.host}:${picked.port}');
    }
    return picked;
  }

  ProxyRule? _matchRule(String host) {
    for (final rule in rules) {
      if (rule.match(host)) return rule;
    }
    return null;
  }

  ProxyInfo? _pickFrom(List<ProxyInfo> source, {required bool sticky}) {
    final enabledProxies = source.where((proxy) => proxy.enabled).toList();
    if (enabledProxies.isEmpty) return null;
    if (!sticky) return enabledProxies[_proxyIndex++ % enabledProxies.length];
    stickyIndex ??= DateTime.now().microsecondsSinceEpoch % enabledProxies.length;
    return enabledProxies[stickyIndex! % enabledProxies.length];
  }

  Map<String, dynamic> toJson() {
    return {
      'enabled': enabled,
      'capturePacket': capturePacket,
      'host': host,
      'port': port,
      'username': username,
      'password': password,
      'sticky': sticky,
      'stickyIndex': stickyIndex,
      'proxies': proxies.map((e) => e.toJson()).toList(),
      'rules': rules.map((e) => e.toJson()).toList(),
    };
  }

  @override
  String toString() {
    return 'ProxyInfo{enabled: $enabled, capturePacket: $capturePacket, host: $host, port: $port, username: $username, password: $password, sticky: $sticky, proxies: ${proxies.length}, rules: ${rules.length}}';
  }
}

class ProxyRule {
  static int _ruleIndex = 0;

  String hostPattern;
  int? stickyIndex;
  List<ProxyInfo> proxies = [];
  late RegExp _hostReg;

  ProxyRule(this.hostPattern, {this.stickyIndex, List<ProxyInfo>? proxies}) {
    this.proxies = proxies ?? [];
    _hostReg = RegExp('^${RegExp.escape(hostPattern).replaceAll(r'\*', '.*')}\$');
  }

  ProxyRule.fromJson(Map<String, dynamic> json)
      : this(json['hostPattern'],
            stickyIndex: json['stickyIndex'],
            proxies: ((json['proxies'] ?? []) as List).map((e) => ProxyInfo.fromJson(e)).toList());

  bool match(String host) => _hostReg.hasMatch(host);

  ProxyInfo pick({required bool sticky}) {
    final enabledProxies = proxies.where((proxy) => proxy.enabled).toList();
    if (enabledProxies.isEmpty) return proxies.first;
    if (!sticky) return enabledProxies[_ruleIndex++ % enabledProxies.length];
    stickyIndex ??= DateTime.now().microsecondsSinceEpoch % enabledProxies.length;
    return enabledProxies[stickyIndex! % enabledProxies.length];
  }

  Map<String, dynamic> toJson() => {
        'hostPattern': hostPattern,
        'stickyIndex': stickyIndex,
        'proxies': proxies.map((e) => e.toJson()).toList(),
      };
}

class TlsRule {
  String hostPattern;
  String impersonate;
  late RegExp _hostReg;

  TlsRule(this.hostPattern, this.impersonate) {
    _hostReg = RegExp('^${RegExp.escape(hostPattern).replaceAll(r'\*', '.*')}\$');
  }

  TlsRule.fromJson(Map<String, dynamic> json) : this(json['hostPattern'], json['impersonate'] ?? 'chrome110');

  bool match(String host) => _hostReg.hasMatch(host);

  Map<String, dynamic> toJson() => {
        'hostPattern': hostPattern,
        'impersonate': impersonate,
      };
}
