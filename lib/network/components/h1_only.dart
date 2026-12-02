import 'package:proxypin/network/bin/configuration.dart';

/// 强制 HTTP/1.1 的域名匹配。
///
/// Jetstar/Akamai 等上游对特定网络出口的所有 h2 连接一律
/// RST_STREAM(INTERNAL_ERROR)（h1 正常 200），浏览器把这个 RST 显示为
/// ERR_HTTP2_PROTOCOL_ERROR。命中 [Configuration.h1OnlyHosts] 的域名在
/// 客户端 MITM 和上游 ALPN 协商时都只提供 http/1.1，端到端走 h1。
class H1Only {
  /// host 是否命中强制 h1 列表。模式支持 `*` 通配（如 `*.jetstar.com`）。
  static bool match(Configuration configuration, String? host) {
    if (host == null || host.isEmpty) return false;
    final patterns = configuration.h1OnlyHosts;
    if (patterns.isEmpty) return false;
    final lower = host.toLowerCase();
    for (final pattern in patterns) {
      final p = pattern.trim().toLowerCase();
      if (p.isEmpty) continue;
      if (p == '*' || p == lower) return true;
      if (p.contains('*')) {
        final reg = RegExp('^${RegExp.escape(p).replaceAll(r'\*', '.*')}\$');
        if (reg.hasMatch(lower)) return true;
      }
    }
    return false;
  }
}
