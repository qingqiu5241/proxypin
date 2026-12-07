import 'dart:convert';
import 'dart:io';

import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/channel/host_port.dart';
import 'package:proxypin/network/components/h1_only.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/util/logger.dart';
import 'package:proxypin/network/util/real_dns.dart';

class TlsImpersonation {
  static Process? _process;
  static Future<void>? _starting;
  static bool _ready = false;

  static String? match(Configuration config, String? host) {
    // Fiddler 解密后用自己的 TLS 转发，同一份 Chrome 152 能拿到 Turnstile token。
    // curl_cffi 重发会让浏览器把 /fo/ 取消掉。挑战域名继续在浏览器侧解密，
    // 上游走 ProxyPin 自己的连接，不进 helper。
    if (RealDns.isCloudflareChallengeHost(host)) return null;
    if (!config.tlsImpersonationEnabled || host == null) return null;
    for (final rule in config.tlsRules) {
      if (rule.match(host)) {
        return rule.impersonate.trim().isEmpty ? config.tlsDefaultImpersonate.trim() : rule.impersonate.trim();
      }
    }
    return null;
  }

  static Future<HttpResponse?> request(HttpRequest request, ProxyInfo? proxyInfo, String impersonate) async {
    if (request.method == HttpMethod.connect || request.isWebSocket || request.streamingBody) return null;
    if ((request.body?.length ?? 0) > CodecMax.body) return null;

    await _startHelper();
    if (!_ready) return null;
    final client = HttpClient()
      ..findProxy = ((_) => 'DIRECT')
      ..connectionTimeout = const Duration(seconds: 2);
    try {
      final helperRequest = await client.postUrl(Uri.parse('http://127.0.0.1:18787/request'));
      helperRequest.headers.contentType = ContentType.json;
      // h1Only 域名必须让 helper 也走 h1：否则 ALPN 会协商 h2，上游对 h2
      // 一律 RST_STREAM，h1OnlyHosts 在开了 TLS 伪装的站点上等于失效。
      final forceH1 = H1Only.match(await Configuration.instance, Uri.tryParse(request.requestUrl)?.host);
      final payload = jsonEncode({
        'method': request.method.name,
        'url': request.requestUrl,
        'headers': request.headers.toMap(),
        'body': base64Encode(request.body ?? []),
        'proxy': _proxyUrl(proxyInfo),
        'impersonate': impersonate,
        'http1': forceH1,
        'timeout': 30,
      });
      final payloadBytes = utf8.encode(payload);
      helperRequest.contentLength = payloadBytes.length;
      helperRequest.add(payloadBytes);
      final helperResponse = await helperRequest.close().timeout(const Duration(seconds: 35));
      final text = await utf8.decodeStream(helperResponse);
      if (helperResponse.statusCode != 200) {
        logger.w('tls helper failed ${request.requestUrl}: $text');
        return null;
      }

      final json = jsonDecode(text);
      final response =
          HttpResponse(HttpStatus.newStatus(json['status'], json['reason']), protocolVersion: request.protocolVersion)
            ..request = request
            ..streamId = request.streamId
            ..body = base64Decode(json['body'] ?? '');
      _applyHeaders(response, json['headers']);
      response.headers.contentLength = response.body?.length ?? 0;
      logger.i('tls impersonate $impersonate ${request.method.name} ${request.requestUrl}');
      return response;
    } catch (e, t) {
      logger.w('tls helper fallback ${request.requestUrl}: $e', stackTrace: t);
      return null;
    } finally {
      client.close(force: true);
    }
  }

  static void _applyHeaders(HttpResponse response, Object? raw) {
    if (raw is! Map) return;
    raw.forEach((key, value) {
      final name = key.toString();
      final lower = name.toLowerCase();
      if (lower == 'content-length' || lower == 'transfer-encoding' || lower == 'connection') return;
      if (value is List) {
        for (final item in value) {
          response.headers.add(name, _cleanHeader(item.toString()));
        }
      } else if (value != null) {
        response.headers.add(name, _cleanHeader(value.toString()));
      }
    });
  }

  static String _cleanHeader(String value) => value.replaceAll('\r', ' ').replaceAll('\n', ' ');

  static Future<void> _startHelper() {
    if (_process != null) return Future.value();
    return _starting ??= _startHelperOnce().whenComplete(() => _starting = null);
  }

  static Future<void> _startHelperOnce() async {
    if (_process != null) return;
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    var script = File('$exeDir${Platform.pathSeparator}tool${Platform.pathSeparator}tls_helper.py');
    if (!script.existsSync()) {
      script = File('${Directory.current.path}${Platform.pathSeparator}tool${Platform.pathSeparator}tls_helper.py');
    }
    if (!script.existsSync()) {
      logger.w('tls helper script not found: ${script.path}');
      return;
    }
    _process = await Process.start('python', [script.path]);
    _process!.stdout.transform(utf8.decoder).listen((line) => logger.d('tls-helper $line'));
    _process!.stderr.transform(utf8.decoder).listen((line) => logger.w('tls-helper $line'));
    _process!.exitCode.then((code) {
      logger.w('tls-helper exited $code');
      _process = null;
      _ready = false;
    });
    final started = DateTime.now();
    while (DateTime.now().difference(started) < const Duration(seconds: 15)) {
      if (_process == null) return;
      if (await _helperReady()) {
        _ready = true;
        return;
      }
      await Future.delayed(const Duration(milliseconds: 150));
    }
    logger.w('tls helper did not become ready');
  }

  static Future<bool> _helperReady() async {
    final client = HttpClient()
      ..findProxy = ((_) => 'DIRECT')
      ..connectionTimeout = const Duration(milliseconds: 300);
    try {
      final request = await client.getUrl(Uri.parse('http://127.0.0.1:18787/health'));
      final response = await request.close().timeout(const Duration(milliseconds: 500));
      await response.drain();
      return response.statusCode == 200;
    } catch (_) {
      return false;
    } finally {
      client.close(force: true);
    }
  }

  static String? _proxyUrl(ProxyInfo? proxyInfo) {
    if (proxyInfo?.host.isNotEmpty != true || proxyInfo?.port == null) return null;
    final auth = proxyInfo!.isAuthenticated
        ? '${Uri.encodeComponent(proxyInfo.username!)}:${Uri.encodeComponent(proxyInfo.password ?? '')}@'
        : '';
    return 'http://$auth${proxyInfo.host}:${proxyInfo.port}';
  }
}

class CodecMax {
  static const body = 4 * 1024 * 1024;
}
