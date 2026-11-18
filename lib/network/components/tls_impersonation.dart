import 'dart:convert';
import 'dart:io';

import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/channel/host_port.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/util/logger.dart';

class TlsImpersonation {
  static Process? _process;

  static String? match(Configuration config, String? host) {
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
    if (request.protocolVersion != HttpMessage.http1Version) return null;
    if ((request.body?.length ?? 0) > CodecMax.body) return null;

    await _startHelper();
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 2);
    try {
      final helperRequest = await client.postUrl(Uri.parse('http://127.0.0.1:18787/request'));
      helperRequest.headers.contentType = ContentType.json;
      final payload = jsonEncode({
        'method': request.method.name,
        'url': request.requestUrl,
        'headers': request.headers.toMap(),
        'body': base64Encode(request.body ?? []),
        'proxy': _proxyUrl(proxyInfo),
        'impersonate': impersonate,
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
            ..body = base64Decode(json['body'] ?? '');
      (json['headers'] as Map).forEach((key, value) => response.headers.add(key.toString(), value.toString()));
      response.headers.contentLength = response.body?.length ?? 0;
      logger.d('tls helper ${request.method.name} ${request.requestUrl} impersonate=$impersonate');
      return response;
    } catch (e, t) {
      logger.w('tls helper fallback ${request.requestUrl}: $e', stackTrace: t);
      return null;
    } finally {
      client.close(force: true);
    }
  }

  static Future<void> _startHelper() async {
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
    _process!.exitCode.then((_) => _process = null);
    await Future.delayed(const Duration(milliseconds: 350));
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
