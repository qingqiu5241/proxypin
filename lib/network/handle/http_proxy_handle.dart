import 'dart:convert';

import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/bin/listener.dart';
import 'package:proxypin/network/channel/channel.dart';
import 'package:proxypin/network/channel/channel_context.dart';
import 'package:proxypin/network/components/host_filter.dart';
import 'package:proxypin/network/components/h1_only.dart';
import 'package:proxypin/network/components/interceptor.dart';
import 'package:proxypin/network/components/manager/request_rewrite_manager.dart';
import 'package:proxypin/network/components/manager/rewrite_rule.dart';
import 'package:proxypin/network/components/request_rewrite.dart';
import 'package:proxypin/network/components/tls_impersonation.dart';
import 'package:proxypin/network/channel/host_port.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/http_client.dart';
import 'package:proxypin/network/http/http_headers.dart';
import 'package:proxypin/network/util/logger.dart';
import 'package:proxypin/network/util/proxy_helper.dart';
import 'package:proxypin/network/util/attribute_keys.dart';
import 'package:proxypin/network/util/uri.dart';
import 'package:proxypin/utils/ip.dart';

/// http请求处理器
class HttpProxyChannelHandler extends ChannelHandler<HttpRequest> {
  EventListener? listener;

  final List<Interceptor> interceptors;

  HttpProxyChannelHandler({this.listener, required this.interceptors});

  @override
  Future<void> channelRead(ChannelContext channelContext, Channel channel, HttpRequest msg) async {
    //下载证书
    if (msg.uri == 'http://proxy.pin/ssl' || msg.requestUrl == 'http://127.0.0.1:${channel.socket.port}/ssl') {
      ProxyHelper.crtDownload(channelContext, channel, msg);
      return;
    }
    //请求本服务
    if (((await localIps()).contains(msg.hostAndPort?.host) || '127.0.0.1' == msg.hostAndPort?.host) &&
        msg.hostAndPort?.port == channel.socket.port) {
      ProxyHelper.localRequest(channelContext, msg, channel, listener: listener);
      return;
    }

    //代理转发请求
    try {
      await forward(channelContext, channel, msg).catchError((error, trace) {
        exceptionCaught(channelContext, channel, error, trace: trace);
      });
    } catch (error, trace) {
      exceptionCaught(channelContext, channel, error, trace: trace);
    }
  }

  @override
  void exceptionCaught(ChannelContext channelContext, Channel channel, error, {StackTrace? trace}) {
    super.exceptionCaught(channelContext, channel, error, trace: trace);
    ProxyHelper.exceptionHandler(channelContext, channel, listener, channelContext.currentRequest, error);
    for (var interceptor in interceptors) {
      interceptor.onError(channelContext.currentRequest, error, trace);
    }
  }

  @override
  void channelInactive(ChannelContext channelContext, Channel channel) {
    Channel? remoteChannel = channelContext.serverChannel;
    remoteChannel?.close();
    // log.d("[${channel.id}] close  ${channel.error}");
  }

  /// ????
  Future<void> forward(ChannelContext channelContext, Channel channel, HttpRequest httpRequest) async {
    if (channel.error != null) {
      final handled =
          await _tryHandleRewriteResponseOnConnectFailure(channelContext, channel, httpRequest, channel.error);
      if (!handled) {
        ProxyHelper.exceptionHandler(channelContext, channel, listener, httpRequest, channel.error);
      }
      return;
    }

    if (httpRequest.method == HttpMethod.connect) {
      final hostAndPort = httpRequest.hostAndPort ?? getHostAndPort(httpRequest);
      channelContext.host = hostAndPort;
      final configuration = await Configuration.instance;
      if (TlsImpersonation.match(configuration, hostAndPort.host) != null) {
        await channel.write(channelContext,
            HttpResponse(HttpStatus.ok.reason('Connection established'), protocolVersion: httpRequest.protocolVersion));
        return;
      }
      try {
        await _getRemoteChannel(channelContext, channel, httpRequest);
      } catch (error, stackTrace) {
        log.e("[${channel.id}] ???? ${httpRequest.method.name} ${httpRequest.requestUrl}",
            error: error, stackTrace: stackTrace);
        channel.error = error;
        await channel.write(channelContext,
            HttpResponse(HttpStatus.ok.reason('Connection established'), protocolVersion: httpRequest.protocolVersion));
      }
      return;
    }

    httpRequest.hostAndPort ??= channelContext.host ?? getHostAndPort(httpRequest);
    if (HostFilter.filter(httpRequest.hostAndPort?.host)) {
      final remoteChannel = await _getRemoteChannel(channelContext, channel, httpRequest);
      await channelContext.writeForwardedRequest(remoteChannel, httpRequest);
      return;
    }

    HttpRequest? request = httpRequest;
    for (var interceptor in interceptors) {
      request = await interceptor.onRequest(request!);
      if (request == null) {
        listener?.onRequest(channel, httpRequest);
        channel.close();
        channelContext.serverChannel?.close();
        return;
      }
    }
    channelContext.currentRequest = request;
    listener?.onRequest(channel, request!);

    for (var interceptor in interceptors) {
      var response = await interceptor.execute(request!);
      if (response != null) {
        listener?.onResponse(channelContext, response);
        channel.writeAndClose(channelContext, response);
        return;
      }
    }

    var uri = request!.domainPath;
    String? redirectUrl = await (RequestRewriteInterceptor.instance).getRedirectRule(uri);
    if (redirectUrl?.isNotEmpty == true) {
      await redirect(channelContext, channel, request, redirectUrl!);
      return;
    }

    final configuration = await Configuration.instance;
    final impersonate = TlsImpersonation.match(configuration, request.hostAndPort?.host);
    if (impersonate != null) {
      final response = await TlsImpersonation.request(
          request, channelContext.getAttribute<ProxyInfo>(AttributeKeys.proxyInfo), impersonate);
      if (response != null) {
        listener?.onResponse(channelContext, response);
        await _writeImpersonated(channelContext, channel, request, response);
        return;
      }
    }

    late Channel remoteChannel;
    try {
      remoteChannel = await _getRemoteChannel(channelContext, channel, request);
    } catch (error, stackTrace) {
      log.e("[${channel.id}] ???? ${request.method.name} ${request.requestUrl}", error: error, stackTrace: stackTrace);
      final handled = await _tryHandleRewriteResponseOnConnectFailure(channelContext, channel, request, error);
      if (!handled) rethrow;
      return;
    }

    if (!remoteChannel.useProxy &&
        request.protocolVersion == HttpMessage.http1Version &&
        request.uri.startsWith(HostAndPort.httpScheme)) {
      final requestUri = request.requestUri!;
      request.uri = "${requestUri.path}${requestUri.hasQuery ? '?${requestUri.query}' : ''}";
    }
    if (request.requestUrl.contains('/fo/')) {
      logger.i(
          '[${channel.id}] forward ${request.method.name} ${request.hostAndPort?.host} stream=${request.streamId} body=${request.body?.length}');
    }
    await channelContext.writeForwardedRequest(remoteChannel, request);
  }

  Future<bool> _tryHandleRewriteResponseOnConnectFailure(
      ChannelContext channelContext, Channel clientChannel, HttpRequest request, dynamic error) async {
    final manager = await RequestRewriteManager.instance;
    final rewriteRule = manager.getRewriteRule(request.requestUrl, [RuleType.responseReplace, RuleType.responseUpdate]);
    if (rewriteRule == null) {
      return false;
    }

    final message = error.toString();
    final body = utf8.encode(message);
    final response = HttpResponse(HttpStatus.newStatus(502, message), protocolVersion: request.protocolVersion)
      ..request = request
      ..body = body
      ..headers.contentType = 'text/plain'
      ..headers.contentLength = body.length;

    log.d(
        "[${clientChannel.id}] tryHandleRewriteResponseOnConnectFailure for ${request.requestUrl} with rule ${rewriteRule.url} error: $error");
    var proxyHandler = HttpResponseProxyHandler(clientChannel, interceptors, listener: listener);
    await proxyHandler.channelRead(channelContext, clientChannel, response);
    return true;
  }

  //重定向
  Future<void> redirect(
      ChannelContext channelContext, Channel channel, HttpRequest httpRequest, String redirectUrl) async {
    var proxyHandler = HttpResponseProxyHandler(channel, interceptors, listener: listener);

    var redirectUri = UriBuild.build(redirectUrl, params: httpRequest.queries.isEmpty ? null : httpRequest.queries);
    log.d("[${channel.id}] 重定向 $redirectUri");

    if (redirectUri.isScheme('https')) {
      httpRequest.uri = redirectUri.path + (redirectUri.hasQuery ? '?${redirectUri.query}' : '');
    } else {
      httpRequest.uri = redirectUri.toString();
    }
    httpRequest.headers.host = '${redirectUri.host}${redirectUri.hasPort ? ':${redirectUri.port}' : ''}';
    var redirectChannel = await HttpClients.connect(redirectUri, proxyHandler, channelContext);
    channelContext.serverChannel = redirectChannel;
    await redirectChannel.write(channelContext, httpRequest);
  }

  /// HTTP/2 多路复用不能在一次响应后关掉整条连接。
  Future<void> _writeImpersonated(
      ChannelContext channelContext, Channel channel, HttpRequest request, HttpResponse response) {
    if (request.protocolVersion == 'HTTP/2') {
      return channel.write(channelContext, response);
    }
    return channel.writeAndClose(channelContext, response);
  }

  /// 获取远程连接
  Future<Channel> _getRemoteChannel(
      ChannelContext channelContext, Channel clientChannel, HttpRequest httpRequest) async {
    //客户端连接 作为缓存
    Channel? remoteChannel = await channelContext.readyServerChannel;
    if (remoteChannel != null) {
      return remoteChannel;
    }

    var hostAndPort = httpRequest.hostAndPort ?? getHostAndPort(httpRequest);
    channelContext.host = hostAndPort;
    final rootProxyInfo = channelContext.getAttribute<ProxyInfo>(AttributeKeys.proxyInfo);
    if (rootProxyInfo?.enabled == true && (rootProxyInfo!.proxies.isNotEmpty || rootProxyInfo.rules.isNotEmpty)) {
      channelContext.putAttribute(AttributeKeys.proxyInfo, rootProxyInfo.pick(host: hostAndPort.host));
    }

    //远程转发
    HostAndPort? remote = channelContext.getAttribute(AttributeKeys.remote);
    //外部代理
    ProxyInfo? proxyInfo = channelContext.getAttribute(AttributeKeys.proxyInfo);

    if (remote != null || proxyInfo != null) {
      HostAndPort connectHost = remote ?? HostAndPort.host(proxyInfo!.host, proxyInfo.port!);
      final proxyChannel = await connectRemote(channelContext, clientChannel, connectHost);
      proxyChannel.useProxy = true;

      //代理建立完连接判断是否是https 需要发起connect请求
      if (httpRequest.method == HttpMethod.connect) {
        //proxy Authorization
        if (proxyInfo?.isAuthenticated == true) {
          String auth = base64Encode(utf8.encode("${proxyInfo?.username}:${proxyInfo?.password}"));
          httpRequest.headers.set(HttpHeaders.PROXY_AUTHORIZATION, 'Basic $auth');
        }

        await proxyChannel.write(channelContext, httpRequest);
      } else {
        if (clientChannel.isSsl) {
          await HttpClients.connectRequest(channelContext, hostAndPort, proxyChannel, proxyInfo: proxyInfo);
          // h2 客户端也带上 http/1.1 兜底：h1-only 上游能显式选择，
          // 避免严苛 ALPN 配置的服务器直接 handshake 失败（差异由转换层桥接）
          var alpnProtocols = httpRequest.protocolVersion == "HTTP/2" ? ["h2", "http/1.1"] : null;
          // h1Only 域名上游也强制 h1：上游对 h2 一律 RST_STREAM(INTERNAL_ERROR) 的站点
          final h1Configuration = await Configuration.instance;
          if (H1Only.match(h1Configuration, hostAndPort.host)) {
            alpnProtocols = ['http/1.1'];
          }
          await proxyChannel.secureSocket(channelContext,
              host: hostAndPort.host, supportedProtocols: alpnProtocols);
        }
      }

      return proxyChannel;
    }

    HostAndPort remoteAddress = hostAndPort;

    final ProxyInfo? socksProxy = channelContext.getAttribute(AttributeKeys.socks5Proxy);
    if (socksProxy != null) {
      remoteAddress = hostAndPort.copyWith(host: socksProxy.host, port: socksProxy.port!);
    }

    for (var interceptor in interceptors) {
      remoteAddress = await interceptor.preConnect(remoteAddress);
    }

    final proxyChannel = await connectRemote(channelContext, clientChannel, remoteAddress);
    if (clientChannel.isSsl) {
      final clientProtocol = channelContext.clientChannel?.selectedProtocol;
      // h2 客户端带上 http/1.1 兜底，让 h1-only 上游显式选择而不是沉默
      var supportedProtocols = clientProtocol == null
          ? null
          : (clientProtocol == 'h2' || clientProtocol == 'h2-14' ? ['h2', 'http/1.1'] : [clientProtocol]);
      // h1Only 域名上游强制 h1（上游对 h2 一律 RST_STREAM 的站点）
      if (H1Only.match(await Configuration.instance, hostAndPort.host)) {
        supportedProtocols = ['http/1.1'];
      }
      await proxyChannel.secureSocket(channelContext, host: hostAndPort.host, supportedProtocols: supportedProtocols);
      await channelContext.sendLocalH2Preface(proxyChannel);
    }

    //https代理新建连接请求
    if (httpRequest.method == HttpMethod.connect) {
      await clientChannel.write(channelContext,
          HttpResponse(HttpStatus.ok.reason('Connection established'), protocolVersion: httpRequest.protocolVersion));
    }
    return proxyChannel;
  }

  /// 连接远程
  Future<Channel> connectRemote(ChannelContext channelContext, Channel clientChannel, HostAndPort connectHost) async {
    var proxyHandler = HttpResponseProxyHandler(clientChannel, interceptors, listener: listener);
    var proxyChannel = await channelContext.connectServerChannel(connectHost, proxyHandler);
    return proxyChannel;
  }
}

/// http响应代理
class HttpResponseProxyHandler extends ChannelHandler<HttpResponse> {
  //客户端的连接
  final Channel clientChannel;

  EventListener? listener;
  final List<Interceptor> interceptors;

  HttpResponseProxyHandler(this.clientChannel, this.interceptors, {this.listener});

  @override
  Future<void> channelRead(ChannelContext channelContext, Channel channel, HttpResponse msg) async {
    // h2 -> h1 协议转换：响应关联以串行化槽位为准（_fillMessageMeta 用的
    // currentRequest 在并发 h2 stream 下可能已被覆盖而错配），并挂上原
    // h2 streamId 供编码回客户端。
    final pendingTranslated = channelContext.isHttp2Translation ? channelContext.pendingTranslatedRequest : null;
    if (pendingTranslated != null) {
      msg.request = pendingTranslated;
      msg.streamId = pendingTranslated.streamId;
      msg.requestId = pendingTranslated.requestId;
    }

    try {
      return await _channelRead(channelContext, channel, msg);
    } finally {
      // 1xx（如 100 Continue）之后还有最终响应，不能释放屏障
      if (pendingTranslated != null && (msg.status.code < 100 || msg.status.code >= 200)) {
        channelContext.completeTranslatedResponse();
      }
    }
  }

  Future<void> _channelRead(ChannelContext channelContext, Channel channel, HttpResponse msg) async {
    var request = msg.request ?? channelContext.currentRequest;
    request?.response = msg;

    //域名是否过滤
    if (HostFilter.filter(request?.hostAndPort?.host) || request?.method == HttpMethod.connect) {
      await clientChannel.write(channelContext, msg);
      return;
    }

    // log.i("[${clientChannel.id}] Response $msg");

    HttpResponse? response = msg;
    //请求上下文缺失（如 h2 响应早于请求关联）时直接透传，不走拦截器
    if (request == null) {
      listener?.onResponse(channelContext, msg);
      await clientChannel.write(channelContext, msg);
      return;
    }
    //拦截器
    for (var interceptor in interceptors) {
      response = await interceptor.onResponse(request, response!);
      if (response == null) {
        logger.d("[${clientChannel.id}] Interceptor returned null, stopping processing");
        // Interceptor returned null, stopping processing
        listener?.onResponse(channelContext, msg);
        channel.close();
        return;
      }
    }

    // Ensure request is linked if not present
    response?.request ??= request;
    listener?.onResponse(channelContext, response!);
    //发送给客户端
    await clientChannel.write(channelContext, response!);
  }

  @override
  void channelInactive(ChannelContext channelContext, Channel channel) {
    // 上游关闭：释放协议转换屏障（如 SSE 长流结束、connection: close）
    channelContext.completeTranslatedResponse();
    final clientH2 = clientChannel.selectedProtocol == 'h2' || clientChannel.selectedProtocol == 'h2-14';
    if (channelContext.isHttp2Translation || channelContext.wasHttp2Translation || clientH2) {
      // 上游关闭不带走浏览器的 HTTP/2 连接。Cloudflare 挑战连接经常在几个
      // stream 后主动断开；关掉客户端会让后续 /fo/ 被取消。
      if (!identical(channel, clientChannel)) {
        logger.i('[${clientChannel.id}] upstream closed, keep client h2');
        channelContext.detachUpstream(channel);
      }
      return;
    }
    clientChannel.close();
  }

  @override
  void exceptionCaught(ChannelContext channelContext, Channel channel, error, {StackTrace? trace}) {
    channelContext.completeTranslatedResponse();
    super.exceptionCaught(channelContext, channel, error, trace: trace);
    for (var interceptor in interceptors) {
      interceptor.onError(channelContext.currentRequest, error, trace);
    }
  }
}
