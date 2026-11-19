import 'dart:async';
import 'dart:typed_data';

import 'package:proxypin/network/channel/channel.dart';
import 'package:proxypin/network/channel/host_port.dart';
import 'package:proxypin/network/http/codec.dart';
import 'package:proxypin/network/http/h2/frame.dart';
import 'package:proxypin/network/http/h2/setting.dart';
import 'package:proxypin/network/http/h2/request_queue.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/util/attribute_keys.dart';
import 'package:proxypin/network/util/logger.dart';
import 'package:proxypin/network/util/process_info.dart';
import 'package:proxypin/utils/lang.dart';

import '../bin/listener.dart';
import 'network.dart';

Uint8List http2WindowIncrement(int increment) {
  final bytes = Uint8List(4);
  bytes[0] = (increment >> 24) & 0x7f;
  bytes[1] = (increment >> 16) & 0xff;
  bytes[2] = (increment >> 8) & 0xff;
  bytes[3] = increment & 0xff;
  return bytes;
}

///
class ChannelContext {
  final Map<String, Object> _attributes = {};

  //和本地客户端的连接
  Channel? clientChannel;

  //和远程服务端的连接
  Channel? serverChannel;

  // 明文连接没有ALPN，识别完整前置帧后由两端编解码器共用此状态。
  bool isHttp2PriorKnowledge = false;
  final BytesBuilder _pendingHttp2Frames = BytesBuilder();
  Future<Channel>? _connectingServerChannel;
  bool _http2SettingsSent = false;
  bool _http2SettingsAckPending = false;
  final http2Requests = Http2RequestQueue();
  final _forwardedHttp2Streams = <int>{};
  final _pendingHttp2StreamFrames = <int, BytesBuilder>{};

  /// 客户端 ALPN 协商了 h2，但上游 TLS 未选择 h2（h1-only 服务器或中间盒），
  /// 需要 h2 ↔ HTTP/1.1 协议转换。仅适用于 TLS ALPN 场景；
  /// 明文 h2c prior-knowledge 走原文转发，不在此列。
  bool get isHttp2Translation {
    final clientProtocol = clientChannel?.selectedProtocol;
    if (clientProtocol != 'h2' && clientProtocol != 'h2-14') return false;
    final server = serverChannel;
    if (server == null || !server.isSsl) return false;
    final serverProtocol = server.selectedProtocol;
    return serverProtocol != 'h2' && serverProtocol != 'h2-14';
  }

  // ---- h2 ↔ h1 协议转换状态 ----
  // HTTP/1.1 上游同一时刻只能承载一个请求（响应按序到达）。翻译模式下用
  // 单槽 + 屏障串行化：请求写完后等响应完整写回客户端再放行下一个 h2 stream，
  // 保证响应关联不错乱，也避免在老旧服务器上使用脆弱的 pipelining。
  HttpRequest? _pendingTranslatedRequest;
  Completer<void>? _translatedResponseDone;
  bool _translationPrefaceSent = false;
  bool _localH2PrefacePending = false;
  bool _localUpstreamSettingsAckPending = false;
  Future<void>? _localH2PrefaceWrite;

  /// 翻译模式下客户端原始 h2 帧的剥离器：只把 DATA 载荷透传给 h1 上游。
  final h2ToH1FrameStripper = H2ToH1FrameStripper();

  HttpRequest? get pendingTranslatedRequest => _pendingTranslatedRequest;

  /// 本连接是否曾经处于协议转换模式。上游关闭后 selectedProtocol 不可再读
  /// （isOpen=false 时返回 null），isHttp2Translation 会失真，需要用这个粘性标记。
  bool get wasHttp2Translation => _translationPrefaceSent;

  /// 翻译模式下给客户端补发代理自己的 h2 服务端前言（真实上游是 h1，没有
  /// SETTINGS 可转发，而 h2 客户端要求首帧必须是 SETTINGS）。大窗口避免
  /// 流控 stall：转换层不参与逐帧流控。
  Future<void> sendTranslationServerPreface() async {
    if (_translationPrefaceSent || clientChannel == null) return;
    _translationPrefaceSent = true;
    _http2SettingsAckPending = true; // 客户端回的 SETTINGS ACK 由解码侧消费，不转发给 h1 上游

    // SETTINGS_INITIAL_WINDOW_SIZE = 1GB。这只影响新流窗口，不占连接窗口。
    var payload = Uint8List(6);
    payload[0] = 0; payload[1] = 4; // identifier 4
    payload[2] = 0x3F; payload[3] = 0xFF; payload[4] = 0xFF; payload[5] = 0xFF;
    await clientChannel!.writeBytes(FrameHeader(payload.length, FrameType.settings, 0, 0).encode()..addAll(payload));

    // 连接级 WINDOW_UPDATE。已经转发过上游大窗口时不能再加到 2^31-1 以上。
    final allowed = reserveClientHttp2Window(0x3fffffff);
    if (allowed > 0) {
      await clientChannel!.writeBytes(
          FrameHeader(4, FrameType.windowUpdate, 0, 0).encode()..addAll(http2WindowIncrement(allowed)));
    }
  }

  /// 上游 HTTP/2 发了 GOAWAY。不把这条连接的 lastStreamId 转给浏览器。
  /// 清掉上游映射，让下一次请求新建连接；高于 lastStreamId 的 stream 用
  /// REFUSED_STREAM 复位，浏览器会马上重试，而不是干等超时。
  void retireUpstream({int? lastStreamId}) {
    final server = serverChannel;
    final client = clientChannel;
    if (server != null) putAttribute(server.id, null);
    if (client != null) putAttribute(client.id, null);
    serverChannel = null;
    _localH2PrefacePending = true;
    final rst = _rstStreamsAbove(lastStreamId);
    logger.i('[${client?.id}] retire upstream lastStreamId=$lastStreamId rst=$rst');
    grantClientHttp2Window();
    // 不立刻 close：<= lastStreamId 的响应可能还在这条 socket 上。
    // 对端随后关闭时 channelInactive 只摘掉映射，不关浏览器连接。
  }

  /// 上游 socket 已关闭。已经 retire 或换成新连接时什么都不做，
  /// 否则会把换上游之后的 /fo/ 一并 RST 掉。
  void detachUpstream(Channel server) {
    if (!identical(serverChannel, server)) return;
    putAttribute(server.id, null);
    if (clientChannel != null) putAttribute(clientChannel!.id, null);
    serverChannel = null;
    _localH2PrefacePending = true;
    final rst = _rstStreamsAbove(null);
    logger.i('[${clientChannel?.id}] detach upstream ${server.id} rst=$rst');
    grantClientHttp2Window();
  }

  List<int> _rstStreamsAbove(int? lastStreamId) {
    final client = clientChannel;
    final rst = <int>[];
    if (client == null || !client.isOpen) return rst;
    final refused = <int>[0, 0, 0, 7];
    for (final streamId in _streams.keys.toList()) {
      if (lastStreamId != null && streamId <= lastStreamId) continue;
      client.writeBytes(FrameHeader(4, FrameType.rstStream, 0, streamId).encode()..addAll(refused));
      http2Requests.cancel(streamId);
      removeStream(streamId);
      rst.add(streamId);
    }
    return rst;
  }

  bool _clientWindowGranted = false;

  /// Chrome 的连接发送窗口。初始 65535，只被我们写给浏览器的 stream 0
  /// WINDOW_UPDATE 增加，被浏览器发出的 DATA 减少。超过 2^31-1 时 Chrome
  /// 会回 GOAWAY PROTOCOL_ERROR，页面表现为 ERR_HTTP2_PROTOCOL_ERROR。
  static const int http2MaxWindowSize = 0x7fffffff;
  int _clientSendWindow = 65535;

  int reserveClientHttp2Window(int increment) {
    if (increment <= 0) return 0;
    final room = http2MaxWindowSize - _clientSendWindow;
    if (room <= 0) return 0;
    final allowed = increment > room ? room : increment;
    _clientSendWindow += allowed;
    return allowed;
  }

  void noteClientHttp2Data(int length) {
    if (length <= 0) return;
    _clientSendWindow -= length;
  }

  /// 连接前言之后才能发。SETTINGS_INITIAL_WINDOW_SIZE 会和随后转发的上游
  /// SETTINGS 对冲，把流窗口打成负数。这里只加连接级发送窗口，并且不超过
  /// 浏览器已经持有的窗口上限。
  Future<void> grantClientHttp2Window() async {
    final client = clientChannel;
    if (_clientWindowGranted || client == null || !client.isOpen) return;
    _clientWindowGranted = true;
    final allowed = reserveClientHttp2Window(0x00ffffff);
    if (allowed == 0) {
      logger.i('[${client.id}] skip client h2 window, session window full');
      return;
    }
    logger.i('[${client.id}] grant client h2 window $allowed');
    await client.writeBytes(FrameHeader(4, FrameType.windowUpdate, 0, 0).encode()..addAll(http2WindowIncrement(allowed)));
  }

  void ackClientHttp2Window(int streamId, int length) {
    if (length <= 0) return;
    final client = clientChannel;
    if (client == null || !client.isOpen) return;
    final connection = reserveClientHttp2Window(length);
    if (connection > 0) {
      client.writeBytes(
          FrameHeader(4, FrameType.windowUpdate, 0, 0).encode()..addAll(http2WindowIncrement(connection)));
    }
    if (streamId > 0) {
      client.writeBytes(FrameHeader(4, FrameType.windowUpdate, 0, streamId).encode()..addAll(http2WindowIncrement(length)));
    }
  }

  Future<void> sendLocalH2Preface(Channel remote) {
    final pending = _localH2PrefaceWrite;
    if (pending != null) return pending;
    if (!_localH2PrefacePending) return Future.value();
    _localH2PrefacePending = false;
    final write = _writeLocalH2Preface(remote);
    _localH2PrefaceWrite = write.whenComplete(() => _localH2PrefaceWrite = null);
    return _localH2PrefaceWrite!;
  }

  /// 换上游后浏览器不会再发连接前言。补一份客户端前言，否则新连接不是 HTTP/2。
  Future<void> _writeLocalH2Preface(Channel remote) async {
    final protocol = remote.selectedProtocol;
    if (protocol != 'h2' && protocol != 'h2-14') return;
    logger.i('[${clientChannel?.id}] local h2 preface to ${remote.id}');
    _localUpstreamSettingsAckPending = true;
    const preface = 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n';
    await remote.writeBytes(preface.codeUnits);
    final settings = Uint8List(6 * 3);
    var offset = 0;
    void put(int id, int value) {
      settings[offset] = id >> 8;
      settings[offset + 1] = id & 0xff;
      settings[offset + 2] = (value >> 24) & 0xff;
      settings[offset + 3] = (value >> 16) & 0xff;
      settings[offset + 4] = (value >> 8) & 0xff;
      settings[offset + 5] = value & 0xff;
      offset += 6;
    }
    put(1, 65536);
    put(4, 1048896);
    put(6, 262144);
    await remote.writeBytes(FrameHeader(settings.length, FrameType.settings, 0, 0).encode()..addAll(settings));
    final increment = Uint8List.fromList([0x3F, 0xFF, 0xFF, 0xFF]);
    await remote.writeBytes(FrameHeader(4, FrameType.windowUpdate, 0, 0).encode()..addAll(increment));
  }

  Future<void> beginTranslatedRequest(HttpRequest request) async {
    await sendTranslationServerPreface();
    // 防御：理论上 Http2RequestQueue 已保证串行，异常残留时等上一个屏障释放
    await _translatedResponseDone?.future;
    _pendingTranslatedRequest = request;
    _translatedResponseDone = Completer<void>();
  }

  Future<void> waitTranslatedResponse() => _translatedResponseDone?.future ?? Future.value();

  /// 响应完整写回客户端（或连接关闭/出错）后释放屏障，放行下一个 stream。
  void completeTranslatedResponse() {
    _pendingTranslatedRequest = null;
    final done = _translatedResponseDone;
    _translatedResponseDone = null;
    if (done != null && !done.isCompleted) done.complete();
  }

  Future<Channel?> get readyServerChannel async {
    final connecting = _connectingServerChannel;
    if (connecting != null) return await connecting;
    return serverChannel;
  }

  void bufferHttp2Frames(List<int> bytes) => _pendingHttp2Frames.add(bytes);

  Future<void> sendInitialHttp2Settings() async {
    if (_http2SettingsSent) return;
    _http2SettingsSent = true;
    _http2SettingsAckPending = true;
    // 客户端可以等服务端前置帧后才发送:authority，不能双方一直等待。
    await clientChannel!.writeBytes(FrameHeader(0, FrameType.settings, 0, 0).encode());
  }

  /// TLS 伪装没有上游连接。浏览器的 HTTP/2 控制帧必须在本地应答，
  /// 否则 SETTINGS 得不到 ACK，Chrome 会拆掉挑战连接。
  Future<void> answerLocalHttp2(List<int> bytes) async {
    final client = clientChannel;
    if (client == null) return;
    await sendInitialHttp2Settings();
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    var offset = 0;
    if (bytes.length >= preface.length && String.fromCharCodes(bytes.take(preface.length)) == preface) {
      offset = preface.length;
    }
    while (offset + 9 <= bytes.length) {
      final length = (bytes[offset] << 16) | (bytes[offset + 1] << 8) | bytes[offset + 2];
      final type = bytes[offset + 3];
      final flags = bytes[offset + 4];
      final end = offset + 9 + length;
      if (end > bytes.length) break;
      if (type == FrameType.settings.index && (flags & 0x01) == 0) {
        await client.writeBytes(FrameHeader(0, FrameType.settings, 0x01, 0).encode());
      } else if (type == FrameType.ping.index && (flags & 0x01) == 0 && length == 8) {
        final header = FrameHeader(8, FrameType.ping, 0x01, 0);
        await client.writeBytes([...header.encode(), ...bytes.sublist(offset + 9, end)]);
      }
      offset = end;
    }
  }

  bool consumeInitialHttp2SettingsAck() {
    if (!_http2SettingsAckPending) return false;
    _http2SettingsAckPending = false;
    return true;
  }

  /// 换上游时前言是代理发的。服务端的 SETTINGS ACK 不属于浏览器，转过去会协议错误。
  bool consumeLocalUpstreamSettingsAck() {
    if (!_localUpstreamSettingsAckPending) return false;
    _localUpstreamSettingsAckPending = false;
    return true;
  }

  EventListener? listener;

  //http2 stream
  final Map<int, Pair<HttpRequest?, HttpResponse?>> _streams = {};
  final Map<int, HeadersFrame> _streamDependency = {};

  ChannelContext();

  //创建服务端连接
  Future<Channel> connectServerChannel(HostAndPort hostAndPort, ChannelHandler channelHandler) {
    // 调用方经过异步处理后可能仍持有旧的 null；这里同时复核在建和已建连接。
    final connecting = _connectingServerChannel;
    if (connecting != null) return connecting;
    final connected = serverChannel;
    if (connected != null) return Future.value(connected);
    return _connectingServerChannel ??= _connectServerChannel(hostAndPort, channelHandler);
  }

  Future<Channel> _connectServerChannel(HostAndPort hostAndPort, ChannelHandler channelHandler) async {
    try {
      serverChannel = await startConnect(hostAndPort, channelHandler, this);
      putAttribute(clientChannel!.id, serverChannel);
      putAttribute(serverChannel!.id, clientChannel);
      // :authority到达前还不知道目标，前置帧和SETTINGS不能在此之前丢弃。
      while (_pendingHttp2Frames.isNotEmpty) {
        await serverChannel!.writeBytes(_pendingHttp2Frames.takeBytes());
      }
      return serverChannel!;
    } finally {
      _connectingServerChannel = null;
    }
  }

  /// 建立连接
  static Future<Channel> startConnect(
      HostAndPort hostAndPort, ChannelHandler handler, ChannelContext channelContext) async {
    var client = Client()..initChannel((channel) => channel.dispatcher.channelHandle(HttpClientCodec(), handler));

    return client.connect(hostAndPort, channelContext);
  }

  T? getAttribute<T>(String key) {
    if (!_attributes.containsKey(key)) {
      return null;
    }
    return _attributes[key] as T;
  }

  void putAttribute(String key, Object? value) {
    if (value == null) {
      _attributes.remove(key);
      return;
    }
    _attributes[key] = value;
  }

  HostAndPort? get host => getAttribute(AttributeKeys.host);

  set host(HostAndPort? host) => putAttribute(AttributeKeys.host, host);

  HttpRequest? get currentRequest => getAttribute(AttributeKeys.request);

  set currentRequest(HttpRequest? request) => putAttribute(AttributeKeys.request, request);

  set processInfo(ProcessInfo? processInfo) => putAttribute(AttributeKeys.processInfo, processInfo);

  ProcessInfo? get processInfo => getAttribute(AttributeKeys.processInfo);

  StreamSetting? setting;

  HttpRequest? putStreamRequest(int streamId, HttpRequest request) {
    var old = _streams[streamId]?.key;
    http2Requests.register(streamId);
    _streams[streamId] = Pair(request, null);
    return old;
  }

  /// 大正文流的 DATA 不能抢在它尚未转发的 HEADERS 之前到达上游。
  bool bufferPendingHttp2StreamFrame(int streamId, List<int> bytes) {
    if (_forwardedHttp2Streams.contains(streamId)) return false;
    if (http2Requests.canForward(streamId)) {
      _pendingHttp2StreamFrames.putIfAbsent(streamId, BytesBuilder.new).add(bytes);
    }
    return true;
  }

  Future<void> writeForwardedRequest(Channel remote, HttpRequest request) async {
    if (request.protocolVersion != 'HTTP/2') {
      await remote.write(this, request);
      return;
    }
    final streamId = request.streamId!;
    if (!http2Requests.canForward(streamId)) return;

    // h2 -> h1 协议转换：请求会以 HTTP/1.1 编码（见 HttpCodec.encode），
    // 此处串行化并等响应写回客户端后才放行下一个 stream。
    final translated = isHttp2Translation;
    if (translated) await beginTranslatedRequest(request);

    try {
      // encode/add 在首次 await 前完成，先写 HEADERS，再写之前缓存的 DATA。
      final writes = <Future<void>>[remote.write(this, request)];
      final buffered = _pendingHttp2StreamFrames.remove(streamId);
      if (buffered != null) {
        // 转换模式下缓存的是客户端原始 h2 帧，只能透传 DATA 载荷
        writes.add(remote.writeBytes(translated ? h2ToH1FrameStripper.strip(buffered.takeBytes()) : buffered.takeBytes()));
      }
      _forwardedHttp2Streams.add(streamId);
      await Future.wait(writes);
      if (translated) await waitTranslatedResponse();
    } catch (_) {
      if (translated) completeTranslatedResponse();
      rethrow;
    }
  }

  /// 上游尚未打开的流不能收到 RST_STREAM，否则会牵连其它复用请求。
  bool cancelHttp2Request(int streamId) {
    final forwarded = _forwardedHttp2Streams.contains(streamId);
    http2Requests.cancel(streamId);
    removeStream(streamId);
    return forwarded;
  }

  void putStreamResponse(int streamId, HttpResponse response) {
    var pair = _streams[streamId];
    if (pair == null) {
      pair = Pair(null, response);
      _streams[streamId] = pair;
    }

    pair.key?.response = response;
    response.request = pair.key;
    pair.value = response;
  }

  HttpRequest? getStreamRequest(int streamId) {
    return _streams[streamId]?.key;
  }

  HttpResponse? getStreamResponse(int streamId) {
    return _streams[streamId]?.value;
  }

  void removeStream(int streamId) {
    _streams.remove(streamId);
    _streamDependency.remove(streamId);
    _forwardedHttp2Streams.remove(streamId);
    _pendingHttp2StreamFrames.remove(streamId);
  }

  void put(int streamId, HeadersFrame frame) {
    _streamDependency[streamId] = frame;
  }

  HeadersFrame? removeStreamDependency(int streamId) {
    return _streamDependency.remove(streamId);
  }

  HeadersFrame? getStreamDependency(int streamId) {
    return _streamDependency[streamId];
  }

  bool containsStreamDependency(int? streamId) {
    if (streamId == null) return false;
    return _streamDependency.containsKey(streamId);
  }
}

/// h2 → HTTP/1.1 协议转换时，客户端原始帧流的剥离器。
///
/// 翻译模式下客户端发来的连接前言、SETTINGS/PING/WINDOW_UPDATE/GOAWAY 等
/// 控制帧没有 h1 对应物，全部丢弃；只有 DATA 帧的载荷是 h1 请求体的字节流
/// （大 body streaming upload 时请求头里已有 Content-Length）。
/// 输入保证是完整帧（解码器只在帧完整时才放入 forward），但跨调用仍做残留缓冲防御。
class H2ToH1FrameStripper {
  static final List<int> _preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".codeUnits;
  static const int _dataFrameType = 0; // FrameType.data

  bool _prefaceConsumed = false;
  final BytesBuilder _leftover = BytesBuilder();

  List<int> strip(List<int> bytes) {
    var input = BytesBuilder(copy: false)
      ..add(_leftover.takeBytes())
      ..add(bytes);
    var data = input.takeBytes();
    var offset = 0;
    var out = BytesBuilder(copy: false);

    if (!_prefaceConsumed) {
      if (data.length < _preface.length && _matchesPreface(data)) {
        // 前言拆包到达：攒够 24 字节再判定（前缀不匹配的流直接按帧解析）
        _leftover.add(data);
        return out.takeBytes();
      }
      _prefaceConsumed = true;
      // 连接前言只会出现在最开头
      if (data.length >= _preface.length && _matchesPreface(data)) {
        offset = _preface.length;
      }
    }
    while (data.length - offset >= 9) {
      int length = (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2];
      int type = data[offset + 3];
      if (data.length - offset - 9 < length) break; // 不完整，留到下次
      if (type == _dataFrameType && length > 0) {
        out.add(data.sublist(offset + 9, offset + 9 + length));
      }
      offset += 9 + length;
    }

    if (offset < data.length) {
      _leftover.add(data.sublist(offset));
    }
    return out.takeBytes();
  }

  /// data 不足前言全长时按前缀匹配
  bool _matchesPreface(List<int> data) {
    final n = data.length < _preface.length ? data.length : _preface.length;
    for (int i = 0; i < n; i++) {
      if (data[i] != _preface[i]) return false;
    }
    return true;
  }
}
