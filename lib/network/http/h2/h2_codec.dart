/*
 * Copyright 2023 the original author or authors.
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

import 'dart:math';
import 'dart:typed_data';
import 'package:proxypin/network/channel/channel_context.dart';
import 'package:proxypin/network/channel/host_port.dart';
import 'package:proxypin/network/http/codec.dart';
import 'package:proxypin/network/http/h2/setting.dart';
import 'package:proxypin/network/http/http.dart';
import 'package:proxypin/network/http/http_headers.dart';
import 'package:proxypin/network/util/byte_buf.dart';
import 'package:proxypin/network/util/logger.dart';
import 'package:proxypin/network/http/sse.dart';
import 'package:proxypin/network/http/websocket.dart';

import '../../util/byte_utils.dart';
import 'frame.dart';
import 'hpack/hpack.dart';

/// http编解码
abstract class Http2Codec<T extends HttpMessage> implements Codec<T, T> {
  static const maxFrameSize = 16384;
  static const int largeBodyThreshold = 4 * 1024 * 1024; // 4MB

  static final List<int> connectionPrefacePRI = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".codeUnits;

  HPackDecoder decoder = HPackDecoder();

  final HPackEncoder _hpackEncoder = HPackEncoder();

  T createMessage(ChannelContext channelContext, FrameHeader frameHeader, Map<String, List<String>> headers);

  T? getMessage(ChannelContext channelContext, FrameHeader frameHeader);

  // Per-stream SSE decoder instances keyed by HTTP/2 stream id
  final Map<int, SseDecoder> sseDecoders = {};

  // 大 body stream IDs - 这些 stream 的 DATA 帧直接转发不累积
  final Set<int> _largeBodyStreamIds = {};

  // HEADERS 帧记录了 END_STREAM=1 但还没 END_HEADERS 的 stream。
  // CONTINUATION 完成时用来判定"其实没 body"，避免激活 streaming 让远端空等。
  final Set<int> _headerEndStreamPending = {};

  // 未完成的 header block（HEADERS 已到、END_HEADERS 未到），按 stream 缓存。
  // RFC 7540 §4.3：header block 跨 HEADERS + CONTINUATION 帧时必须拼接完整后
  // 整体 HPACK 解码；逐片段解码会在字段跨帧边界时读越界（HPackDecodingException:
  // RangeError），整条连接被当异常断开，浏览器表现为 ERR_HTTP2_PROTOCOL_ERROR。
  final Map<int, _PendingHeaderBlock> _pendingHeaderBlocks = {};

  // 单个 header block 拼接上限，防御对端无限发 CONTINUATION。
  static const int _maxPendingHeaderBlockSize = 1024 * 1024;

  @override
  DecoderResult<T> decode(ChannelContext channelContext, ByteBuf byteBuf, {bool resolveBody = true}) {
    DecoderResult<T> result = DecoderResult<T>();

    //Connection Preface PRI * HTTP/2.0
    if (this is Http2RequestDecoder && hasConnectionPrefacePrefix(byteBuf)) {
      if (byteBuf.readableBytes() < connectionPrefacePRI.length) {
        return DecoderResult<T>(isDone: false);
      }
      result.forward = byteBuf.readBytes(connectionPrefacePRI.length);
      // logger.d(
      //     "Connection Preface ${connectionPrefacePRI.length} ${String.fromCharCodes(result.forward!)} ${byteBuf.readableBytes()}");
      if (byteBuf.readableBytes() <= 0) {
        result.isDone = false;
        return result;
      }
    }

    List<int>? forward = result.forward == null ? null : List.of(result.forward!);

    while (byteBuf.isReadable()) {
      FrameHeader? frameHeader = FrameReader.readFrameHeader(byteBuf);
      // logger.d(
      //     "frameHeader streamId: ${frameHeader?.streamIdentifier} frame ${frameHeader?.type.name} ${frameHeader?.length} ${byteBuf.readableBytes()}");
      if (frameHeader == null) {
        result.forward = forward;
        result.isDone = false;
        return result;
      }

      List<int>? framePayload = FrameReader._readFramePayload(byteBuf, frameHeader.length);
      if (framePayload == null) {
        result.isDone = false;
        byteBuf.readerIndex -= FrameReader.headerLength;

        result.forward = forward;
        return result;
      }

      var parseResult = parseHttp2Packet(channelContext, frameHeader, framePayload);
      if (parseResult.forward != null) {
        forward ??= [];
        forward.addAll(parseResult.forward!);
      }

      if (parseResult.isDone) {
        parseResult.forward = forward;
        return parseResult;
      }
    }

    result.forward = forward;
    result.isDone = false;
    return result;
  }

  DecoderResult<T> parseHttp2Packet(ChannelContext channelContext, FrameHeader frameHeader, List<int> framePayload) {
    var result = DecoderResult<T>(isDone: false);

    // logger.d(
    //     "[${channelContext.clientChannel?.id}] ${this is Http2RequestDecoder ? 'request' : 'response'} streamId:${frameHeader.streamIdentifier} ${frameHeader.type} endHeaders: ${frameHeader.hasEndHeadersFlag} "
    //     "endStream: ${frameHeader.hasEndStreamFlag} ${frameHeader.length}");
    //根据帧类型进行处理
    switch (frameHeader.type) {
      case FrameType.headers:
        //处理HEADERS帧
        //
        // RFC 7540 §4.3：header block 跨 HEADERS + CONTINUATION 帧时必须拼满
        // END_HEADERS 后整体 HPACK 解码。逐片段解码会在字段跨帧边界时读越界
        // （HPackDecodingException: RangeError），整条连接被当异常断开，
        // 浏览器表现为 ERR_HTTP2_PROTOCOL_ERROR。
        var headersFrame = _readHeadersFrame(frameHeader, framePayload);
        // 先捕获片段：下方 streamDependency 分支会把 headerBlockFragment 置空
        // （原始 HeadersFrame 存进 context 时不携带块数据）。
        var blockFragment = headersFrame.headerBlockFragment;
        result.isDone = frameHeader.hasEndStreamFlag && frameHeader.hasEndHeadersFlag;
        if (headersFrame.streamDependency != null) {
          headersFrame.headerBlockFragment = [];
          channelContext.put(frameHeader.streamIdentifier, headersFrame);
        }

        if (frameHeader.hasEndHeadersFlag) {
          var message = _buildMessage(channelContext, frameHeader, blockFragment);
          message.packageSize = frameHeader.length;

          //handle special case for SSE
          if (message is HttpResponse &&
              message.headers.contentType.toLowerCase().startsWith('text/event-stream')) {
            result.forward = List.from(frameHeader.encode())..addAll(framePayload);
            result.data = message;
            var currentRequest = channelContext.getStreamRequest(frameHeader.streamIdentifier);
            currentRequest?.response = message;
            message.request ??= channelContext.currentRequest;
            channelContext.listener?.onResponse(channelContext, message);
            return result;
          }

          // 大 body 请求：HEADERS 帧一到就 emit request（body=null），让 handler
          // 立即建立远端连接、发送 headers；后续 DATA 帧由 forward 透传。
          // 需要 END_HEADERS 完成（避免 CONTINUATION 帧还没来），且 stream 不会
          // 立即结束（END_STREAM=0，说明还有 body）。
          if (!frameHeader.hasEndStreamFlag &&
              _tryStartStreamingUpload(channelContext, frameHeader, message, result)) {
            return result;
          }
        } else {
          // END_HEADERS 未到：缓存片段，等 CONTINUATION 拼满再解码。
          _pendingHeaderBlocks[frameHeader.streamIdentifier] = _PendingHeaderBlock(blockFragment);
          // 记录 END_STREAM，供 CONTINUATION 完成时判定"其实没 body"。
          if (frameHeader.hasEndStreamFlag) {
            _headerEndStreamPending.add(frameHeader.streamIdentifier);
          }
          return result;
        }

        break;
      case FrameType.continuation:
        //处理CONTINUATION帧
        var pending = _pendingHeaderBlocks[frameHeader.streamIdentifier];
        if (pending == null) {
          // 正常流程不会出现（HEADERS 先于 CONTINUATION 缓存）。容错：原文转发，
          // 不让单个坏流拆掉整条复用连接。
          logger.e("CONTINUATION frame but no pending header block found");
          result.forward = List.from(frameHeader.encode())..addAll(framePayload);
          return result;
        }

        pending.add(framePayload);
        if (pending.length > _maxPendingHeaderBlockSize) {
          _pendingHeaderBlocks.remove(frameHeader.streamIdentifier);
          _headerEndStreamPending.remove(frameHeader.streamIdentifier);
          throw HPackDecodingException(
              'Header block for stream ${frameHeader.streamIdentifier} exceeds $_maxPendingHeaderBlockSize bytes');
        }

        if (!frameHeader.hasEndHeadersFlag) {
          break;
        }

        // END_HEADERS 到达：拼接完整 header block，整体解码。
        _pendingHeaderBlocks.remove(frameHeader.streamIdentifier);
        var message = _buildMessage(channelContext, frameHeader, pending.joined());

        // content-length 有可能落在 CONTINUATION 帧里，等 END_HEADERS 后再判一次。
        // 注意：CONTINUATION 帧 flags 里的 END_STREAM 不合法，必须查原始 HEADERS 帧的状态。
        bool originalEndStream = _headerEndStreamPending.remove(frameHeader.streamIdentifier);
        if (originalEndStream) {
          // 原始 HEADERS 带 END_STREAM：headers 收全即消息完成，无 body
          result.isDone = true;
          break;
        }

        if (_tryStartStreamingUpload(channelContext, frameHeader, message, result)) {
          return result;
        }
        result.isDone = _isHeadRequest(channelContext, frameHeader);
        break;
      case FrameType.data:
        // 浏览器发出的 DATA 消耗它自己的连接发送窗口。先记账，后面的 ACK 才能按剩余额度补。
        if (this is Http2RequestDecoder) {
          channelContext.noteClientHttp2Data(frameHeader.length);
        }
        //处理DATA帧
        var message = getMessage(channelContext, frameHeader);
        // 已取消流的迟到 DATA 不能使整个复用连接崩溃。
        if (message == null) return result;
        bool isSseResponse =
            message is HttpResponse && message.headers.contentType.toLowerCase().startsWith('text/event-stream');
        if (isSseResponse) {
          _handleSseDataFrame(channelContext, frameHeader, message, ByteBuf(framePayload));
          result.forward = List.from(frameHeader.encode())..addAll(framePayload);
          return result;
        }

        // 大 body stream 直接转发 DATA 帧，不累积 body
        if (_largeBodyStreamIds.contains(frameHeader.streamIdentifier)) {
          final bytes = List<int>.from(frameHeader.encode())..addAll(framePayload);
          if (!channelContext.bufferPendingHttp2StreamFrame(frameHeader.streamIdentifier, bytes)) {
            result.forward = bytes;
          }
          if (frameHeader.hasEndStreamFlag) {
            _largeBodyStreamIds.remove(frameHeader.streamIdentifier);
          }
          return result;
        }

        _handleDataFrame(channelContext, frameHeader, message, ByteBuf(framePayload));
        if (this is Http2RequestDecoder) {
          channelContext.ackClientHttp2Window(frameHeader.streamIdentifier, frameHeader.length);
        }
        result.isDone = frameHeader.hasEndStreamFlag;
        if (frameHeader.hasEndStreamFlag) {
          _largeBodyStreamIds.remove(frameHeader.streamIdentifier);
        }
        break;
      case FrameType.settings:
        if (this is Http2RequestDecoder &&
            frameHeader.hasAckFlag &&
            frameHeader.streamIdentifier == 0 &&
            frameHeader.length == 0 &&
            channelContext.consumeInitialHttp2SettingsAck()) {
          // 仅消费代理自己发出的初始SETTINGS的确认，不转交给尚未发送该帧的上游。
          return result;
        }
        if (this is Http2ResponseDecoder &&
            frameHeader.hasAckFlag &&
            frameHeader.streamIdentifier == 0 &&
            frameHeader.length == 0 &&
            channelContext.consumeLocalUpstreamSettingsAck()) {
          return result;
        }
        SettingHandler.handleSettingsFrame(channelContext, frameHeader, ByteBuf(framePayload));
        result.forward = List.from(frameHeader.encode())..addAll(framePayload);
        return result;
      case FrameType.rstStream:
        // stream 中断：清理 streaming upload 与未完成 header block 标记，避免泄漏
        _headerEndStreamPending.remove(frameHeader.streamIdentifier);
        _pendingHeaderBlocks.remove(frameHeader.streamIdentifier);
        if (_largeBodyStreamIds.remove(frameHeader.streamIdentifier)) {
          logger.w("[${channelContext.clientChannel?.id}] h2 streaming stream:${frameHeader.streamIdentifier} reset");
        }
        if (this is Http2RequestDecoder && !channelContext.cancelHttp2Request(frameHeader.streamIdentifier)) {
          return result;
        }
        result.forward = List.from(frameHeader.encode())..addAll(framePayload);
        return result;
      case FrameType.goaway:
        var lastStreamId = readInt32(framePayload, 0);
        var errorCode = readInt32(framePayload, 4);
        var debugData = viewOrSublist(framePayload, 8, frameHeader.length - 8);
        logger.i(
            "[${channelContext.clientChannel?.id}] ${this is Http2RequestDecoder ? 'request' : 'response'} h2 goaway streamId: ${frameHeader.streamIdentifier} lastStreamId: $lastStreamId errorCode: $errorCode debugData: ${String.fromCharCodes(debugData)}");
        // 上游 GOAWAY 的 lastStreamId 属于上游那条连接。转给浏览器会让 Chrome
        // 取消后续 stream。Cloudflare 挑战经常在第一次 /fo/ 之后就 GOAWAY，
        // 第二次带 cf-chl-out 的 /fo/ 因此被取消，Turnstile 报 300010。
        // 浏览器连接保持，下一次请求换一条上游。
        if (this is Http2ResponseDecoder) {
          channelContext.retireUpstream(lastStreamId: errorCode == 0 ? lastStreamId : -1);
          return result;
        }
        result.forward = List.from(frameHeader.encode())..addAll(framePayload);
        return result;
      case FrameType.windowUpdate:
        if (this is Http2ResponseDecoder && frameHeader.streamIdentifier == 0 && framePayload.length >= 4) {
          final increment = ((framePayload[0] & 0x7f) << 24) |
              (framePayload[1] << 16) |
              (framePayload[2] << 8) |
              framePayload[3];
          final allowed = channelContext.reserveClientHttp2Window(increment);
          if (allowed == 0) return result;
          if (allowed != increment) {
            result.forward = List.from(frameHeader.encode())..addAll(http2WindowIncrement(allowed));
            return result;
          }
        }
        result.forward = List.from(frameHeader.encode())..addAll(framePayload);
        return result;
      default:
        //其他帧类型 原文转发
        result.forward = List.from(frameHeader.encode())..addAll(framePayload);
        return result;
    }

    if (result.isDone && frameHeader.streamIdentifier > 0) {
      result.data = getMessage(channelContext, frameHeader);
      result.data?.streamId = frameHeader.streamIdentifier;
      channelContext.currentRequest = channelContext.getStreamRequest(frameHeader.streamIdentifier);

      if (result.data is HttpResponse) {
        channelContext.removeStream(frameHeader.streamIdentifier);
      }
    }

    return result;
  }

  /// 尝试把当前 stream 标记为大 body streaming 上传。
  ///
  /// 前置条件（调用方保证）：headers 已收全（END_HEADERS=1），且客户端还会继续发 body。
  /// 满足 content-length 阈值时，填充 [result] 让 dispatcher 立即 emit request，
  /// 让 handler 建立远端连接、发送 headers；后续 DATA 帧由 forward 透传。
  bool _tryStartStreamingUpload(
      ChannelContext channelContext, FrameHeader frameHeader, HttpMessage? possibleMessage, DecoderResult<T> result) {
    if (this is! Http2RequestDecoder ||
        possibleMessage is! HttpRequest ||
        possibleMessage.contentLength <= largeBodyThreshold ||
        _largeBodyStreamIds.contains(frameHeader.streamIdentifier)) {
      return false;
    }

    _largeBodyStreamIds.add(frameHeader.streamIdentifier);
    possibleMessage.streamingBody = true;
    possibleMessage.streamId = frameHeader.streamIdentifier;
    logger.w(
        "[${channelContext.clientChannel?.id}] h2 streaming upload stream:${frameHeader.streamIdentifier} contentLength:${possibleMessage.contentLength}");
    result.data = possibleMessage as T;
    result.isDone = true;
    return true;
  }

  List<Header> encodeHeaders(T message);

  @override
  Uint8List encode(ChannelContext channelContext, T data) {
    var bytesBuilder = BytesBuilder();

    // 流式转发：body 由上层 forward 透传，encoder 只写 HEADERS 帧，
    // 且 endStream=false 保留 stream 让后续 DATA 帧进来。
    if (data.streamingBody) {
      var headers = encodeHeaders(data);
      logger.w("h2 streaming encode streamId:${data.streamId} headerCount:${headers.length}");
      writeHeadersFrame(bytesBuilder, channelContext, data.streamId!, headers, endStream: false);
      return bytesBuilder.takeBytes();
    }

    if (data.headers.getInt(HttpHeaders.CONTENT_LENGTH) != null) {
      data.headers.set(HttpHeaders.CONTENT_LENGTH.toLowerCase(), "${data.body?.length ?? 0}");
    }

    var emptyBody = data.body == null || data.body!.isEmpty;

    // 1xx 信息响应（100 Continue / 103 Early Hints）只是中间响应，之后还有
    // 最终响应，HEADERS 不能带 END_STREAM（RFC 9110 §15.2），否则客户端会
    // 认为流已终结，同一 stream 上的最终响应帧就是协议错误。
    var interimResponse = data is HttpResponse && data.status.code >= 100 && data.status.code < 200;

    //headers
    var headers = encodeHeaders(data);

    writeHeadersFrame(bytesBuilder, channelContext, data.streamId!, headers,
        endStream: emptyBody && !interimResponse);

    //body
    if (!emptyBody) {
      var payload = data.body!;
      while (payload.length > maxFrameSize) {
        var chunkSize = min(maxFrameSize, payload.length);
        var chunk = payload.sublist(0, chunkSize);
        payload = payload.sublist(chunkSize);
        _writeFrame(channelContext, bytesBuilder, FrameType.data, 0, data.streamId!, chunk);
      }

      _writeFrame(channelContext, bytesBuilder, FrameType.data, FrameHeader.flagsEndStream, data.streamId!, payload);
    }

    return bytesBuilder.takeBytes();
  }

  void writeHeadersFrame(
    BytesBuilder bytesBuilder,
    ChannelContext channelContext,
    int streamId,
    List<Header> headers, {
    StreamSetting? setting,
    bool endStream = true,
  }) {
    var fragment = _hpackEncoder.encode(headers);
    var maxSize = channelContext.setting?.maxFrameSize ?? maxFrameSize;

    if (fragment.length < maxSize) {
      int flags = FrameHeader.flagsEndHeaders;
      if (endStream) {
        flags |= FrameHeader.flagsEndStream;
      }
      _writeHeadersFrame(bytesBuilder, channelContext, flags, streamId, fragment);
    } else {
      var chunk = fragment.sublist(0, maxSize);
      fragment = fragment.sublist(maxSize);

      _writeHeadersFrame(bytesBuilder, channelContext, 0, streamId, chunk);

      while (fragment.length > maxSize) {
        var chunk = fragment.sublist(0, maxSize);
        fragment = fragment.sublist(maxSize);
        _writeFrame(channelContext, bytesBuilder, FrameType.continuation, 0, streamId, chunk);
      }

      _writeFrame(
          channelContext, bytesBuilder, FrameType.continuation, FrameHeader.flagsEndHeaders, streamId, fragment);

      if (endStream) {
        //如果没有body，发送一个空的DATA帧
        _writeFrame(channelContext, bytesBuilder, FrameType.data, FrameHeader.flagsEndStream, streamId, []);
      }
    }
  }

  void _writeHeadersFrame(
      BytesBuilder bytesBuilder, ChannelContext channelContext, int flags, int streamId, List<int> payload) {
    var streamPriority = channelContext.removeStreamDependency(streamId);
    if (streamPriority != null) {
      flags |= FrameHeader.flagsPriority;
      bool exclusive = streamPriority.exclusiveDependency;
      int streamDependency = streamPriority.streamDependency!;

      payload = [
        (exclusive ? 0x80 : 0) | (streamDependency & 0x7FFFFFFF) >> 24,
        (streamDependency & 0x00FF0000) >> 16,
        (streamDependency & 0x0000FF00) >> 8,
        (streamDependency & 0x000000FF),
        streamPriority.weight!,
        ...payload
      ];
    }

    // logger.d(
    //     "[${channelContext.clientChannel?.id}] ${this is Http2RequestDecoder ? 'request' : 'response'} _writeHeadersFrame streamId:$streamId  flags:$flags originFlags:${streamPriority?.header.flags} ${streamPriority} ${payload.length}");

    _writeFrame(channelContext, bytesBuilder, FrameType.headers, flags, streamId, payload);
  }

  void _writeFrame(ChannelContext channelContext, BytesBuilder bytesBuilder, FrameType type, int flags, int streamId,
      List<int> payload) {
    FrameHeader frameHeader = FrameHeader(payload.length, type, flags, streamId);
    // logger.d(
    //     "[${channelContext.clientChannel?.id}] ${this is Http2RequestDecoder ? 'request' : 'response'} _writeFrame streamId:${frameHeader.streamIdentifier}  ${frameHeader.type} flags:${frameHeader.flags} endHeaders: ${frameHeader.hasEndHeadersFlag} endStream: ${frameHeader.hasEndStreamFlag} ${payload.length}");

    bytesBuilder.add(frameHeader.encode());
    bytesBuilder.add(payload);
  }

  static bool hasConnectionPrefacePrefix(ByteBuf data) {
    if (!data.isReadable()) {
      return false;
    }
    for (int i = 0; i < min(data.readableBytes(), connectionPrefacePRI.length); i++) {
      if (data.get(data.readerIndex + i) != connectionPrefacePRI[i]) {
        return false;
      }
    }
    return true;
  }

  void _handleSseDataFrame(
      ChannelContext channelContext, FrameHeader frameHeader, HttpMessage message, ByteBuf payload) {
    //  DATA 帧格式
    int padLength = 0;
    if (frameHeader.hasPaddedFlag) {
      padLength = payload.readByte();
    }
    int dataLength = payload.readableBytes() - padLength;
    var data = payload.readBytes(dataLength);
    // Incremental SSE parsing: do not accumulate full body to avoid large memory usage
    final decoder = sseDecoders.putIfAbsent(frameHeader.streamIdentifier, () => SseDecoder());
    final frames = decoder.feed(Uint8List.fromList(data));
    if (frameHeader.hasEndStreamFlag) frames.addAll(decoder.flush());
    for (final WebSocketFrame frame in frames) {
      frame.isFromClient = false; // server -> client
      message.messages.add(frame);
      channelContext.listener?.onMessage(channelContext.clientChannel!, message, frame);
      logger.d(
          '[${channelContext.clientChannel?.id}] h2 sse streamId:${frameHeader.streamIdentifier} frame ${frame.payloadLength} ${frame.payloadDataAsString}');
    }

    if (frameHeader.hasEndStreamFlag) {
      sseDecoders.remove(frameHeader.streamIdentifier);
      channelContext.removeStream(frameHeader.streamIdentifier);
    }
  }

  DataFrame _handleDataFrame(
      ChannelContext channelContext, FrameHeader frameHeader, HttpMessage message, ByteBuf payload) {
    //  DATA 帧格式
    int padLength = 0;
    if (frameHeader.hasPaddedFlag) {
      padLength = payload.readByte();
    }

    //读取数据
    int dataLength = payload.readableBytes() - padLength;
    var data = payload.readBytes(dataLength);

    // Regular body accumulation.
    // 用 BytesBuilder 拼接，比 List.from(body!)..addAll(data) 少一次中间拷贝；
    // 整体累积仍是 O(N²)（每次 toBytes 分配 sum 大 buffer），但常数更小。
    if (message.body == null) {
      message.body = data;
    } else {
      final builder = BytesBuilder(copy: false)
        ..add(message.body!)
        ..add(data);
      message.body = builder.toBytes();
    }
    message.packageSize = (message.packageSize ?? 0) + frameHeader.length;
    return DataFrame(frameHeader, padLength, data);
  }

  /// 解析 HEADERS 帧的帧级字段（PADDING / PRIORITY），返回包含纯 header block 片段的 [HeadersFrame]。
  /// 不做 HPACK 解码——header block 可能继续到 CONTINUATION 帧（RFC 7540 §4.3）。
  HeadersFrame _readHeadersFrame(FrameHeader frameHeader, List<int> framePayload) {
    var payload = ByteBuf(framePayload);

    int padLength = 0;
    //如果帧头部有PADDED标志位，则需要读取PADDED长度
    if (frameHeader.hasPaddedFlag) {
      padLength = payload.readByte();
    }

    int? streamDependency;
    bool exclusiveDependency = false;
    int? weight;
    //如果帧头部有PRIORITY标志位，则需要读取优先级信息
    if (frameHeader.hasPriorityFlag) {
      if (payload.readableBytes() < 5) {
        throw Exception("Invalid PRIORITY frame: insufficient data");
      }

      // 读取依赖流 ID 和权重
      int dependency = payload.readInt();
      exclusiveDependency = (dependency & 0x80000000) != 0; // 检查最高位是否为 1
      streamDependency = dependency & 0x7FFFFFFF; // 获取低 31 位
      weight = payload.readByte(); // 读取权重

      // logger.d(
      //     "PRIORITY frame parsed: streamId:${frameHeader.streamIdentifier} streamDependency=$streamDependency, weight=$weight $exclusiveDependency");
    }

    var headerBlockLength = payload.length - payload.readerIndex - padLength;
    if (headerBlockLength < 0) {
      throw Exception("headerBlockLength < 0");
    }

    var blockFragment = payload.readBytes(headerBlockLength);

    return HeadersFrame(frameHeader, padLength, exclusiveDependency, streamDependency, weight, blockFragment);
  }

  /// 拼满 END_HEADERS 后解码完整 header block，构建消息并登记到 channelContext。
  T _buildMessage(ChannelContext channelContext, FrameHeader frameHeader, List<int> headerBlock) {
    Map<String, List<String>> headers = _parseHeaders(channelContext, headerBlock);

    T message = createMessage(channelContext, frameHeader, headers);

    headers.forEach((key, values) {
      if (!key.startsWith(":")) {
        message.headers.addValues(key, values);
      }
    });

    message.streamId = frameHeader.streamIdentifier;
    return message;
  }

  bool _isHeadRequest(ChannelContext channelContext, FrameHeader frameHeader) {
    return channelContext.getStreamRequest(frameHeader.streamIdentifier)?.method == HttpMethod.head;
  }

  Map<String, List<String>> _parseHeaders(ChannelContext channelContext, List<int> payload) {
    if (channelContext.setting != null) {
      decoder.updateMaxReceivingHeaderTableSize(channelContext.setting!.headTableSize);
    }

    // Decode the headers
    List<Header> headers = decoder.decode(payload);

    // Convert the headers to a map
    Map<String, List<String>> headerMap = {};
    for (Header header in headers) {
      final name = header.nameString;
      final value = header.valueString;
      headerMap[name] ??= [];
      headerMap[name]!.add(value);
    }

    return headerMap;
  }
}

/// 未完成的 header block：HEADERS 片段 + 后续 CONTINUATION 片段，
/// 等 END_HEADERS 拼满后整体 HPACK 解码。
class _PendingHeaderBlock {
  final List<List<int>> _fragments = [];
  int _length = 0;

  _PendingHeaderBlock(List<int> firstFragment) {
    add(firstFragment);
  }

  void add(List<int> fragment) {
    _fragments.add(List<int>.from(fragment));
    _length += fragment.length;
  }

  int get length => _length;

  List<int> joined() {
    if (_fragments.length == 1) {
      return _fragments.first;
    }
    var builder = BytesBuilder();
    for (final fragment in _fragments) {
      builder.add(fragment);
    }
    return builder.takeBytes();
  }
}

class Http2RequestDecoder extends Http2Codec<HttpRequest> {
  @override
  HttpRequest createMessage(ChannelContext channelContext, FrameHeader frameHeader, Map<String, List<String>> headers) {
    HttpMethod httpMethod = HttpMethod.valueOf(headers[":method"]!.first);

    var httpRequest =
        HttpRequest(httpMethod, headers[":path"]!.first, protocolVersion: headers[":version"]?.firstOrNull ?? "HTTP/2");

    String? authority = headers[":authority"]?.firstOrNull;
    String? scheme = headers[":scheme"]?.firstOrNull;

    if (authority == null || scheme == null) {
      logger.e("Invalid HTTP/2 request headers: $headers");
    } else {
      // 解析 authority，提取主机和端口
      String host = authority;
      int port = (scheme == 'https' ? 443 : 80);

      if (authority.startsWith("[")) {
        int closeBracketIndex = authority.indexOf(']');
        if (closeBracketIndex != -1) {
          host = authority.substring(0, closeBracketIndex + 1);
          if (authority.length > closeBracketIndex + 1 && authority[closeBracketIndex + 1] == ':') {
            port = int.tryParse(authority.substring(closeBracketIndex + 2)) ?? port;
          }
        }
      } else {
        int lastColonIndex = authority.lastIndexOf(':');
        if (lastColonIndex != -1) {
          var p = int.tryParse(authority.substring(lastColonIndex + 1));
          if (p != null) {
            host = authority.substring(0, lastColonIndex);
            port = p;
          }
        }
      }
      httpRequest.hostAndPort = HostAndPort("$scheme://", host, port);
    }

    var old = channelContext.putStreamRequest(frameHeader.streamIdentifier, httpRequest);
    assert(old == null, "old request is not null");
    return httpRequest;
  }

  @override
  HttpRequest? getMessage(ChannelContext channelContext, FrameHeader frameHeader) {
    return channelContext.getStreamRequest(frameHeader.streamIdentifier);
  }

  @override
  List<Header> encodeHeaders(HttpRequest message) {
    var headers = <Header>[];
    var uri = message.requestUri!;
    headers.add(Header.ascii(":method", message.method.name));
    headers.add(Header.ascii(":scheme", uri.scheme));
    headers.add(Header.ascii(":authority", uri.authority));
    headers.add(Header.ascii(":path", message.uri));

    // h2 禁止的 hop-by-hop headers (RFC 7540 §8.1.2.2)：
    // Cloudflare 等严格 upstream 收到会直接返回 400。
    const forbidden = {'connection', 'proxy-connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'host'};

    message.headers.forEach((key, values) {
      final lower = key.toLowerCase();
      if (forbidden.contains(lower)) return;
      for (var value in values) {
        // 不直接 latin1.encode：脚本错误或 Content-Disposition 里的非 latin1 / CR/LF
        // 会抛异常，并拆掉整条 HTTP/2 连接。
        headers.add(Header(encodeHttpHeaderField(lower), encodeHttpHeaderField(value)));
      }
    });
    return headers;
  }
}

class Http2ResponseDecoder extends Http2Codec<HttpResponse> {
  @override
  HttpResponse createMessage(
      ChannelContext channelContext, FrameHeader frameHeader, Map<String, List<String>> headers) {
    var httpResponse = HttpResponse(HttpStatus.valueOf(int.parse(headers[':status']!.first)),
        protocolVersion: headers[":version"]?.firstOrNull ?? 'HTTP/2');
    final requestId = channelContext.getStreamRequest(frameHeader.streamIdentifier)?.requestId;
    if (requestId != null) {
      httpResponse.requestId = requestId;
    }
    channelContext.putStreamResponse(frameHeader.streamIdentifier, httpResponse);
    return httpResponse;
  }

  @override
  HttpResponse? getMessage(ChannelContext channelContext, FrameHeader frameHeader) {
    return channelContext.getStreamResponse(frameHeader.streamIdentifier);
  }

  @override
  List<Header> encodeHeaders(HttpResponse message) {
    var headers = <Header>[];
    headers.add(Header.ascii(":status", message.status.code.toString()));

    // h1 -> h2 转换时响应头可能带 h2 禁止的 hop-by-hop 头（RFC 7540 §8.1.2.2），
    // 且 h2 要求头名小写；h1 上游的头名大小写任意，统一转小写。
    const forbidden = {'connection', 'proxy-connection', 'keep-alive', 'transfer-encoding', 'upgrade'};

    message.headers.forEach((key, values) {
      final lower = key.toLowerCase();
      if (forbidden.contains(lower)) return;
      for (var value in values) {
        // 与请求头相同：不直接 latin1.encode，避免非 latin1 / CR/LF 拆掉整条 HTTP/2 连接。
        headers.add(Header(encodeHttpHeaderField(lower), encodeHttpHeaderField(value)));
      }
    });
    return headers;
  }
}

class FrameReader {
  static int headerLength = 9;

  static List<int>? _readFramePayload(ByteBuf data, int length) {
    if (data.readableBytes() < length) {
      return null;
    }

    var readBytes = data.readBytes(length);
    data.clearRead();
    return readBytes;
  }

  static FrameHeader? readFrameHeader(ByteBuf data) {
    if (data.readableBytes() < headerLength) {
      return null;
    }

    int length = data.read() << 16 | data.read() << 8 | data.read();
    FrameType type = FrameType.values[data.read()];
    int flags = data.read();
    int streamIdentifier = data.readInt();

    return FrameHeader(length, type, flags, streamIdentifier);
  }
}
