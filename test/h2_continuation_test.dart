import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/channel/channel_context.dart';
import 'package:proxypin/network/http/h2/frame.dart';
import 'package:proxypin/network/http/h2/h2_codec.dart';
import 'package:proxypin/network/util/byte_buf.dart';

void main() {
  // literal-without-indexing, non-huffman: 0x00 | len(name) name | len(value) value
  List<int> literal(String name, String value) {
    var n = name.codeUnits;
    var v = value.codeUnits;
    return [0x00, n.length, ...n, v.length, ...v];
  }

  List<int> frameBytes(FrameType type, int flags, int streamId, List<int> payload) {
    return [
      (payload.length >> 16) & 0xff,
      (payload.length >> 8) & 0xff,
      payload.length & 0xff,
      type.index,
      flags,
      (streamId >> 24) & 0x7f,
      (streamId >> 16) & 0xff,
      (streamId >> 8) & 0xff,
      streamId & 0xff,
      ...payload
    ];
  }

  test('header field split across HEADERS/CONTINUATION decodes as one block', () {
    final reqDecoder = Http2RequestDecoder();
    final decoder = Http2ResponseDecoder();
    final channelContext = ChannelContext();

    // 1) register a request on stream 1 (needed to link the response)
    final reqBlock = [
      ...literal(':method', 'GET'),
      ...literal(':scheme', 'https'),
      ...literal(':path', '/'),
      ...literal(':authority', 'example.com')
    ];
    reqDecoder.decode(channelContext,
        ByteBuf(frameBytes(FrameType.headers, FrameHeader.flagsEndHeaders | FrameHeader.flagsEndStream, 1, reqBlock)));
    expect(channelContext.getStreamRequest(1), isNotNull);
    expect(channelContext.getStreamRequest(1)!.uri, '/');

    // 2) response header block: :status + a literal field whose VALUE is split
    //    across the HEADERS/CONTINUATION boundary (mid-value, arbitrary offset).
    final statusField = literal(':status', '200');
    final secondField = literal('x-split-value', '0123456789abcdef');
    final fullBlock = [...statusField, ...secondField];

    // cut inside the second field's value bytes (after 0x00, name, len byte)
    final cut = statusField.length + 3;

    final headersFrame =
        frameBytes(FrameType.headers, FrameHeader.flagsEndStream, 1, fullBlock.sublist(0, cut));
    final continuationFrame =
        frameBytes(FrameType.continuation, FrameHeader.flagsEndHeaders, 1, fullBlock.sublist(cut));

    // HEADERS fragment without END_HEADERS: must not decode, must not throw
    var r1 = decoder.decode(channelContext, ByteBuf(headersFrame));
    expect(r1.isDone, isFalse, reason: 'no END_HEADERS yet');
    expect(channelContext.getStreamResponse(1), isNull, reason: 'message must not exist before END_HEADERS');

    // CONTINUATION with END_HEADERS: full block decodes in one piece
    var r2 = decoder.decode(channelContext, ByteBuf(continuationFrame));
    expect(r2.isDone, isTrue, reason: 'END_STREAM(HEADERS) + END_HEADERS completes the message');
    expect(r2.data, isNotNull, reason: 'completed message must be returned via result.data');

    // 响应完成后 stream 从 context 清除（原始语义），消息本体在 result.data。
    final response = r2.data as dynamic;
    expect(response.status.code, 200);
    expect(response.headers.get('x-split-value'), '0123456789abcdef');
  });

  test('single HEADERS frame with END_HEADERS still decodes', () {
    final decoder = Http2ResponseDecoder();
    final channelContext = ChannelContext();

    final block = [
      ...literal(':status', '404'),
      ...literal('x-single', 'ok')
    ];
    var result = decoder.decode(channelContext,
        ByteBuf(frameBytes(FrameType.headers, FrameHeader.flagsEndHeaders | FrameHeader.flagsEndStream, 3, block)));
    expect(result.isDone, isTrue);
    expect(result.data, isNotNull);

    final response = result.data as dynamic;
    expect(response.status.code, 404);
    expect(response.headers.get('x-single'), 'ok');
  });

  test('HEADERS with PRIORITY and padding extract a clean fragment', () {
    final decoder = Http2ResponseDecoder();
    final channelContext = ChannelContext();

    final block = [
      ...literal(':status', '200'),
    ];
    // PADDED + PRIORITY: padLength(1B) + priority(5B) + block + pad(3B)
    final payload = [3, 0, 0, 0, 0, 16, ...block, 1, 2, 3];
    var result = decoder.decode(channelContext,
        ByteBuf(frameBytes(FrameType.headers, 0x20 | 0x08 | FrameHeader.flagsEndHeaders | FrameHeader.flagsEndStream, 5, payload)));
    expect(result.isDone, isTrue);
    expect(result.data, isNotNull);
    final response = result.data as dynamic;
    expect(response.status.code, 200);
  });
}
