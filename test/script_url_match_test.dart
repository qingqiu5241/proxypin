import 'package:flutter_test/flutter_test.dart';
import 'package:proxypin/network/components/manager/script_manager.dart';
import 'package:proxypin/network/util/url_pattern.dart';

void main() {
  test('script URL *?evfw=x matches full URL ending with that query', () {
    final re = UrlPattern.toScriptRegExp(r'*?evfw=sqhdyVFtNuJCAiMQ');
    expect(
      re.hasMatch('https://www.ticketlink.co.kr/x?evfw=sqhdyVFtNuJCAiMQ'),
      isTrue,
    );
    expect(
      re.hasMatch('https://www.ticketlink.co.kr/x?evfw=sqhdyVFtNuJCAiMQ&foo=1'),
      isFalse,
    );

    final reStar = UrlPattern.toScriptRegExp(r'*?evfw=sqhdyVFtNuJCAiMQ*');
    expect(
      reStar.hasMatch('https://www.ticketlink.co.kr/x?evfw=sqhdyVFtNuJCAiMQ&foo=1'),
      isTrue,
    );
    expect(reStar.hasMatch('https://www.ticketlink.co.kr/x'), isFalse);

    expect(
      ScriptItem(true, 'hook evfw', r'*?evfw=sqhdyVFtNuJCAiMQ')
          .match('https://www.ticketlink.co.kr/x?evfw=sqhdyVFtNuJCAiMQ'),
      isTrue,
    );
  });

  test('*/Entrance-*.js matches hash filename and optional query', () {
    const url = 'https://tketlink.dn.toastoven.net/frontend/ticketlink-renewal/latest/Entrance-oVfmOAoR.js';
    final item = ScriptItem(true, 'js', '*/Entrance-*.js');
    expect(item.match(url), isTrue);
    expect(item.match('$url?v=1'), isTrue);
    expect(item.match(url.replaceAll('.js', '.css')), isFalse);
  });

  test('invalid sibling url does not break later script match', () {
    final item = ScriptItem(true, 'mixed', [r'?evfw=bad', '*/Entrance-*.js']);
    expect(
      item.match('https://cdn.example/frontend/Entrance-abc.js'),
      isTrue,
    );
  });
}
