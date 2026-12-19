import 'package:flutter_test/flutter_test.dart';
import 'package:ajkvpn/profile.dart';

void main() {
  test('ws tls link round trip', () {
    final p = Profile.parse('ajk://SECRET@vpn.example.com:443?type=ws&security=tls&path=%2Fajk&host=cdn.example.com#My%20Server');
    expect(p.port, 443); expect(p.isTls, true); expect(p.host, 'cdn.example.com'); expect(p.name, 'My Server');
    expect(Profile.parse(p.toLink()).toLink(), p.toLink());
  });
  test('dns2 needs a tag, default port 53', () {
    final p = Profile.parse('ajk://S@1.2.3.4?type=dns2&security=none&host=abc12&dns_type=dnskey#D2');
    expect(p.port, 53); expect(p.typeTag, 'dns2key');
    expect(() => Profile.parse('ajk://S@1.2.3.4?type=dns2&host=A'), throwsFormatException);
  });
  test('proxy=1 fills automatic proxy + payload and shares compact', () {
    final p = Profile.parse('ajk://S@vpn.example.com:80?type=ws&security=none&proxy=1#P');
    expect(p.proxy, 'vpn.example.com:80'); expect(p.isAutoProxy, true);
    expect(p.toLink(true).contains('proxy=1'), true);
  });
  test('uid format', () { expect(RegExp(r'^AJK(-[A-Z2-9]{4}){4}$').hasMatch((Profile()..secret = 'x').uid()), true); });
  test('dns2 with dns_type=null imports (same as Android)', () {
    final p = Profile.parse('ajk://AjU64NSxtrZ7pqQdTXtKZG7n@171.244.44.243:53?type=dns2&security=none&path=%2Fajk&dns_type=null&host=7pgsd5u4#SMART%20FREE%20FAST2');
    expect(p.dnsType, 'null'); expect(p.typeTag, 'dns2null'); expect(p.host, '7pgsd5u4');
    expect(Profile.parse(p.toLink()).dnsType, 'null');
  });
}
