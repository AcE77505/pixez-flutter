import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pixez/translation/ali_translation_client.dart';
import 'package:pixez/translation/niutrans_client.dart';
import 'package:pixez/translation/novel_translation_client.dart';
import 'package:pixez/translation/reader_translation.dart';
import 'package:pixez/translation/translation_service.dart';

class _StubAdapter implements HttpClientAdapter {
  _StubAdapter(this.respond);
  final ResponseBody Function(RequestOptions, List<int>) respond;
  int calls = 0;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    calls++;
    final bytes = await requestStream?.expand((chunk) => chunk).toList();
    return respond(options, bytes ?? []);
  }

  @override
  void close({bool force = false}) {}
}

/// Mirrors the RPC signing rules documented by Alibaba Cloud instead of calling
/// the private helper, so a regression in canonicalization is visible here.
///
/// Only `A-Z a-z 0-9 - _ . ~` stay literal: `Uri.encodeComponent` would leave
/// `! ' ( ) *` unescaped and silently produce a different signature.
String _aliEncode(String value) {
  final buffer = StringBuffer();
  for (final byte in utf8.encode(value)) {
    final unreserved =
        (byte >= 0x41 && byte <= 0x5a) ||
        (byte >= 0x61 && byte <= 0x7a) ||
        (byte >= 0x30 && byte <= 0x39) ||
        byte == 0x2d ||
        byte == 0x5f ||
        byte == 0x2e ||
        byte == 0x7e;
    if (unreserved) {
      buffer.writeCharCode(byte);
    } else {
      buffer.write('%${byte.toRadixString(16).toUpperCase().padLeft(2, '0')}');
    }
  }
  return buffer.toString();
}

String _aliSignature(Map<String, String> fields, String secret) {
  final canonical = SplayTreeMap<String, String>.of(fields).entries
      .map((entry) => '${_aliEncode(entry.key)}=${_aliEncode(entry.value)}')
      .join('&');
  final digest = Hmac(
    sha1,
    utf8.encode('$secret&'),
  ).convert(utf8.encode('POST&${_aliEncode('/')}&${_aliEncode(canonical)}'));
  return base64Encode(digest.bytes);
}

void main() {
  for (final provider in [
    NovelTranslator.deepLFree,
    NovelTranslator.deepLPro,
    NovelTranslator.azure,
  ]) {
    test(
      '${provider.label} sends only the selected credential and reads the documented response',
      () async {
        final azure = provider == NovelTranslator.azure;
        final dio = Dio();
        dio.httpClientAdapter = _StubAdapter((request, body) {
          expect(request.method, 'POST');
          expect(request.followRedirects, isFalse);
          expect(request.uri.scheme, 'https');
          expect(request.uri.host, switch (provider) {
            NovelTranslator.deepLFree => 'api-free.deepl.com',
            NovelTranslator.deepLPro => 'api.deepl.com',
            _ => 'api.cognitive.microsofttranslator.com',
          });
          expect(request.uri.path, azure ? '/translate' : '/v2/translate');
          expect(
            request.uri.queryParameters,
            azure
                ? {'api-version': '3.0', 'from': 'ja', 'to': 'zh-Hans'}
                : isEmpty,
          );
          expect(
            request.headers['Authorization'],
            azure ? null : 'DeepL-Auth-Key test-key',
          );
          expect(
            request.headers['Ocp-Apim-Subscription-Key'],
            azure ? 'test-key' : null,
          );
          expect(
            request.headers['Ocp-Apim-Subscription-Region'],
            azure ? 'japaneast' : null,
          );
          expect(
            jsonDecode(utf8.decode(body)),
            azure
                ? [
                    {'Text': 'こんにちは。'},
                  ]
                : {
                    'text': ['こんにちは。'],
                    'source_lang': 'JA',
                    'target_lang': 'ZH-HANS',
                  },
          );
          return ResponseBody.fromString(
            azure
                ? '[{"translations":[{"to":"zh-Hans","text":"你好。"}]}]'
                : '{"translations":[{"text":"你好。"}]}',
            200,
          );
        });
        expect(
          await NovelTranslationClient(dio: dio).translate(
            provider,
            'こんにちは。',
            'test-key',
            CancelToken(),
            region: 'japaneast',
          ),
          '你好。',
        );
      },
    );
  }
  for (final status in [200, 302, 403, 429, 456, 500]) {
    test(
      'invalid payload or HTTP $status yields a sanitized failure',
      () async {
        final dio = Dio()
          ..httpClientAdapter = _StubAdapter(
            (_, _) =>
                ResponseBody.fromString('sensitive server message', status),
          );
        await expectLater(
          NovelTranslationClient(dio: dio).translate(
            NovelTranslator.deepLFree,
            'test',
            'test-key',
            CancelToken(),
          ),
          throwsA(
            isA<TranslationFailure>().having(
              (e) => e.message,
              'message',
              isNot(contains('sensitive')),
            ),
          ),
        );
      },
    );
  }
  test(
    'each provider requires its own key and has a separate cache namespace',
    () {
      final scopes = <String>{};
      for (final provider in NovelTranslator.values) {
        final settings = TranslationSettings(
          novelProvider: provider,
          textKey: 'niu',
          providerKeys: const {NovelTranslator.azure: 'azure'},
        );
        expect(
          settings.configured(TranslationKind.novel),
          provider == NovelTranslator.niuTrans ||
              provider == NovelTranslator.azure,
        );
        expect(scopes.add(settings.textCacheScope), isTrue);
      }
    },
  );

  test('阿里翻译通用版 signs the RPC request and reads Data.Translated', () async {
    final fields = {
      'AccessKeyId': 'test-ak',
      'Action': 'TranslateGeneral',
      'Format': 'JSON',
      'FormatType': 'text',
      'RegionId': 'cn-hangzhou',
      'Scene': 'general',
      'SignatureMethod': 'HMAC-SHA1',
      'SignatureNonce': 'fixed-nonce',
      'SignatureVersion': '1.0',
      'SourceLanguage': 'ja',
      'SourceText': '東京 & 大阪',
      'TargetLanguage': 'zh',
      'Timestamp': '2023-07-17T04:55:09Z',
      'Version': '2018-10-12',
    };
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter((request, body) {
      expect(request.method, 'POST');
      expect(request.uri.host, 'mt.cn-hangzhou.aliyuncs.com');
      expect(request.contentType, Headers.formUrlEncodedContentType);
      expect(
        ascii.decode(body, allowInvalid: true),
        isNot(contains('test-secret')),
      );
      expect(Uri.splitQueryString(utf8.decode(body)), {
        ...fields,
        'Signature': _aliSignature(fields, 'test-secret'),
      });
      return ResponseBody.fromString(
        '{"Code":"200","Message":"success","Data":{"Translated":"东京和大阪","WordCount":"5"}}',
        200,
      );
    });
    final client = AliTranslationClient(
      dio: dio,
      now: () => DateTime.utc(2023, 7, 17, 4, 55, 9),
      nonce: () => 'fixed-nonce',
    );
    expect(
      await client.translate(
        '東京 & 大阪',
        'test-ak',
        'test-secret',
        CancelToken(),
      ),
      '东京和大阪',
    );
  });

  test(
    '阿里翻译通用版 escapes ! \' ( ) * so novel text still signs correctly',
    () async {
      // 参考值由独立实现（Python hmac/quote 严格 RFC 3986）算出，这里不再依赖
      // 本文件里的镜像签名函数，避免实现与断言一起错。
      const sourceText = "A!B'C(D)E*F&G=H 東京 〜 …";
      final dio = Dio();
      dio.httpClientAdapter = _StubAdapter((request, body) {
        final sent = Uri.splitQueryString(
          utf8.decode(body),
          encoding: utf8,
        );
        expect(sent['SourceText'], sourceText);
        expect(sent['Signature'], '9Cn0XlH33P5mRTCVHuU/yzsIOvI=');
        return ResponseBody.fromString(
          '{"Code":"200","Data":{"Translated":"译"}}',
          200,
        );
      });
      await AliTranslationClient(
        dio: dio,
        now: () => DateTime.utc(2023, 7, 17, 4, 55, 9),
        nonce: () => 'fixed-nonce',
      ).translate(sourceText, 'test-ak', 'test-secret', CancelToken());
    },
  );

  test('阿里翻译通用版 keeps the API code and hides the server message', () async {
    final dio = Dio();
    dio.httpClientAdapter = _StubAdapter(
      (_, _) => ResponseBody.fromString(
        '{"Code":"SignatureDoesNotMatch","Message":"sensitive server message"}',
        400,
      ),
    );
    await expectLater(
      AliTranslationClient(dio: dio).translate(
        'テスト',
        'test-ak',
        'test-secret',
        CancelToken(),
      ),
      throwsA(
        isA<TranslationFailure>()
            .having(
              (e) => e.message,
              'message',
              contains('SignatureDoesNotMatch'),
            )
            .having((e) => e.message, 'message', isNot(contains('sensitive'))),
      ),
    );
  });

  test('阿里翻译需要 AccessKey ID 和 Secret 两份凭据', () {
    const both = TranslationSettings(
      novelProvider: NovelTranslator.aliTranslate,
      providerKeys: {NovelTranslator.aliTranslate: 'secret'},
      aliAccessKeyId: 'ak',
    );
    expect(both.configured(TranslationKind.novel), isTrue);
    const secretOnly = TranslationSettings(
      novelProvider: NovelTranslator.aliTranslate,
      providerKeys: {NovelTranslator.aliTranslate: 'secret'},
    );
    expect(secretOnly.configured(TranslationKind.novel), isFalse);
    const idOnly = TranslationSettings(
      novelProvider: NovelTranslator.aliTranslate,
      aliAccessKeyId: 'ak',
    );
    expect(idOnly.configured(TranslationKind.novel), isFalse);
  });

  test('chunks are bounded, preserve text and do not split code points', () {
    const source = '冒頭です。\n続き𠮷野家。\n最後です。';
    final chunks = translationChunks(source, maxChars: 8).toList();
    expect(chunks.join(), source);
    expect(chunks.every((chunk) => chunk.runes.length <= 8), isTrue);
    expect(chunks.first, '冒頭です。\n');
  });

  test('legacy text sends a form POST', () async {
    final dio = Dio(BaseOptions(baseUrl: 'https://example.invalid'));
    dio.httpClientAdapter = _StubAdapter((request, body) {
      expect(request.method, 'POST');
      expect(request.uri.path, '/NiuTransServer/translation');
      expect(request.uri.hasQuery, isFalse);
      expect(Uri.splitQueryString(utf8.decode(body)), {
        'from': 'ja',
        'to': 'zh',
        'src_text': '東京 & 大阪',
        'apikey': 'text-key',
      });
      return ResponseBody.fromString(
        '{"tgt_text":"东京和大阪"}',
        200,
        headers: {
          Headers.contentTypeHeader: [Headers.jsonContentType],
        },
      );
    });
    final client = NiuTransClient(dio: dio);
    expect(
      await client.translateText(
        '東京 & 大阪',
        'text-key',
        CancelToken(),
        api: NiuTextApi.legacy,
      ),
      '东京和大阪',
    );
  });

  test(
    'Pro sends JSON and reads camel-case responses even with a plain MIME type',
    () async {
      var authorized = true;
      final dio = Dio(BaseOptions(baseUrl: 'https://example.invalid'));
      dio.httpClientAdapter = _StubAdapter((request, body) {
        expect(request.method, 'POST');
        expect(request.uri.path, '/v2/text/translate/llm');
        expect(request.uri.hasQuery, isFalse);
        expect(request.contentType, Headers.jsonContentType);
        expect(jsonDecode(utf8.decode(body)), {
          'from': 'ja',
          'to': 'zh',
          'srcText': 'こんにちは。',
          'apikey': 'text-key',
        });
        return ResponseBody.fromString(
          authorized
              ? '{"tgtText":"你好。"}'
              : '{"errorCode":"13001","errorMsg":"余额不足！"}',
          200,
          headers: {
            Headers.contentTypeHeader: ['text/plain'],
          },
        );
      });
      final client = NiuTransClient(dio: dio);
      expect(
        await client.translateText('こんにちは。', 'text-key', CancelToken()),
        '你好。',
      );
      authorized = false;
      await expectLater(
        client.translateText('こんにちは。', 'text-key', CancelToken()),
        throwsA(
          isA<TranslationFailure>().having(
            (error) => error.message,
            'message',
            contains('13001'),
          ),
        ),
      );
    },
  );

  test('Flash signs the JSON fields without sending the API Key', () async {
    final dio = Dio(BaseOptions(baseUrl: 'https://example.invalid'));
    dio.httpClientAdapter = _StubAdapter((request, body) {
      expect(request.uri.path, '/v2/text/translate');
      expect(jsonDecode(utf8.decode(body)), {
        'from': 'ja',
        'to': 'zh',
        'srcText': 'こんにちは。',
        'appId': 'text-app',
        'timestamp': '1689564909000',
        'authStr': '10a7f29424de5cc7a4dcc1f44e0c74b8',
      });
      return ResponseBody.fromString('{"tgtText":"你好。"}', 200);
    });
    final client = NiuTransClient(
      dio: dio,
      now: () => DateTime.fromMillisecondsSinceEpoch(1689564909000),
    );
    expect(
      await client.translateText(
        'こんにちは。',
        'text-key',
        CancelToken(),
        api: NiuTextApi.flash,
        appId: 'text-app',
      ),
      '你好。',
    );
  });

  test('image signs multipart fields and maps quota failure safely', () async {
    final dio = Dio(BaseOptions(baseUrl: 'https://example.invalid'));
    final adapter = _StubAdapter((request, body) {
      expect(request.uri.path, '/v2/image/translate/sync');
      expect(
        ascii.decode(body, allowInvalid: true),
        isNot(contains('image-key')),
      );
      final form = request.data as FormData;
      expect(Map.fromEntries(form.fields), {
        'from': 'ja',
        'to': 'zh',
        'appId': 'app',
        'timestamp': '1689564909',
        'resultType': '0',
        'authStr': 'd049d8be5e0fec4bdcfd794e2ed7b368',
      });
      expect(form.files.single.key, 'file');
      return ResponseBody.fromString('{"code":20032,"msg":"sensitive"}', 500);
    });
    dio.httpClientAdapter = adapter;
    final client = NiuTransClient(
      dio: dio,
      now: () => DateTime.fromMillisecondsSinceEpoch(1689564909000),
    );
    await expectLater(
      client.translateImage(Uint8List(12), 'app', 'image-key', CancelToken()),
      throwsA(
        isA<TranslationFailure>().having(
          (error) => error.message,
          'message',
          '小牛翻译额度不足',
        ),
      ),
    );
    expect(adapter.calls, 1);
  });

  test('image reads the returned PNG bytes', () async {
    final page = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aPlsAAAAASUVORK5CYII=',
    );
    final dio = Dio(BaseOptions(baseUrl: 'https://example.invalid'));
    dio.httpClientAdapter = _StubAdapter(
      (_, _) => ResponseBody.fromBytes(
        page,
        200,
        headers: {
          Headers.contentTypeHeader: ['image/png'],
        },
      ),
    );
    expect(
      await NiuTransClient(dio: dio)
          .translateImage(page, 'app', 'key', CancelToken()),
      orderedEquals(page),
    );
  });

  testWidgets('obsolete page results cannot replace the current translation', (
    tester,
  ) async {
    final requests = <CancelToken>[];
    var page = 1;
    final reader = ReaderTranslation<int>(TranslationKind.manga, (
      _,
      token,
    ) async {
      requests.add(token);
      final current = page;
      await Future<void>.delayed(
        Duration(milliseconds: current == 1 ? 1200 : 100),
      );
      return current;
    })..enabled = true;
    reader.reload();
    await tester.pump(const Duration(milliseconds: 1));
    expect(requests, hasLength(1));
    page = 2;
    reader.reload(delay: const Duration(milliseconds: 500));
    expect(requests.single.isCancelled, isTrue);
    await tester.pump(const Duration(milliseconds: 500));
    await tester.pump(const Duration(milliseconds: 100));
    expect(reader.result, 2);
    await tester.pump(const Duration(milliseconds: 1000));
    expect(reader.result, 2);
    reader.dispose();
  });
}
