import 'dart:collection';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';

import 'niutrans_client.dart';

/// 阿里云机器翻译通用版（Action=TranslateGeneral，Version=2018-10-12）。
///
/// 通用版只提供文本翻译，鉴权走 AccessKey ID/Secret 的 RPC 签名，因此这里不复用
/// Pixiv 登录态的 Dio；请求参数、签名和错误码都在本文件内闭环。
class AliTranslationClient {
  AliTranslationClient({
    Dio? dio,
    DateTime Function()? now,
    String Function()? nonce,
  }) : _dio =
           dio ??
           Dio(
             BaseOptions(
               connectTimeout: const Duration(seconds: 10),
               sendTimeout: const Duration(seconds: 20),
               receiveTimeout: const Duration(seconds: 45),
               followRedirects: false,
             ),
           ),
       _now = now ?? DateTime.now,
       _nonce = nonce ?? _randomNonce;

  static const endpoint = 'https://mt.cn-hangzhou.aliyuncs.com/';

  final Dio _dio;
  final DateTime Function() _now;
  final String Function() _nonce;

  Future<String> translate(
    String text,
    String accessKeyId,
    String accessKeySecret,
    CancelToken token,
  ) async {
    final parameters = <String, String>{
      'AccessKeyId': accessKeyId,
      'Action': 'TranslateGeneral',
      'Format': 'JSON',
      'FormatType': 'text',
      'RegionId': 'cn-hangzhou',
      'Scene': 'general',
      'SignatureMethod': 'HMAC-SHA1',
      'SignatureNonce': _nonce(),
      'SignatureVersion': '1.0',
      'SourceLanguage': 'ja',
      'SourceText': text,
      'TargetLanguage': 'zh',
      'Timestamp': _timestamp(_now()),
      'Version': '2018-10-12',
    };
    parameters['Signature'] = _signature(parameters, accessKeySecret);
    try {
      final response = await _dio.post<String>(
        endpoint,
        data: parameters,
        options: Options(
          responseType: ResponseType.plain,
          contentType: Headers.formUrlEncodedContentType,
          followRedirects: false,
        ),
        cancelToken: token,
      );
      final fields = _jsonFields(response.data);
      final code = fields?['Code']?.toString();
      if (code != null && code != '200') throw _failure(code);
      final translated = switch (fields?['Data']) {
        {'Translated': final String value} => value,
        _ => null,
      };
      if (translated != null && translated.trim().isNotEmpty) return translated;
      throw const TranslationFailure('阿里翻译未返回有效译文');
    } on DioException catch (error) {
      if (CancelToken.isCancel(error)) rethrow;
      throw _failure(
        _jsonFields(error.response?.data)?['Code']?.toString(),
        status: error.response?.statusCode,
      );
    }
  }

  /// RPC 签名：参数按 key 排序、RFC 3986 编码后用 `POST&/&...` 做 HMAC-SHA1。
  static String _signature(Map<String, String> parameters, String secret) {
    final canonical = SplayTreeMap<String, String>.of(parameters).entries
        .map((entry) => '${_encode(entry.key)}=${_encode(entry.value)}')
        .join('&');
    final stringToSign = 'POST&${_encode('/')}&${_encode(canonical)}';
    final digest = Hmac(
      sha1,
      utf8.encode('$secret&'),
    ).convert(utf8.encode(stringToSign));
    return base64Encode(digest.bytes);
  }

  /// RFC 3986 percent-encoding: only `A-Z a-z 0-9 - _ . ~` stay literal.
  ///
  /// `Uri.encodeComponent` leaves `! ' ( ) *` untouched, which changes the
  /// canonical string whenever the novel text contains them and makes the
  /// server reject the signature.
  static String _encode(String value) {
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
        buffer.write('%');
        buffer.write(byte.toRadixString(16).toUpperCase().padLeft(2, '0'));
      }
    }
    return buffer.toString();
  }

  static String _timestamp(DateTime now) {
    final utc = now.toUtc();
    String two(int value) => value.toString().padLeft(2, '0');
    return '${utc.year.toString().padLeft(4, '0')}-${two(utc.month)}-'
        '${two(utc.day)}T${two(utc.hour)}:${two(utc.minute)}:'
        '${two(utc.second)}Z';
  }

  static String _randomNonce() {
    final random = Random.secure();
    final buffer = StringBuffer();
    for (var i = 0; i < 4; i++) {
      buffer.write(random.nextInt(1 << 32).toRadixString(16).padLeft(8, '0'));
    }
    return buffer.toString();
  }

  static Map? _jsonFields(Object? data) {
    try {
      if (data is List<int> && data.length <= 8192) data = utf8.decode(data);
      if (data is String) data = jsonDecode(data);
    } on FormatException {
      return null;
    }
    return data is Map ? data : null;
  }

  static TranslationFailure _failure(String? code, {int? status}) {
    final text = code ?? '';
    if (text.isEmpty) {
      return TranslationFailure(switch (status) {
        401 || 403 => '阿里翻译鉴权失败，请检查 AccessKey ID 和 Secret',
        429 => '阿里翻译请求过于频繁，请稍后重试',
        null => '无法连接阿里翻译，请检查网络或稍后重试',
        _ => '阿里翻译请求失败（HTTP $status）',
      });
    }
    return TranslationFailure(switch (text) {
      'SignatureDoesNotMatch' => '阿里翻译签名错误，请核对 AccessKey Secret',
      'InvalidAccessKeyId.NotFound'
          || 'InvalidAccessKeyId'
          || 'Forbidden.AccessKeyDisabled' =>
        '阿里翻译拒绝了这个 AccessKey ID，请确认它已启用',
      'Throttling' || 'Throttling.User' || 'Throttling.Api' =>
        '阿里翻译请求过于频繁，请稍后重试',
      'Account.Arrearage' || 'QuotaExhausted' => '阿里翻译账户欠费或额度用尽',
      'InvalidParameter' || 'IllegalParameters' =>
        '阿里翻译拒绝了这段日文（参数或长度不合法）',
      _ => '阿里翻译失败（$text），请检查配置、额度或稍后重试',
    });
  }
}
