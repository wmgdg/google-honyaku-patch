# Google 翻訳 (非 Holo 版) TLS 1.2 パッチ

## APK 解析結果

| 項目 | 内容 |
|---|---|
| パッケージ | `com.google.android.apps.translate` |
| バージョン | 2.3.1 (versionCode 61) |
| minSdk / targetSdk | 3 (Android 1.5) / 11 |
| Application | `.TranslateApplication` (`onCreate` が注入先) |
| 起動 Activity | `.HomeActivity` |
| DEX | `classes.dex` 1個 (468 クラス)、ネイティブライブラリなし |
| HTTP 実装 | Android 内蔵の Apache HttpClient。`HttpsURLConnection` は未使用 |
| URL | ほぼすべて平文の `http://` |
| 旧署名 | `META-INF/DEMO.RSA` |

### 書き換え対象

| 対象 | 件数 | 場所 |
|---|---|---|
| `new DefaultHttpClient()` → `Tls12HttpClient` | 3 | `Util.newHttpClient`, `Translate.fetchUrl1`, `HandwritingCsi.<init>` |
| `HttpGet(String)` の URL を https 化 | 8 | `CsiTimer.runReport`, `DictionarySuggestion.query`, `NetworkTtsPlayer.streamFromServer`, `Translate.fetchUrl`, `Translate.fetchUrl1`, `Util.getHttp`, `HandwritingCsi.report` (2) |
| `HttpPost(String)` の URL を https 化 | 4 | `HttpRecognizer` の認識・フィードバック (3)、ユーザー辞書送信 (1) |
| `new Scheme(..)` の https 用ファクトリ差し替え | 2 (実質 https の1件) | `HandwritingHttpClient.getNewHttpClient` |
| 初期化の注入 | 1 | `TranslateApplication.onCreate` |

元の `HandwritingHttpClient` は共有の `SSLSocketFactory` に `ALLOW_ALL_HOSTNAME_VERIFIER`
(ホスト名を検証しない設定)を入れています。パッチ後の https 通信はこのファクトリを使いません。

## 使い方

1. このフォルダの中身を GitHub リポジトリのルートに置く(`.github` フォルダを忘れずに)。
2. 対象 APK を `input/` に 1 個だけ置いて push する。
3. Actions タブ → **Build TLS 1.2 patched APK**(手動なら Run workflow)。
4. 完了した実行の **Artifacts** から `translate-tls12-apk` をダウンロードして展開する。

### 署名鍵を固定する(任意・推奨)

未設定だとビルドのたびに鍵が変わり、更新のたびにアンインストールが必要です。
次の Secrets を登録すると固定できます(鍵とストアのパスワードは同じにする)。

    keytool -genkeypair -keystore my.jks -alias patch -keyalg RSA -keysize 2048 -validity 10000
    base64 -w0 my.jks   # -> KEYSTORE_BASE64

`KEYSTORE_PASSWORD` と `KEY_ALIAS` も登録します。

## 実機インストール

1. 元の Google 翻訳をアンインストールする(署名が違うので上書き不可。履歴やお気に入りは消えます)。
2. 端末の「設定 → アプリケーション → 提供元不明のアプリ」を有効にする。
3. APK を端末にコピーして開く。

標準の翻訳アプリがシステム領域に入っている端末では、インストールできないことがあります。

## 不具合のとき

`adb logcat -s Tls12Patch TranslateService AndroidRuntime` を確認します。
`installed, anchors=N` が出ていれば初期化は成功です。

## 制限

- TLS 通信は BouncyCastle (純 Java) で、OS の OpenSSL には依存しません。Conscrypt はネイティブ
  ライブラリが必要で Android 1.5 に対応できないため使っていません。
- 暗号スイートと署名方式は RSA のみ、信頼ルートも RSA のみです。古い端末の EC 非対応を避けるためです。
  RSA 証明書を持たないサーバーには接続できません。
- 失効確認 (CRL/OCSP) はしません。名前制約つきの中間 CA は拒否します。
- ルート証明書はビルド時点のものです。更新するには再ビルドします。
- WebView が直接読み込む通信(辞書の画像など)は OS の TLS のままです。
- このアプリが使う `translate_a/t?client=at` などは古い非公開 API です。TLS が通っても、API 側が
  拒否すれば翻訳はできません。CI の "TLS smoke test" のログで HTTP ステータスを確認してください。
- CA は `res/raw` ではなく `assets/custom_cacerts.bks` に置きます。リソース表を作り直さずに済み、
  この APK を壊す危険が減るためです。

## 入力 APK の破損について

受け取った APK は末尾(ZIP の中央ディレクトリ)が欠けていました。
ファイル本体は揃っているため `scripts/repair_apk.py` が自動で復元し、`MANIFEST.MF` の
SHA1 と照合します。手元の元ファイルが正常ならそのまま使われます。
