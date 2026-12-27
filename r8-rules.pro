-keep class com.patch.tls12.Tls12Installer { public static *; }
-keep class com.patch.tls12.Urls { public static *; }
-keep class com.patch.tls12.Tls12HttpClient { public <init>(); protected *; }
-keep class com.patch.tls12.Tls12ApacheSocketFactory { public *; }
# Android 内蔵の古い org.bouncycastle と衝突しないよう、同梱分は別パッケージへ移す
-repackageclasses 'com.patch.tls12.i'
-allowaccessmodification
-dontoptimize
-dontwarn **
-ignorewarnings
