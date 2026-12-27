package com.patch.tls12;

import android.content.Context;
import android.util.Log;

import java.io.InputStream;

import javax.net.ssl.HttpsURLConnection;

/** TranslateApplication.onCreate() の先頭から呼ばれる初期化処理。 */
public final class Tls12Installer {
    private static final String TAG = "Tls12Patch";
    private static final String ASSET = "custom_cacerts.bks";

    private static volatile Tls12SocketFactory factory;

    private Tls12Installer() {
    }

    public static synchronized void install(Context context) {
        if (factory != null) {
            return;
        }
        try {
            InputStream in = context.getAssets().open(ASSET);
            BksTrustManager trust;
            try {
                trust = new BksTrustManager(in, "changeit".toCharArray());
            } finally {
                in.close();
            }
            Tls12SocketFactory f = new Tls12SocketFactory(trust);
            HttpsURLConnection.setDefaultSSLSocketFactory(f);
            factory = f;
            Log.i(TAG, "installed, anchors=" + trust.size());
        } catch (Throwable t) {
            // 失敗時は factory が null のままになり、HTTPS 接続はエラーになる（平文へは落とさない）
            Log.e(TAG, "install failed", t);
        }
    }

    static Tls12SocketFactory factory() {
        return factory;
    }
}
