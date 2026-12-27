import com.patch.tls12.BksTrustManager;
import com.patch.tls12.Tls12SocketFactory;
import com.patch.tls12.Urls;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URL;
import java.security.Security;

import javax.net.ssl.HttpsURLConnection;

/** CI 上の JVM で、端末に入るのと同じ TLS 実装と証明書束を使って実接続する。 */
public final class SmokeTest {
    public static void main(String[] args) throws Exception {
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        InputStream in = new FileInputStream(args[0]);
        BksTrustManager trust = new BksTrustManager(in, "changeit".toCharArray());
        in.close();
        HttpsURLConnection.setDefaultSSLSocketFactory(new Tls12SocketFactory(trust));

        check("http://translate.google.com/translate_a/t?client=at&v=2.0&sl=en&tl=ja&ie=UTF-8&oe=UTF-8&q=hello");
        check("http://translate.google.com/translate_a/l?client=at&cb=1&alpha=1&hl=ja&ie=UTF-8&oe=UTF-8");
        check("http://clients1.google.com/complete/search?client=android-translate&hl=ja&q=hello");
        check("http://translate.google.com/translate_tts?ie=utf-8&client=android-translate&text=hello&tl=en");
    }

    private static void check(String original) throws Exception {
        URL url = new URL(Urls.upgrade(original));
        HttpsURLConnection c = (HttpsURLConnection) url.openConnection();
        c.setRequestProperty("User-Agent", "AndroidTranslate/2.3.1 2.3.5");
        c.setConnectTimeout(20000);
        c.setReadTimeout(20000);
        int code = c.getResponseCode(); // TLS や証明書の失敗はここで例外になりビルドが止まる
        System.out.println(code + " " + url.getPath() + " " + c.getCipherSuite());
        if (code != 200) {
            System.out.println("::warning::" + url.getPath() + " returned HTTP " + code
                    + " (TLS は成功。API 側の仕様変更の可能性)");
        } else if (!url.getPath().equals("/translate_tts")) {
            BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream(), "UTF-8"));
            String line = r.readLine();
            if (line != null) {
                System.out.println("  " + line.substring(0, Math.min(line.length(), 200)));
            }
            r.close();
        }
    }
}
