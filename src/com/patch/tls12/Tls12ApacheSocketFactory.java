package com.patch.tls12;

import org.apache.http.conn.scheme.LayeredSocketFactory;
import org.apache.http.conn.scheme.SocketFactory;
import org.apache.http.params.HttpConnectionParams;
import org.apache.http.params.HttpParams;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Android 内蔵の Apache HttpClient 4.0 系向けアダプタ。 */
public final class Tls12ApacheSocketFactory implements LayeredSocketFactory {
    private static final Tls12ApacheSocketFactory INSTANCE = new Tls12ApacheSocketFactory();

    public static Tls12ApacheSocketFactory get() {
        return INSTANCE;
    }

    /** patch_smali.py が Scheme コンストラクタの直前に差し込む呼び出し。 */
    public static SocketFactory wrap(String scheme, SocketFactory original) {
        return "https".equals(scheme) ? INSTANCE : original;
    }

    private static Tls12SocketFactory factory() throws IOException {
        Tls12SocketFactory f = Tls12Installer.factory();
        if (f == null) {
            throw new IOException("TLS 1.2 patch is not installed");
        }
        return f;
    }

    public Socket createSocket() throws IOException {
        return factory().newUnconnected();
    }

    public Socket connectSocket(Socket sock, String host, int port, InetAddress localAddress,
            int localPort, HttpParams params) throws IOException {
        Tls12Socket tls = sock != null ? (Tls12Socket) sock : (Tls12Socket) createSocket();
        if (localAddress != null || localPort > 0) {
            tls.bind(new InetSocketAddress(localAddress, localPort > 0 ? localPort : 0));
        }
        tls.setSoTimeout(HttpConnectionParams.getSoTimeout(params));
        tls.connect(new InetSocketAddress(host, port), HttpConnectionParams.getConnectionTimeout(params));
        tls.setPeer(host, port);
        tls.startHandshake();
        return tls;
    }

    public boolean isSecure(Socket sock) {
        return sock instanceof Tls12Socket;
    }

    public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException {
        return factory().createSocket(socket, host, port, autoClose);
    }
}
