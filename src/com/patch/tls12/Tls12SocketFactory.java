package com.patch.tls12;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.X509TrustManager;

public final class Tls12SocketFactory extends SSLSocketFactory {
    private final X509TrustManager trust;

    public Tls12SocketFactory(X509TrustManager trust) {
        this.trust = trust;
    }

    static String[] suiteNames() {
        return new String[] {
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        };
    }

    static String suiteName(int suite) {
        for (int i = 0; i < Tls12Socket.SUITES.length; i++) {
            if (Tls12Socket.SUITES[i] == suite) {
                return suiteNames()[i];
            }
        }
        return "SSL_NULL_WITH_NULL_NULL";
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return suiteNames();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return suiteNames();
    }

    // 引数なしの createSocket() はあえて実装しない。HttpsURLConnection は未接続ソケットが
    // 作れないと分かると、TCP 接続後にホスト名付きの createSocket(s, host, port, true) を呼ぶ。
    Tls12Socket newUnconnected() {
        return new Tls12Socket(new Socket(), null, -1, true, trust);
    }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
        Tls12Socket tls = new Tls12Socket(s, host, port, autoClose, trust);
        tls.startHandshake();
        return tls;
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        Socket s = new Socket(host, port);
        return createSocket(s, host, port, true);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
        Socket s = new Socket(host, port, local, localPort);
        return createSocket(s, host, port, true);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host, port));
        return createSocket(s, host.getHostName(), port, true);
    }

    @Override
    public Socket createSocket(InetAddress host, int port, InetAddress local, int localPort) throws IOException {
        Socket s = new Socket(host, port, local, localPort);
        return createSocket(s, host.getHostName(), port, true);
    }
}
